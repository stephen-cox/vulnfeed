"""Pluggable advisory sources.

Each source module exposes:

    fetch_advisories(feed_config: dict, token: str | None) -> SourceResult

`feed_config` is one entry from the `feeds:` list in config.yaml. The source is
responsible for isolating failures across its own units of work (repos for
GitHub and OSV, packages for the advisory database, feeds for RSS) and reporting them via
SourceResult,
so one bad entry never stops the rest of the run. SourceResult.normalise_all does the
same for single records, and entries() reads a list that may have been left blank.

Every source must return advisories in the shape the aggregator consumes:

    ghsa_id       str    stable unique ID, used for dedup and as the RSS guid
    html_url      str    link to the advisory
    summary       str    one-line title
    description   str    body text (markdown)
    severity      str    low | medium | high | critical (may be None), or
                         exploited for an entry on CISA's list
    published_at  str    ISO 8601 timestamp (may be None)
    repo          str    origin label shown in the feed item title: `owner/name`
                         for a repository's own advisories, `ecosystem:name`,
                         `osv:` and a repository or package, `rss:name` or
                         `kev:product` for others. The part before the colon is how
                         duplicates are told apart

Optional enrichment fields, all tolerated as absent: cve_id, cvss,
cvss_severities, cwes, vulnerabilities, withdrawn_at, published_by (the
`owner/name`, in lower case, of the repository it may have been copied from).
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import requests

log = logging.getLogger("vulnfeed")


@dataclass
class SourceResult:
    """Advisories from a source, plus which of its targets worked.

    `working` names the sources that fetched at least one target. `warnings`
    holds problems worth a person's attention that are not failures. `oldest` is
    for targets that only list their latest advisories, and says how far back
    each one went.
    """

    advisories: list[dict] = field(default_factory=list)
    succeeded: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    working: set[str] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)
    oldest: dict[str, datetime] = field(default_factory=dict)

    def record_success(self, target: str, advisories: list[dict]) -> None:
        self.advisories.extend(advisories)
        self.succeeded.append(target)
        log.info("Fetched %d advisories from %s", len(advisories), target)

    def record_failure(self, target: str, error: BaseException) -> None:
        if isinstance(error, requests.RequestException):
            log.error("Failed to fetch advisories for %s: %s", target, error)
        else:
            log.exception("Unexpected error fetching advisories for %s", target, exc_info=error)
        self.failed.append(target)

    def record_warning(self, message: str) -> None:
        log.warning(message)
        self.warnings.append(message)

    def normalise_all(
        self, target: str, records: Sequence[Any], normalise: Callable[[Any, str], dict]
    ) -> list[dict]:
        """Normalise a target's records, leaving out any that cannot be read.

        One malformed record must not cost readers the rest. If none can be read, the
        format has probably changed, so that is raised as a failure of the target.
        """
        advisories = []
        problem: Exception | None = None
        for record in records:
            try:
                advisories.append(normalise(record, target))
            except Exception as exc:
                problem = exc

        if problem:
            if not advisories:
                raise problem
            unread = len(records) - len(advisories)
            self.record_warning(
                f"Left out {unread} of {len(records)} records from {target}, "
                f"which could not be read: {problem!r}"
            )
        return advisories

    def merge(self, other: "SourceResult") -> None:
        self.advisories.extend(other.advisories)
        self.succeeded.extend(other.succeeded)
        self.failed.extend(other.failed)
        self.warnings.extend(other.warnings)
        self.oldest.update(other.oldest)


def entries(section: dict, key: str) -> list:
    """A list from the config, which is empty if the key is missing or left blank.

    A single value counts as a list of one. Ignoring it would leave a gap in what is
    watched without saying so.
    """
    value = section.get(key)
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def get_source(name: str | None) -> Callable[..., SourceResult] | None:
    """Look up a source's entry point by its config `source:` value."""
    if name is None:
        return None

    # Imported here rather than at module scope: source modules import
    # SourceResult from this module, so a top-level import would be circular.
    from sources import ghsa, github, kev, osv, rss

    registry: dict[str, Callable[..., SourceResult]] = {
        "github": github.fetch_advisories,
        "ghsa": ghsa.fetch_advisories,
        "osv": osv.fetch_advisories,
        "kev": kev.fetch_advisories,
        "rss": rss.fetch_advisories,
    }
    return registry.get(name)
