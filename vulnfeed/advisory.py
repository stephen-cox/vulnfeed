"""Reading single advisories: when, how severe, of what, and from which project.

They are plain dictionaries, in the shape described in `vulnfeed.sources`.
"""

import logging
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from vulnfeed.sources import kev, osv

log = logging.getLogger("vulnfeed")

# Sorts advisories with no usable publication time after every real one.
UNKNOWN_DATE = datetime.min.replace(tzinfo=UTC)


def published_at(advisory: dict) -> datetime:
    """Parse an advisory's publication time, treating unusable values as oldest.

    Draft and unpublished advisories can carry a null `published_at`, which used
    to raise TypeError while sorting and take the whole run down with it.
    """
    raw = advisory.get("published_at")
    if not raw:
        log.warning("Advisory %s has no published_at; sorting it last", advisory.get("ghsa_id"))
        return UNKNOWN_DATE

    parsed = None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        # Advisories read back out of a published feed carry RFC 2822 pubDate
        # values rather than the API's ISO 8601 timestamps.
        try:
            parsed = parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            parsed = None

    if parsed is None:
        log.warning(
            "Advisory %s has an unparseable published_at (%r); sorting it last",
            advisory.get("ghsa_id"),
            raw,
        )
        return UNKNOWN_DATE

    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _cvss(advisory: dict) -> tuple[float | str | None, str | None]:
    """CVSS score and vector, from either shape the API uses."""
    severities = advisory.get("cvss_severities") or {}
    for cvss in (advisory.get("cvss"), severities.get("cvss_v4"), severities.get("cvss_v3")):
        score, vector = (cvss or {}).get("score"), (cvss or {}).get("vector_string")
        if score is not None or vector:
            return score, vector
    return None, None


def cvss_score(advisory: dict) -> str | None:
    """The CVSS score alone, for where there is no room for a vector."""
    score, _ = _cvss(advisory)
    return None if score is None else str(score)


def cvss_summary(advisory: dict) -> str | None:
    """Human-readable CVSS score and vector."""
    score, vector = _cvss(advisory)
    if score is not None and vector:
        return f"CVSS {score} ({vector})"
    if score is not None:
        return f"CVSS {score}"
    if vector:
        return f"CVSS {vector}"
    return None


def affected_packages(advisory: dict) -> list[str]:
    """One line per affected package: ecosystem/name, range, and patched version.

    Without a name it is the project itself, which the title of the item says already.
    """
    lines = []
    for vulnerability in advisory.get("vulnerabilities") or []:
        package = vulnerability.get("package") or {}
        name, ecosystem = package.get("name") or "", package.get("ecosystem")
        line = f"{ecosystem}/{name}" if ecosystem and name else name

        version_range = vulnerability.get("vulnerable_version_range")
        if version_range:
            line = f"{line} {version_range}".lstrip()

        # Repository advisories use patched_versions (a string); the global
        # advisory database uses first_patched_version (sometimes an object).
        patched = vulnerability.get("patched_versions") or vulnerability.get(
            "first_patched_version"
        )
        if isinstance(patched, dict):
            patched = patched.get("identifier")
        if patched:
            line = f"{line} (patched: {patched})".lstrip()

        if line:
            lines.append(line)
    return lines


def ubuntu_page(advisory: dict) -> str | None:
    """Ubuntu's own page for a CVE in its packages, unless the advisory links to it already.

    A fix there often comes days after the advisory.
    """
    fixes = advisory.get("distribution_fixes") or []
    if not advisory.get("cve_id") or not any(line.startswith("Ubuntu ") for line in fixes):
        return None
    page = f"https://ubuntu.com/security/{advisory['cve_id']}"
    return None if page == advisory.get("html_url") else page


def is_from_repository(advisory: dict) -> bool:
    """Whether the project published this copy itself, going by its label.

    Other labels contain a colon (`composer:vendor/name`), which GitHub names
    cannot. The label is used because it is all that survives in the published
    feed, which is read back when a target fails.
    """
    return ":" not in advisory["repo"]


def is_exploited(advisory: dict) -> bool:
    """Whether this is news of a vulnerability being used, not a copy of its advisory."""
    return advisory.get("severity") == kev.EXPLOITED


def repository_of(advisory: dict) -> str | None:
    """The repository an advisory is about, if its label names one: not for a package."""
    name = advisory["repo"].removeprefix(osv.LABEL_PREFIX).lower()
    return None if ":" in name else name or None


def may_be_same_project(one: dict, other: dict) -> bool:
    """Whether two advisories for one CVE could be copies, going by their labels.

    Projects that share a library can each publish an advisory for the same CVE. What two
    repositories published themselves is never a copy. For OSV's records only the owner
    has to match, because it also files them under mirrors: WordPress/WordPress is the
    same project as WordPress/wordpress-develop. A package could belong to any project.
    """
    first, second = repository_of(one), repository_of(other)
    if first is None or second is None or first == second:
        return True
    if is_from_repository(one) and is_from_repository(other):
        return False
    return first.rpartition("/")[0] == second.rpartition("/")[0]
