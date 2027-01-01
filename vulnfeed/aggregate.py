"""Choosing what to publish: merging copies, applying limits, and keeping what is missing."""

import logging
from collections import Counter
from datetime import UTC, datetime, timedelta

from vulnfeed.advisory import (
    affected_packages,
    cvss_summary,
    is_exploited,
    is_from_repository,
    may_be_same_project,
    published_at,
    repository_of,
)
from vulnfeed.sources import SourceResult, cve, osv

log = logging.getLogger("vulnfeed")


def detail_score(advisory: dict) -> int:
    """How much usable detail an advisory record carries.

    Used to pick a winner when the same vulnerability arrives from more than one
    source: the repository advisory and the global database entry for one CVE
    are rarely equally complete.
    """
    score = 0
    if advisory.get("cve_id"):
        score += 1
    if cvss_summary(advisory):
        score += 1
    score += len(advisory.get("cwes") or [])
    score += len(affected_packages(advisory))
    if advisory.get("description"):
        score += 1
    return score


# What an advisory is and where it came from, as opposed to what it says.
IDENTITY_FIELDS = ("ghsa_id", "html_url", "repo", "published_at")


def _preference(advisory: dict) -> tuple:
    """Sorts copies of an advisory by how good their details are.

    The CVE list and OSV come last however many fields they have: their text is a
    one-paragraph summary of what the others say in full. OSV's is the same as in the
    list, often without the title. Between OSV's own copies the first to be published
    wins, so that one arriving weeks later only fills in gaps and does not bring an
    advisory back as if it were new.
    """
    from_osv = advisory["repo"].startswith(osv.LABEL_PREFIX)
    from_list = advisory["repo"].startswith(cve.LABEL_PREFIX)
    return (
        0 if from_osv else 1 if from_list else 2,
        # One that was read back from the feed is only there in case there is no other.
        "published_description" not in advisory,
        -published_at(advisory).timestamp() if from_osv else detail_score(advisory),
        is_from_repository(advisory),
    )


def _fill_gaps(advisory: dict, copy: dict) -> dict:
    """An advisory with whatever it says nothing about taken from another copy of it."""
    filled = dict(advisory)
    for field in ("cve_id", "severity", "cwes"):
        # A rating of "unknown" is what a missing one becomes in the published feed.
        if copy.get(field) and filled.get(field) in (None, "", [], "unknown"):
            filled[field] = copy[field]
    if cvss_summary(copy) and not cvss_summary(filled):
        filled |= {key: copy.get(key) for key in ("cvss", "cvss_severities")}
    if affected_packages(copy) and not affected_packages(filled):
        filled["vulnerabilities"] = copy["vulnerabilities"]
    return filled


def merge_duplicates(copies: list[dict]) -> dict:
    """One record from several copies of an advisory: the best one's details, under
    the repository's identity if any copy came from a repository.

    The database copy is usually the fullest. Keeping its label too would split a
    project into one per package, and its date can be later, which would make an
    old advisory look new.
    """
    best, *others = sorted(copies, key=_preference, reverse=True)
    merged = dict(best)

    own = next((copy for copy in (best, *others) if is_from_repository(copy)), None)
    if own:
        merged |= {field: own[field] for field in IDENTITY_FIELDS if own.get(field)}

    for copy in others:
        merged = _fill_gaps(merged, copy)

    # Each distribution speaks for itself, so these are added up.
    fixes = [line for copy in (best, *others) for line in copy.get("distribution_fixes") or []]
    if fixes:
        merged["distribution_fixes"] = list(dict.fromkeys(fixes))

    return merged


def with_details_from_advisories(advisories: list[dict]) -> list[dict]:
    """Give each of CISA's entries the score and versions in the advisory for its CVE.

    CISA only says what is being attacked. That is when readers most need to know whether
    they are affected, and by then the advisory may be too old to be in the feed.
    """
    by_cve: dict[str, list[dict]] = {}
    for advisory in advisories:
        if advisory.get("cve_id") and not is_exploited(advisory):
            by_cve.setdefault(advisory["cve_id"], []).append(advisory)

    detailed = []
    for advisory in advisories:
        # Projects that share a library can each have an advisory for the same CVE, and
        # CISA's entry does not say which of them it is about.
        found = by_cve.get(advisory.get("cve_id") or "", []) if is_exploited(advisory) else []
        if len(found) == 1:
            copied = ("cvss", "cvss_severities", "vulnerabilities", "distribution_fixes")
            advisory = {key: found[0][key] for key in copied if found[0].get(key)} | advisory
        detailed.append(advisory)
    return detailed


def with_published_details(advisories: list[dict], published: list[dict] | None) -> list[dict]:
    """Keep the rating, score and versions that an item was published with, if it has none now.

    The CVE list is only read for its last few days. An advisory from somewhere else would
    lose what it got from there as soon as those were over. Any source can also be down.
    """
    earlier = {copy["ghsa_id"]: copy for copy in published or []}
    return [
        _fill_gaps(advisory, earlier[advisory["ghsa_id"]])
        if advisory["ghsa_id"] in earlier
        else advisory
        for advisory in advisories
    ]


def split_by_project(copies: list[dict]) -> list[list[dict]]:
    """Divide advisories for one vulnerability into the copies that each project has."""
    groups: list[list[dict]] = []
    unclear: list[dict] = []
    # Those that name their project most reliably go first, for the others to join.
    for copy in sorted(
        copies, key=lambda copy: (repository_of(copy) is None, not is_from_repository(copy))
    ):
        matches = [group for group in groups if may_be_same_project(group[0], copy)]
        exact = [group for group in matches if repository_of(group[0]) == repository_of(copy)]
        if not matches:
            groups.append([copy])
        elif exact or len(matches) == 1:
            (exact or matches)[0].append(copy)
        else:
            # Guessing could hide a project's advisory. A duplicate does less harm.
            unclear.append(copy)
    return [*groups, unclear] if unclear else groups


def deduplicate_advisories(advisories: list[dict]) -> list[dict]:
    """Collapse duplicates by GHSA ID, then by CVE ID across sources.

    A repository advisory and its database entry normally share a GHSA ID. The
    CVE pass catches one vulnerability published under two of them. Neither merges
    the advisories of different projects.
    """
    by_ghsa: dict[str, list[dict]] = {}
    for advisory in advisories:
        by_ghsa.setdefault(advisory["ghsa_id"], []).append(advisory)

    by_cve: dict[str, list[dict]] = {}
    unique: list[dict] = []
    for copies in by_ghsa.values():
        for group in split_by_project(copies):
            advisory = merge_duplicates(group)
            cve_id = advisory.get("cve_id")
            if cve_id and not is_exploited(advisory):
                by_cve.setdefault(cve_id, []).append(advisory)
            else:
                unique.append(advisory)

    for cve_id, copies in by_cve.items():
        for group in split_by_project(copies):
            merged = merge_duplicates(group)
            if len(group) > 1:
                log.info(
                    "%s all cover %s; publishing it as %s",
                    ", ".join(copy["ghsa_id"] for copy in group),
                    cve_id,
                    merged["ghsa_id"],
                )
            unique.append(merged)

    # One OSV record can cover several projects. If none of them has an advisory of its
    # own to show instead, it is still one item: readers tell items apart by ID.
    published: dict[str, list[dict]] = {}
    for advisory in unique:
        published.setdefault(advisory["ghsa_id"], []).append(advisory)
    return [merge_duplicates(copies) for copies in published.values()]


def aggregate_advisories(
    advisories: list[dict],
    max_items: int | None = None,
    max_age_days: int | None = None,
    min_per_project: int = 0,
    now: datetime | None = None,
) -> list[dict]:
    """Deduplicate, drop withdrawn advisories, sort newest first, and trim."""
    live = []
    for advisory in advisories:
        if advisory.get("withdrawn_at"):
            # GitHub retracted it; without this it stayed in the feed forever.
            log.info("Skipping withdrawn advisory %s", advisory.get("ghsa_id"))
            continue
        live.append(advisory)

    unique = with_details_from_advisories(deduplicate_advisories(live))
    ordered = sorted(unique, key=published_at, reverse=True)

    if max_age_days:
        cutoff = (now or datetime.now(UTC)) - timedelta(days=max_age_days)
        kept = [advisory for advisory in ordered if published_at(advisory) >= cutoff]
        if len(kept) < len(ordered):
            log.info(
                "Dropped %d advisories older than %d days", len(ordered) - len(kept), max_age_days
            )
        ordered = kept

    # Applied after sorting, so the newest advisories are the ones retained.
    if max_items is not None and len(ordered) > max_items:
        kept = ordered[:max_items]
        # A busy project can fill the feed on its own, so top up the quiet ones.
        # This adds rather than caps the busy ones: a cap would drop advisories
        # nobody has seen yet whenever a project publishes many at once.
        counts = Counter(advisory.get("repo") for advisory in kept)
        for advisory in ordered[max_items:]:
            # A wildcard is many projects under one label, so it is never quiet.
            if osv.is_wildcard(advisory["repo"]):
                continue
            if counts[advisory.get("repo")] < min_per_project:
                counts[advisory.get("repo")] += 1
                kept.append(advisory)
        log.info("Trimming feed from %d to %d items", len(ordered), len(kept))
        ordered = kept

    return ordered


def without_copies_from_failed_repositories(
    advisories: list[dict], failed: list[str]
) -> list[dict]:
    """Drop OSV's copies of advisories whose own repository could not be fetched.

    With nothing to merge into, an old advisory would appear under the later date
    of its CVE and look new. What was already published is kept separately.
    """
    repositories = {target.lower() for target in failed}
    return [a for a in advisories if a.get("published_by") not in repositories]


def published_to_keep(result: SourceResult, published: list[dict] | None) -> list[dict]:
    """Already-published advisories that this run could not fetch again.

    The feed is rebuilt from scratch every time. Without these, a failed target's
    advisories would vanish until its next successful fetch, and one that only
    lists its latest would lose each advisory as soon as it scrolled off.
    """
    published = published or []
    failed = [advisory for advisory in published if advisory["repo"] in result.failed]
    if failed:
        log.info("Keeping %d published advisories for targets that failed", len(failed))
    scrolled_off = [
        advisory
        for advisory in published
        if advisory["repo"] in result.oldest
        and published_at(advisory) <= result.oldest[advisory["repo"]]
    ]
    return failed + scrolled_off
