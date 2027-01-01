"""One run, from fetching advisories to publishing them and sending alerts."""

import logging
import os
import re
from datetime import UTC, datetime
from typing import Any

from vulnfeed.aggregate import (
    aggregate_advisories,
    published_to_keep,
    with_published_details,
    without_copies_from_failed_repositories,
)
from vulnfeed.config import entries, feed_entries, feed_limits, load_config
from vulnfeed.feed import build_entry, generate_feed, read_build_time, read_published_advisories
from vulnfeed.notifications import notify, send_test_alert
from vulnfeed.page import generate_index, render_advisory
from vulnfeed.sources import SourceResult, get_source

log = logging.getLogger("vulnfeed")

# The sources that depend on GitHub's API.
GITHUB_SOURCES = {"github", "ghsa"}


def collect_advisories(config: dict, token: str | None = None) -> SourceResult:
    """Fetch advisories from every configured source.

    Dispatch is a registry lookup rather than an if/elif chain, so a new source
    is a new module plus a registry entry. Each source isolates failures across
    its own targets.
    """
    combined = SourceResult()

    for feed in entries(config, "feeds"):
        if not isinstance(feed, dict):
            log.error("Skipping %r in config; a feed entry needs a source and its targets", feed)
            combined.failed.append(f"feed entry {feed!r}")
            continue

        name = feed.get("source")
        fetch = get_source(name)
        if fetch is None:
            # Previously a bare `continue`, which silently ignored typos.
            log.error("Unsupported source %r in config; skipping this feed entry", name)
            combined.failed.append(f"unsupported source {name!r}")
            continue

        fetched = fetch(feed, token=token)
        if not fetched.succeeded and not fetched.failed:
            # Usually a misspelled key, such as `repo:` for `repos:`.
            log.error("The %s entry in config lists nothing to fetch; check its keys", name)
            fetched.failed.append(f"{name} entry with nothing to fetch")
        if fetched.succeeded:
            combined.working.add(feed["source"])
        combined.merge(fetched)

    return combined


def reachable(config: dict, result: SourceResult) -> bool:
    """Whether enough was fetched to publish: something from GitHub, if it is used.

    GitHub supplies most of the feed. If a bad token or an outage took all of it,
    another source still working must not make the run look healthy.
    """
    configured = {feed.get("source") for feed in feed_entries(config)}
    needed = configured & GITHUB_SOURCES or configured
    return bool(needed & result.working)


# Everything outside XML 1.0's character range. No escape exists for these, and
# lxml raises on them rather than dropping them.
XML_INVALID = re.compile("[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _strip_xml_invalid(value: Any) -> Any:
    """Remove characters XML cannot hold from every string in a JSON value."""
    if isinstance(value, str):
        return XML_INVALID.sub("", value)
    if isinstance(value, list):
        return [_strip_xml_invalid(item) for item in value]
    if isinstance(value, dict):
        return {key: _strip_xml_invalid(item) for key, item in value.items()}
    return value


def renderable_advisories(advisories: list[dict]) -> list[dict]:
    """Clean each advisory, leaving out any that still cannot be rendered.

    One malformed record used to abort the run, and because it was fetched again
    every night the feed stayed frozen until it aged out. Checked against both
    outputs so the feed and the page always list the same advisories.
    """
    renderable = []
    for raw in advisories:
        advisory = _strip_xml_invalid(raw)
        try:
            build_entry(advisory).rss_entry()
            render_advisory(advisory)
        except Exception as exc:
            log.error(
                "Leaving out advisory %s, which cannot be rendered: %r",
                advisory.get("ghsa_id"),
                exc,
            )
            continue
        renderable.append(advisory)
    return renderable


def run_summary(result: SourceResult, advisories: list[dict]) -> str:
    """Markdown for the Actions run page, where a partial failure still looks green."""
    kept = sum(advisory["repo"] in result.failed for advisory in advisories)
    lines = [
        "## VulnFeed",
        "",
        f"- Advisories published: {len(advisories)}",
        f"- Targets fetched: {len(result.succeeded)}",
    ]
    if result.failed:
        lines += ["", f"### Failed targets ({len(result.failed)})", ""]
        lines += [f"- `{target}`" for target in result.failed]
        lines += ["", f"{kept} previously published advisories were kept for these targets."]
    if result.warnings:
        lines += ["", f"### Warnings ({len(result.warnings)})", ""]
        lines += [f"- {warning}" for warning in result.warnings]
    return "\n".join(lines) + "\n"


def main(
    config_path: str = "config.yaml",
    output_path: str = "public/feed.xml",
    token: str | None = None,
    index_only: bool = False,
    dry_run: bool = False,
    verbose: bool = False,
    summary_path: str | None = None,
    webhook_url: str | None = None,
    test_alert: bool = False,
) -> int:
    """Generate the feed and index. Returns a process exit code."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO, format="%(levelname)s %(message)s"
    )

    config = load_config(config_path)
    if test_alert:
        return send_test_alert(config, webhook_url, summary_path)

    output_dir = os.path.dirname(output_path) or "."
    index_path = os.path.join(output_dir, "index.html")

    if index_only:
        if not dry_run:
            os.makedirs(output_dir, exist_ok=True)
            # No fetch happens here, so reuse whatever the last run published
            # rather than rebuilding the page with an empty advisory list.
            published = read_published_advisories(output_path)
            updated = read_build_time(output_path)
            with open(index_path, "w") as f:
                f.write(generate_index(config, published, updated))
        return 0

    result = collect_advisories(config, token=token)
    repo_count = len(result.succeeded) + len(result.failed)

    log.info(
        "%d advisories from %d repos (%d succeeded, %d failed)",
        len(result.advisories),
        repo_count,
        len(result.succeeded),
        len(result.failed),
    )
    if result.failed:
        log.warning("Repos that failed: %s", ", ".join(result.failed))

    if not reachable(config, result):
        # Points at a systemic problem — a bad token, an API outage, no network,
        # or a config that names nothing valid. Leave the published feed alone
        # rather than replacing it with an empty one.
        log.error("Nothing useful could be fetched; leaving %s unchanged", output_path)
        return 1

    if not result.advisories:
        # Legitimate for a config watching quiet repos, so not an error.
        log.warning("No advisories found across %d repos", len(result.succeeded))

    site_url = config.get("site", {}).get("url", "")
    feed_url = f"{site_url}/feed.xml" if site_url else ""

    fetched = without_copies_from_failed_repositories(result.advisories, result.failed)
    advisories = renderable_advisories(fetched)
    if fetched and not advisories:
        # Every record failing points at a changed API or a bug here rather than
        # bad data, so skipping them all would publish an empty feed.
        log.error("No advisory could be rendered; leaving %s unchanged", output_path)
        return 1

    # Read before it is overwritten below.
    published = read_published_advisories(output_path)

    # Added last so that deduplication prefers a fresh record of equal detail.
    advisories += published_to_keep(result, published)

    max_items, max_age_days, min_per_project = feed_limits(config)
    aggregated = aggregate_advisories(
        advisories,
        max_items=max_items,
        max_age_days=max_age_days,
        min_per_project=min_per_project,
    )
    aggregated = with_published_details(aggregated, published)

    if dry_run:
        log.info("Dry run: would write %d advisories to %s", len(aggregated), output_path)
    else:
        os.makedirs(output_dir, exist_ok=True)

        feed_xml = generate_feed(aggregated, feed_url=feed_url)
        with open(output_path, "wb") as output_file:
            output_file.write(feed_xml)

        with open(index_path, "w") as index_file:
            index_file.write(generate_index(config, aggregated, datetime.now(UTC)))

        log.info("Wrote %d advisories to %s", len(aggregated), output_path)

    for problem in notify(config, aggregated, published, webhook_url, dry_run):
        result.record_warning(problem)

    if summary_path:
        with open(summary_path, "a") as summary_file:
            summary_file.write(run_summary(result, aggregated))

    return 0
