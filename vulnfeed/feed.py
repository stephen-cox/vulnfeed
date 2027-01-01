"""Writing the RSS feed, and reading back the one that was last published.

Both are here because the reader relies on the exact format that the writer produces.
"""

import logging
import os
import re
from datetime import datetime
from email.utils import parsedate_to_datetime
from html import escape, unescape
from xml.etree import ElementTree

from feedgen.entry import FeedEntry
from feedgen.feed import FeedGenerator
from markdown_it import MarkdownIt
from markdown_it.rules_core import StateCore
from markdown_it.token import Token

from vulnfeed.advisory import UNKNOWN_DATE, affected_packages, cvss_summary, published_at

log = logging.getLogger("vulnfeed")

# GitHub turns these into a collapsible section. With any other attribute they
# are more likely part of a quoted exploit, so those are left to be shown.
DISCLOSURE_TAG = re.compile(r"</?(?:details|summary)(?:\s+open)?\s*>", re.IGNORECASE)


def _hide_disclosure_tags(state: StateCore) -> None:
    """Drop <details> and <summary> tags from body text, keeping what they wrap."""
    kept: list[Token] = []
    skip_closing = False
    for token in state.tokens:
        if skip_closing:
            skip_closing = False
            continue

        tags = 0
        for child in token.children or []:
            if child.type == "text":
                child.content, count = DISCLOSURE_TAG.subn("", child.content)
                tags += count

        # A paragraph or heading that held nothing else would be left empty.
        emptied = tags and not any(
            child.content.strip() or child.type not in ("text", "softbreak")
            for child in token.children or []
        )
        if emptied and kept[-1].type in ("paragraph_open", "heading_open"):
            kept.pop()
            skip_closing = True
            continue
        kept.append(token)
    state.tokens = kept


def _markdown_renderer() -> MarkdownIt:
    """Markdown as GitHub writes it, with any HTML in the source shown as text.

    Advisories quote exploits, and RSS readers render the result, so nothing
    from the source may reach them as markup. The renderer also refuses links
    with unsafe schemes such as `javascript:`.
    """
    markdown = MarkdownIt("commonmark", {"html": False, "linkify": True})
    markdown.enable(["table", "strikethrough", "linkify"])
    assert markdown.linkify is not None
    # Only link what is written as a URL. Guessing would turn file names such as
    # setup.py and run.sh into links to whoever owns those domains.
    markdown.linkify.set({"fuzzy_link": False, "fuzzy_email": False, "fuzzy_ip": False})
    # Before text_join, which merges escaped tags (`\\<details>`) into plain text.
    markdown.core.ruler.before("text_join", "hide_disclosure_tags", _hide_disclosure_tags)
    return markdown


MARKDOWN = _markdown_renderer()


def describe_advisory(advisory: dict) -> str:
    """Advisory body as HTML, prefixed with a metadata block.

    RSS readers treat a description as HTML, so publishing the Markdown GitHub
    returns collapsed its formatting and hid anything that looked like a tag.
    Every field here is optional and absent ones are omitted.
    """
    if "published_description" in advisory:
        # Read back from a published feed, so it already has its metadata block.
        return advisory["published_description"]

    facts = []
    if advisory.get("cve_id"):
        facts.append(advisory["cve_id"])

    cvss = cvss_summary(advisory)
    if cvss:
        facts.append(cvss)

    cwes = [cwe.get("cwe_id") for cwe in advisory.get("cwes") or [] if cwe.get("cwe_id")]
    if cwes:
        facts.append(", ".join(cwes))

    blocks = []
    if facts:
        blocks.append(f"<p>{escape(' · '.join(facts))}</p>\n")

    affected = affected_packages(advisory)
    if affected:
        items = "\n".join(f"<li>{escape(line)}</li>" for line in affected)
        blocks.append(f"<p>Affected:</p>\n<ul>\n{items}\n</ul>\n")

    if blocks:
        blocks.append("<hr />\n")

    body = advisory.get("description") or advisory.get("summary") or ""
    return "".join(blocks) + MARKDOWN.render(body)


def advisory_title(advisory: dict) -> str:
    severity = (advisory.get("severity") or "unknown").upper()
    repo = advisory.get("repo", "")
    title = f"[{severity}] {repo} — {advisory['summary']}"
    if advisory.get("cve_id"):
        title = f"{title} ({advisory['cve_id']})"
    return title


def build_entry(advisory: dict) -> FeedEntry:
    entry = FeedEntry()
    entry.id(advisory["ghsa_id"])
    entry.title(advisory_title(advisory))
    entry.link(href=advisory["html_url"])
    entry.description(describe_advisory(advisory))
    entry.guid(advisory["ghsa_id"], permalink=False)

    published = published_at(advisory)
    if published != UNKNOWN_DATE:
        entry.published(published)

    categories = [{"term": (advisory.get("severity") or "unknown").upper()}]
    if advisory.get("repo"):
        categories.append({"term": advisory["repo"]})
    entry.category(categories)

    return entry


def generate_feed(advisories: list[dict], feed_url: str = "") -> bytes:
    fg = FeedGenerator()
    fg.id(feed_url or "https://github.com/vulnfeed")
    fg.title("VulnFeed — Security Advisories")
    fg.link(href=feed_url or "https://vulnfeed", rel="self")
    fg.description("Aggregated security advisories for open source projects")

    for advisory in advisories:
        fg.add_entry(build_entry(advisory), order="append")

    return fg.rss_str(pretty=True)


# The CVSS part of the metadata line in a published description, in each form
# cvss_summary() writes: score and vector, score alone, or vector alone.
PUBLISHED_CVSS = re.compile(
    r"CVSS (?:(?P<score>\d+(?:\.\d+)?)(?: \((?P<vector>\S+)\))?|(?P<vector_only>CVSS:\S+))"
)


def _published_cvss(description: str) -> dict | None:
    """Recover the CVSS score from the metadata line describe_advisory() writes.

    Feeds published before descriptions were HTML have the same line without tags.
    """
    line = description.partition("\n")[0].removeprefix("<p>").removesuffix("</p>")
    for fact in unescape(line).split(" · "):
        match = PUBLISHED_CVSS.fullmatch(fact)
        if match:
            return {
                "score": match["score"],
                "vector_string": match["vector"] or match["vector_only"],
            }
    return None


def _read_channel(feed_path: str) -> ElementTree.Element | None:
    """The contents of a published feed, or None if there is none that can be read."""
    if not os.path.exists(feed_path):
        return None
    try:
        return ElementTree.parse(feed_path).getroot().find("channel")
    except ElementTree.ParseError as exc:
        log.warning(
            "Could not parse %s (%s); rendering the page without advisories", feed_path, exc
        )
        return None


def read_build_time(feed_path: str) -> datetime | None:
    """When a published feed was built, or None if that is not known."""
    channel = _read_channel(feed_path)
    if channel is None:
        return None
    try:
        return parsedate_to_datetime(channel.findtext("lastBuildDate") or "")
    except (TypeError, ValueError):
        return None


def read_published_advisories(feed_path: str) -> list[dict] | None:
    """Recover the advisory list from an already-published feed.

    `--index-only` runs on every push and does not fetch. Without this it would
    rebuild the page with an empty list and wipe the advisories until the next
    scheduled run. The committed feed is the record of what is published, and
    since this module also writes it, its title format can be parsed back
    reliably. A full run also uses it, to keep advisories for failed targets.

    Returns None when there is no feed to read.
    """
    channel = _read_channel(feed_path)
    if channel is None:
        return None

    advisories = []
    for item in channel.findall("item"):
        categories = [category.text or "" for category in item.findall("category")]
        severity = categories[0] if categories else "UNKNOWN"
        repo = categories[1] if len(categories) > 1 else ""

        title = (item.findtext("title") or "").strip()
        summary = title
        prefix = f"[{severity}] {repo} — "
        if summary.startswith(prefix):
            summary = summary[len(prefix) :]

        cve_id = None
        if summary.endswith(")") and " (CVE-" in summary:
            summary, _, trailing = summary.rpartition(" (")
            cve_id = trailing[:-1]

        description = item.findtext("description") or ""
        advisories.append(
            {
                "ghsa_id": item.findtext("guid") or "",
                "html_url": item.findtext("link") or "",
                "summary": summary,
                "severity": severity.lower(),
                "published_at": item.findtext("pubDate"),
                "repo": repo,
                "cve_id": cve_id,
                "cvss": _published_cvss(description),
                "published_description": description,
            }
        )

    return advisories
