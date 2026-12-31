import logging
import os
import re
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from html import escape, unescape
from string import Template
from typing import Any
from xml.etree import ElementTree

import yaml
from feedgen.entry import FeedEntry
from feedgen.feed import FeedGenerator
from markdown_it import MarkdownIt
from markdown_it.rules_core import StateCore
from markdown_it.token import Token

import notifications
import sources
import sources.ghsa
import sources.kev
import sources.osv
import sources.rss

log = logging.getLogger("vulnfeed")

# Retention defaults, applied when config.yaml has no `feed:` section so
# existing forks keep working untouched.
DEFAULT_MAX_ITEMS = 100
DEFAULT_MAX_AGE_DAYS: int | None = None
DEFAULT_MIN_PER_PROJECT = 0

# Advisories older than this are not announced when they first enter the feed.
# Raising max_items or min_per_project brings in old ones that are not news.
NOTIFY_WITHIN = timedelta(days=30)

# The sources that depend on GitHub's API.
GITHUB_SOURCES = {"github", "ghsa"}

# Sorts advisories with no usable publication time after every real one.
UNKNOWN_DATE = datetime.min.replace(tzinfo=UTC)

# Everything outside XML 1.0's character range. No escape exists for these, and
# lxml raises on them rather than dropping them.
XML_INVALID = re.compile("[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")

# The CVSS part of the metadata line in a published description, in each form
# _cvss_summary() writes: score and vector, score alone, or vector alone.
PUBLISHED_CVSS = re.compile(
    r"CVSS (?:(?P<score>\d+(?:\.\d+)?)(?: \((?P<vector>\S+)\))?|(?P<vector_only>CVSS:\S+))"
)


def load_config(config_path: str = "config.yaml") -> dict:
    with open(config_path) as config_file:
        config = yaml.safe_load(config_file)
    if not isinstance(config, dict):
        raise ValueError(f"{config_path} has no settings in it")
    # A section left blank is read as None. That means the same as leaving it out.
    return {section: value for section, value in config.items() if value is not None}


def feed_entries(config: dict) -> list[dict]:
    """The entries under `feeds:`, without any that are not a mapping."""
    return [feed for feed in sources.entries(config, "feeds") if isinstance(feed, dict)]


def _published_at(advisory: dict) -> datetime:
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


def detail_score(advisory: dict) -> int:
    """How much usable detail an advisory record carries.

    Used to pick a winner when the same vulnerability arrives from more than one
    source: the repository advisory and the global database entry for one CVE
    are rarely equally complete.
    """
    score = 0
    if advisory.get("cve_id"):
        score += 1
    if _cvss_summary(advisory):
        score += 1
    score += len(advisory.get("cwes") or [])
    score += len(_affected_packages(advisory))
    if advisory.get("description"):
        score += 1
    return score


# What an advisory is and where it came from, as opposed to what it says.
IDENTITY_FIELDS = ("ghsa_id", "html_url", "repo", "published_at")


def _is_from_repository(advisory: dict) -> bool:
    """Whether the project published this copy itself, going by its label.

    Other labels contain a colon (`composer:vendor/name`), which GitHub names
    cannot. The label is used because it is all that survives in the published
    feed, which is read back when a target fails.
    """
    return ":" not in advisory["repo"]


def _is_exploited(advisory: dict) -> bool:
    """Whether this is news of a vulnerability being used, not a copy of its advisory."""
    return advisory.get("severity") == sources.kev.EXPLOITED


def _preference(advisory: dict) -> tuple:
    """Sorts copies of an advisory by how good their details are.

    OSV comes last however many fields it has: its text is a one-paragraph
    summary of what the others say in full. Between OSV's own copies the first to
    be published wins, so that one arriving weeks later only fills in gaps and
    does not bring an advisory back as if it were new.
    """
    from_osv = advisory["repo"].startswith(sources.osv.LABEL_PREFIX)
    return (
        not from_osv,
        -_published_at(advisory).timestamp() if from_osv else detail_score(advisory),
        _is_from_repository(advisory),
    )


def merge_duplicates(copies: list[dict]) -> dict:
    """One record from several copies of an advisory: the best one's details, under
    the repository's identity if any copy came from a repository.

    The database copy is usually the fullest. Keeping its label too would split a
    project into one per package, and its date can be later, which would make an
    old advisory look new.
    """
    best, *others = sorted(copies, key=_preference, reverse=True)
    merged = dict(best)

    own = next((copy for copy in (best, *others) if _is_from_repository(copy)), None)
    if own:
        merged |= {field: own[field] for field in IDENTITY_FIELDS if own.get(field)}

    for copy in others:
        for field in ("cve_id", "severity", "cwes"):
            if copy.get(field) and not merged.get(field):
                merged[field] = copy[field]
        if _cvss_summary(copy) and not _cvss_summary(merged):
            merged |= {key: copy.get(key) for key in ("cvss", "cvss_severities")}

    return merged


def _repository(advisory: dict) -> str | None:
    """The repository an advisory is about, if its label names one: not for a package."""
    name = advisory["repo"].removeprefix(sources.osv.LABEL_PREFIX).lower()
    return None if ":" in name else name or None


def _may_be_same_project(one: dict, other: dict) -> bool:
    """Whether two advisories for one CVE could be copies, going by their labels.

    Projects that share a library can each publish an advisory for the same CVE. What two
    repositories published themselves is never a copy. For OSV's records only the owner
    has to match, because it also files them under mirrors: WordPress/WordPress is the
    same project as WordPress/wordpress-develop. A package could belong to any project.
    """
    first, second = _repository(one), _repository(other)
    if first is None or second is None or first == second:
        return True
    if _is_from_repository(one) and _is_from_repository(other):
        return False
    return first.rpartition("/")[0] == second.rpartition("/")[0]


def split_by_project(copies: list[dict]) -> list[list[dict]]:
    """Divide advisories for one vulnerability into the copies that each project has."""
    groups: list[list[dict]] = []
    unclear: list[dict] = []
    # Those that name their project most reliably go first, for the others to join.
    for copy in sorted(
        copies, key=lambda copy: (_repository(copy) is None, not _is_from_repository(copy))
    ):
        matches = [group for group in groups if _may_be_same_project(group[0], copy)]
        exact = [group for group in matches if _repository(group[0]) == _repository(copy)]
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
            if cve_id and not _is_exploited(advisory):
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

    ordered = sorted(deduplicate_advisories(live), key=_published_at, reverse=True)

    if max_age_days:
        cutoff = (now or datetime.now(UTC)) - timedelta(days=max_age_days)
        kept = [advisory for advisory in ordered if _published_at(advisory) >= cutoff]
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
            if sources.osv.is_wildcard(advisory["repo"]):
                continue
            if counts[advisory.get("repo")] < min_per_project:
                counts[advisory.get("repo")] += 1
                kept.append(advisory)
        log.info("Trimming feed from %d to %d items", len(ordered), len(kept))
        ordered = kept

    return ordered


def feed_limits(config: dict) -> tuple[int | None, int | None, int]:
    """Read retention limits from the optional `feed:` config section."""
    feed_config = config.get("feed") or {}
    return (
        feed_config.get("max_items", DEFAULT_MAX_ITEMS),
        feed_config.get("max_age_days", DEFAULT_MAX_AGE_DAYS),
        feed_config.get("min_per_project") or DEFAULT_MIN_PER_PROJECT,
    )


def _cvss_summary(advisory: dict) -> str | None:
    """Human-readable CVSS score and vector, from either shape the API uses."""
    cvss = advisory.get("cvss") or {}
    score = cvss.get("score")
    vector = cvss.get("vector_string")

    if score is None and not vector:
        severities = advisory.get("cvss_severities") or {}
        for key in ("cvss_v4", "cvss_v3"):
            candidate = severities.get(key) or {}
            if candidate.get("score") is not None or candidate.get("vector_string"):
                score, vector = candidate.get("score"), candidate.get("vector_string")
                break

    if score is not None and vector:
        return f"CVSS {score} ({vector})"
    if score is not None:
        return f"CVSS {score}"
    if vector:
        return f"CVSS {vector}"
    return None


def _affected_packages(advisory: dict) -> list[str]:
    """One line per affected package: ecosystem/name, range, and patched version."""
    lines = []
    for vulnerability in advisory.get("vulnerabilities") or []:
        package = vulnerability.get("package") or {}
        name = package.get("name")
        if not name:
            continue

        ecosystem = package.get("ecosystem")
        line = f"{ecosystem}/{name}" if ecosystem else name

        version_range = vulnerability.get("vulnerable_version_range")
        if version_range:
            line = f"{line} {version_range}"

        # Repository advisories use patched_versions (a string); the global
        # advisory database uses first_patched_version (sometimes an object).
        patched = vulnerability.get("patched_versions") or vulnerability.get(
            "first_patched_version"
        )
        if isinstance(patched, dict):
            patched = patched.get("identifier")
        if patched:
            line = f"{line} (patched: {patched})"

        lines.append(line)
    return lines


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

    cvss = _cvss_summary(advisory)
    if cvss:
        facts.append(cvss)

    cwes = [cwe.get("cwe_id") for cwe in advisory.get("cwes") or [] if cwe.get("cwe_id")]
    if cwes:
        facts.append(", ".join(cwes))

    blocks = []
    if facts:
        blocks.append(f"<p>{escape(' · '.join(facts))}</p>\n")

    affected = _affected_packages(advisory)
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


def _build_entry(advisory: dict) -> FeedEntry:
    entry = FeedEntry()
    entry.id(advisory["ghsa_id"])
    entry.title(advisory_title(advisory))
    entry.link(href=advisory["html_url"])
    entry.description(describe_advisory(advisory))
    entry.guid(advisory["ghsa_id"], permalink=False)

    published = _published_at(advisory)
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
        fg.add_entry(_build_entry(advisory), order="append")

    return fg.rss_str(pretty=True)


TEMPLATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")

SEVERITY_CLASSES = frozenset({sources.kev.EXPLOITED, "critical", "high", "medium", "low"})


def _load_template(name: str) -> Template:
    with open(os.path.join(TEMPLATE_PATH, name)) as template_file:
        return Template(template_file.read())


def _format_date(advisory: dict) -> str:
    published = _published_at(advisory)
    if published == UNKNOWN_DATE:
        return "date unknown"
    return published.strftime("%-d %b %Y")


def _render_advisory(advisory: dict) -> str:
    severity = (advisory.get("severity") or "unknown").lower()
    badge_class = severity if severity in SEVERITY_CLASSES else "unknown"

    meta = [_format_date(advisory)]
    if advisory.get("cve_id"):
        meta.append(escape(advisory["cve_id"]))
    cvss = _cvss_summary(advisory)
    if cvss:
        meta.append(escape(cvss))

    meta_spans = "".join(f"<span>{part}</span>" for part in meta)

    return (
        '    <li class="advisory">\n'
        '      <div class="advisory-head">\n'
        f'        <span class="badge {badge_class}">{escape(severity.upper())}</span>\n'
        f'        <span class="origin">{escape(advisory.get("repo", ""))}</span>\n'
        "      </div>\n"
        f'      <a class="summary" href="{escape(advisory.get("html_url", ""))}">'
        f"{escape(advisory.get('summary', 'Untitled advisory'))}</a>\n"
        f'      <div class="advisory-meta">{meta_spans}</div>\n'
        "    </li>"
    )


def _render_advisories(advisories: list[dict] | None) -> str:
    if advisories is None:
        return (
            '  <p class="empty">The feed has not been generated yet. '
            "It is rebuilt every two hours by GitHub Actions.</p>"
        )
    if not advisories:
        return '  <p class="empty">No advisories are currently published.</p>'

    items = "\n".join(_render_advisory(advisory) for advisory in advisories)
    return f'  <ul class="advisories">\n{items}\n  </ul>'


def _render_targets(config: dict) -> str:
    """List what each configured source watches, whichever sources are in use."""
    groups = []
    for feed in feed_entries(config):
        source = feed.get("source")
        if source == "github":
            targets = [str(repo) for repo in sources.entries(feed, "repos")]
            heading = "Repository security advisories"
        elif source == "ghsa":
            packages = sources.entries(feed, "packages")
            targets = [sources.ghsa.package_label(package) for package in packages]
            heading = "Advisory database, by package"
        elif source == "osv":
            targets = [sources.osv.repository_name(repo) for repo in sources.entries(feed, "repos")]
            packages = sources.entries(feed, "packages")
            targets += [sources.osv.package_name(package) for package in packages]
            heading = "CVEs from OSV.dev, by repository or package"
        elif source == "kev":
            targets = [str(product) for product in sources.entries(feed, "products")]
            heading = "Known exploited vulnerabilities, by product"
        elif source == "rss":
            labels = [sources.rss.feed_label(item) for item in sources.entries(feed, "feeds")]
            targets = [label.removeprefix(sources.rss.LABEL_PREFIX) for label in labels]
            heading = "Projects' own advisory feeds"
        else:
            continue

        if not targets:
            continue

        listed = "\n".join(f"    <li>{escape(target)}</li>" for target in targets)
        groups.append(f'  <p>{escape(heading)}</p>\n  <ul class="targets">\n{listed}\n  </ul>')

    return "\n".join(groups) if groups else "  <p>Nothing is configured.</p>"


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
            _build_entry(advisory).rss_entry()
            _render_advisory(advisory)
        except Exception as exc:
            log.error(
                "Leaving out advisory %s, which cannot be rendered: %r",
                advisory.get("ghsa_id"),
                exc,
            )
            continue
        renderable.append(advisory)
    return renderable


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


def generate_index(
    config: dict, advisories: list[dict] | None = None, updated: datetime | None = None
) -> str:
    """Render the published landing page.

    `updated` is when the advisories were fetched, which is not always now. It is left
    out of the page if unknown, because a wrong time could hide that updates stopped.

    `advisories` is None when the page is rebuilt without fetching (--index-only),
    which renders a placeholder rather than claiming there are no advisories.
    """
    site = config.get("site", {})
    site_url = site.get("url", "")
    feed_url = f"{site_url}/feed.xml" if site_url else "feed.xml"

    if advisories is None:
        status_line = "Rebuilt every two hours by GitHub Actions."
        heading = "Latest advisories"
    else:
        status_line = f"{len(advisories)} advisories"
        if updated:
            when = updated.astimezone(UTC).strftime("%-d %b %Y at %H:%M UTC")
            status_line += f", last updated {when}"
        status_line += "."
        heading = f"Latest advisories ({len(advisories)})"

    return _load_template("index.html").substitute(
        feed_href=escape(feed_url),
        feed_url=escape(feed_url),
        github_url=escape(site.get("github", "")),
        status_line=escape(status_line),
        advisories_heading=escape(heading),
        advisory_items=_render_advisories(advisories),
        target_items=_render_targets(config),
    )


def collect_advisories(config: dict, token: str | None = None) -> sources.SourceResult:
    """Fetch advisories from every configured source.

    Dispatch is a registry lookup rather than an if/elif chain, so a new source
    is a new module plus a registry entry. Each source isolates failures across
    its own targets.
    """
    combined = sources.SourceResult()

    for feed in sources.entries(config, "feeds"):
        if not isinstance(feed, dict):
            log.error("Skipping %r in config; a feed entry needs a source and its targets", feed)
            combined.failed.append(f"feed entry {feed!r}")
            continue

        name = feed.get("source")
        fetch = sources.get_source(name)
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


def reachable(config: dict, result: sources.SourceResult) -> bool:
    """Whether enough was fetched to publish: something from GitHub, if it is used.

    GitHub supplies most of the feed. If a bad token or an outage took all of it,
    another source still working must not make the run look healthy.
    """
    configured = {feed.get("source") for feed in feed_entries(config)}
    needed = configured & GITHUB_SOURCES or configured
    return bool(needed & result.working)


def without_copies_from_failed_repositories(
    advisories: list[dict], failed: list[str]
) -> list[dict]:
    """Drop OSV's copies of advisories whose own repository could not be fetched.

    With nothing to merge into, an old advisory would appear under the later date
    of its CVE and look new. What was already published is kept separately.
    """
    repositories = {target.lower() for target in failed}
    return [a for a in advisories if a.get("published_by") not in repositories]


def published_to_keep(result: sources.SourceResult, published: list[dict] | None) -> list[dict]:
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
        and _published_at(advisory) <= result.oldest[advisory["repo"]]
    ]
    return failed + scrolled_off


def _is_same_advisory(advisory: dict, published: dict) -> bool:
    """Whether a published advisory is an earlier version of this one, by ID or CVE."""
    if advisory["ghsa_id"] == published["ghsa_id"]:
        return True
    # That a CVE is exploited and that it has an advisory are separate news.
    if _is_exploited(advisory) or _is_exploited(published):
        return False
    return (
        bool(advisory.get("cve_id"))
        and advisory["cve_id"] == published.get("cve_id")
        and _may_be_same_project(advisory, published)
    )


def advisories_to_announce(
    current: list[dict], previous: list[dict] | None, settings: notifications.Settings
) -> list[dict]:
    """Advisories in the feed that call for an alert, and did not when last published.

    The published feed is the only record of what has been seen, and it is only
    replaced by a run that succeeds, so a failed or skipped run loses nothing.
    With no earlier feed everything would look new, so nothing is.

    An advisory that was there but not covered by the settings is news once its severity
    is raised far enough, or an unrated wildcard match gets its first rating. These have
    `previous_severity` set. Both versions are held to today's settings, so that changing
    them announces nothing.
    """
    if previous is None:
        return []

    cutoff = datetime.now(UTC) - NOTIFY_WITHIN
    found = []
    for advisory in filter(settings.covers, current):
        earlier = [copy for copy in previous if _is_same_advisory(advisory, copy)]
        if any(settings.covers(copy) for copy in earlier):
            continue
        if not earlier:
            if _published_at(advisory) >= cutoff:
                found.append(advisory)
        elif notifications.is_rated(advisory):
            # Unrated here means that the source of its rating is missing, not that it rose.
            found.append({**advisory, "previous_severity": earlier[0]["severity"]})
    return found


def notify(
    config: dict,
    current: list[dict],
    previous: list[dict] | None,
    webhook_url: str | None,
    dry_run: bool,
) -> list[str]:
    """Send any alerts, if configured to. Returns any problems, never raises them:
    by now the feed is ready, and an alert is no reason to lose it."""
    try:
        settings = notifications.load_settings(config)
    except ValueError as exc:
        return [f"Notifications are off: {exc}"]
    if settings is None:
        return []

    matching = advisories_to_announce(current, previous, settings)
    if dry_run:
        for advisory in matching:
            log.info("Dry run: would notify about %s", advisory["ghsa_id"])
        return []
    webhook_url = (webhook_url or "").strip()
    if not webhook_url:
        return [f"Notifications are off: {notifications.WEBHOOK_URL_VARIABLE} is not set"]

    problems = [
        notifications.send(advisory, advisory_title(advisory), settings, webhook_url)
        for advisory in matching
    ]
    return [problem for problem in problems if problem]


def send_test_alert(config: dict, webhook_url: str | None, summary_path: str | None) -> int:
    """Send one message labelled as a test. Returns a process exit code.

    An alert that cannot be delivered does not fail a normal run, and there may be none
    to send for days. This is how to find out that the webhook works.
    """
    advisory = {
        "ghsa_id": "TEST-ALERT",
        "html_url": config.get("site", {}).get("url") or "https://example.org",
        "summary": "Alerts are working. This is not a vulnerability, and there is nothing to do.",
        "severity": "test",
        "repo": "VulnFeed",
    }
    webhook_url = (webhook_url or "").strip()
    problem: str | None
    try:
        settings = notifications.load_settings(config)
    except ValueError as exc:
        problem = f"Notifications are off: {exc}"
    else:
        if settings is None:
            problem = "Notifications are off: the config has no notifications section"
        elif not webhook_url:
            problem = f"Notifications are off: {notifications.WEBHOOK_URL_VARIABLE} is not set"
        else:
            problem = notifications.send(advisory, advisory_title(advisory), settings, webhook_url)

    if problem:
        log.error("%s", problem)
    if summary_path:
        outcome = problem or "The webhook accepted it. Check that it is in the channel."
        with open(summary_path, "a") as summary_file:
            summary_file.write(f"## Test alert {'failed' if problem else 'sent'}\n\n{outcome}\n")
    return 1 if problem else 0


def run_summary(result: sources.SourceResult, advisories: list[dict]) -> str:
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


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Generate the aggregated security advisory feed.")
    parser.add_argument("--config", default="config.yaml", help="path to the config file")
    parser.add_argument("--output", default="public/feed.xml", help="path to write the RSS feed to")
    parser.add_argument(
        "--index-only", action="store_true", help="regenerate index.html without fetching"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="fetch and report counts without writing any file"
    )
    parser.add_argument(
        "--test-alert", action="store_true", help="send a test message to the webhook, and stop"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    args = parser.parse_args()

    sys.exit(
        main(
            config_path=args.config,
            output_path=args.output,
            token=os.getenv("GITHUB_TOKEN"),
            index_only=args.index_only,
            dry_run=args.dry_run,
            verbose=args.verbose,
            summary_path=os.getenv("GITHUB_STEP_SUMMARY"),
            webhook_url=os.getenv(notifications.WEBHOOK_URL_VARIABLE),
            test_alert=args.test_alert,
        )
    )
