"""Advisories from a project's own RSS or Atom feed.

For projects that publish on their own site. It is the only place that has
Drupal's risk ratings, which come in each item's title:

    Key auth - Moderately critical - Access bypass - SA-CONTRIB-2026-0419

A feed lists only the latest items, so `SourceResult.oldest` records how far back
it went. Without that, whatever has scrolled off would look withdrawn.

Some projects also give notice here of a critical release that is still to come. PHP's
are among its other news, so a feed can be limited to one category.
"""

import logging
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html import escape
from html.parser import HTMLParser
from urllib.parse import urljoin
from xml.etree import ElementTree

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult
from vulnfeed.sources.http import get_with_retries

log = logging.getLogger("vulnfeed")

LABEL_PREFIX = "rss:"

ATOM = "{http://www.w3.org/2005/Atom}"

# Drupal has five levels. Its "critical" keeps that name here, so that an item and
# the advisory it links to say the same.
RATINGS = {
    "highly critical": "critical",
    "critical": "critical",
    "high": "high",
    "moderately critical": "medium",
    "moderate": "medium",
    "medium": "medium",
    "less critical": "low",
    "not critical": "low",
    "low": "low",
}

ADVISORY_ID = re.compile(r"\b(?!CVE-)[A-Z][A-Z-]*(?:-\d+){2,}\b")
CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b")

# Long lists of people at the end of every Drupal advisory.
SKIPPED_CLASSES = {
    "field-name-field-sa-reported-by",
    "field-name-field-sa-fixed-by",
    "field-name-field-sa-coordinated-by",
}
BLOCKS = {"p", "div", "ul", "ol", "pre", "blockquote", "table", "tr", "br"}
HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]<>#~|])")


class _MarkdownBuilder(HTMLParser):
    """Turns an item's HTML into Markdown.

    Advisories are Markdown everywhere else, and are rendered with HTML switched
    off. Converting keeps that guarantee, where passing HTML through would not.
    Only what helps in reading is kept: paragraphs, lists, links and code.
    """

    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.base_url = base_url
        self.text = ""
        self.lists: list[str] = []
        self.links: list[str] = []
        self.skipping = 0
        self.in_pre = False
        self.in_code = False
        self.in_label = False
        self.after_label = False

    def _break(self, separator: str = "\n\n") -> None:
        # "Affected versions:" and its value are separate blocks in Drupal's HTML.
        if self.text and not self.after_label:
            self.text = self.text.rstrip() + separator

    def _open_link(self, href: str) -> None:
        try:
            url = urljoin(self.base_url, href)
        except ValueError:
            # Such as http://[internal]/, from an exploit. Only its text is kept, as a
            # renderer would repair the address into that of some other host.
            return
        self.links.append(url.replace("<", "%3C").replace(">", "%3E"))
        self.text += "["

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        classes = set((values.get("class") or "").split())
        if self.skipping or classes & SKIPPED_CLASSES:
            # Skipped elements are all divs, so only those need counting.
            self.skipping += tag == "div"
            return

        if tag == "li":
            self.after_label = False
            marker = "1. " if self.lists and self.lists[-1] == "ol" else "- "
            self._break("\n")
            self.text += "   " * (len(self.lists) - 1) + marker
            # Its first paragraph belongs on the same line.
            self.after_label = True
            return
        if tag in ("ul", "ol"):
            nested = bool(self.lists)
            self.after_label = False
            self._break("\n" if nested else "\n\n")
            self.lists.append(tag)
        elif tag in BLOCKS or tag in HEADINGS:
            self._break()

        if tag in HEADINGS:
            self.text += "#### "
        elif tag == "pre":
            self.after_label = False
            self._break()
            self.text += "```\n"
            self.in_pre = True
        elif tag == "code" and not self.in_pre:
            self.text += "`"
            self.in_code = True
        elif tag == "a":
            self._open_link((values.get("href") or "").strip())
        elif "field-label" in classes:
            self.in_label = True

    def handle_endtag(self, tag: str) -> None:
        if self.skipping:
            self.skipping -= tag == "div"
            return

        if tag in ("ul", "ol") and self.lists:
            self.lists.pop()
            self.after_label = False
            self._break("\n" if self.lists else "\n\n")
        elif tag == "pre" and self.in_pre:
            self.text = self.text.rstrip() + "\n```\n\n"
            self.in_pre = False
        elif tag == "code" and self.in_code:
            self.text += "`"
            self.in_code = False
        elif tag == "a" and self.links:
            self.text += f"](<{self.links.pop()}>)"
        elif tag == "div" and self.in_label:
            self.in_label = False
            self.after_label = True
        elif tag in BLOCKS or tag in HEADINGS:
            self._break()

    def handle_data(self, data: str) -> None:
        if self.skipping:
            return
        if self.in_pre:
            self.text += data
            return
        data = re.sub(r"\s+", " ", data)
        if not self.text or self.text.endswith(("\n", " ")):
            data = data.lstrip()
        if data.strip():
            self.after_label = False
        # Inside a code span nothing is special except the backtick that ends it.
        self.text += data.replace("`", "") if self.in_code else MARKDOWN_SPECIAL.sub(r"\\\1", data)


def to_markdown(html: str, base_url: str) -> str:
    """An item's HTML as Markdown, with links made absolute."""
    builder = _MarkdownBuilder(base_url)
    builder.feed(html)
    builder.close()
    return builder.text.strip()


def _atom_html(entry: ElementTree.Element) -> str:
    """An Atom entry's text as HTML, which it can hold in three ways."""
    content = entry.find(f"{ATOM}content")
    if content is None:
        content = entry.find(f"{ATOM}summary")
    if content is None:
        return ""
    if content.get("type") == "xhtml":
        for element in content.iter():
            # Otherwise every tag is written with a prefix, as in <html:p>.
            element.tag = element.tag.rpartition("}")[2]
        return "".join(ElementTree.tostring(child, encoding="unicode") for child in content)
    text = content.text or ""
    return text if content.get("type") == "html" else escape(text)


def _from_atom(entry: ElementTree.Element) -> ElementTree.Element:
    """An Atom entry as the RSS item it would have been."""
    links = {link.get("rel", "alternate"): link.get("href") for link in entry.iter(f"{ATOM}link")}
    fields = {
        "title": entry.findtext(f"{ATOM}title"),
        # PHP's main link is to its front page, which the news soon leaves.
        "link": links.get("via") or links.get("alternate"),
        "description": _atom_html(entry),
        "guid": entry.findtext(f"{ATOM}id"),
        "pubDate": entry.findtext(f"{ATOM}published") or entry.findtext(f"{ATOM}updated"),
    }
    item = ElementTree.Element("item")
    for tag, text in fields.items():
        ElementTree.SubElement(item, tag).text = text
    for category in entry.iter(f"{ATOM}category"):
        ElementTree.SubElement(item, "category").text = category.get("term")
    return item


def fetch_items(url: str) -> list[ElementTree.Element]:
    """Fetch a feed's items. One without any is an error, as these are never empty."""
    root = ElementTree.fromstring(get_with_retries(url, headers={}).content)
    items = root.findall("channel/item") or [_from_atom(e) for e in root.findall(f"{ATOM}entry")]
    if not items:
        raise ValueError(f"{url} is not an RSS or Atom feed with items in it")
    return items


def _is_in_category(item: ElementTree.Element, category: str) -> bool:
    names = {(element.text or "").strip().lower() for element in item.findall("category")}
    return category.strip().lower() in names


def _advisory_id(title: str) -> str | None:
    """The project's own number for an advisory, if the title gives exactly one."""
    found = set(ADVISORY_ID.findall(title))
    if len(found) != 1:
        return None
    # OSV has Drupal's advisories too, as DRUPAL-CORE-… and DRUPAL-CONTRIB-….
    return re.sub(r"^SA-(?=CORE-|CONTRIB-)", "DRUPAL-", found.pop())


def _published_at(item: ElementTree.Element) -> str | None:
    date = item.findtext("pubDate") or ""
    # Atom's format, then RSS's.
    for parse in (datetime.fromisoformat, parsedate_to_datetime):
        try:
            return parse(date).astimezone(UTC).isoformat()
        except (TypeError, ValueError):
            continue
    return None


def normalise(item: ElementTree.Element, label: str) -> dict:
    """Bring a feed item into the shared advisory shape."""
    title = (item.findtext("title") or "").strip()
    link = (item.findtext("link") or "").strip()
    html = item.findtext("description") or ""
    # More than one could mean that others are only mentioned.
    cve_ids = set(CVE_ID.findall(f"{title} {html}"))

    return {
        # A guid is the last resort: Drupal's changed when its site moved.
        "ghsa_id": _advisory_id(title) or item.findtext("guid") or link or title,
        "cve_id": cve_ids.pop() if len(cve_ids) == 1 else None,
        "html_url": link if link.startswith(("https://", "http://")) else "",
        "summary": title,
        "description": to_markdown(html, link),
        # Never the first part, which is the name of the module or project.
        "severity": next(
            (
                RATINGS[part.strip().lower()]
                for part in title.split(" - ")[1:]
                if part.strip().lower() in RATINGS
            ),
            None,
        ),
        "published_at": _published_at(item),
        "repo": label,
    }


def fetch_advisories(feed_config: dict, token: str | None = None) -> SourceResult:
    """Fetch every feed in one `source: rss` config entry. The token is not for them."""
    result = SourceResult()

    for feed in entries(feed_config, "feeds"):
        label = feed_label(feed)
        try:
            items = fetch_items(feed["url"])
            if category := str(feed.get("category") or ""):
                items = [item for item in items if _is_in_category(item, category)]
                if not items:
                    result.record_warning(f"Nothing in {label} has the category {category!r}")
            advisories = result.normalise_all(label, items, normalise)
        except Exception as exc:
            result.record_failure(label, exc)
            continue

        dates = [advisory["published_at"] for advisory in advisories if advisory["published_at"]]
        if dates:
            result.oldest[label] = datetime.fromisoformat(min(dates))
        result.record_success(label, advisories)

    return result


def feed_label(feed: dict) -> str:
    """The origin label for one feed, from the name it is given in the config."""
    name = feed.get("name") or feed.get("url") if isinstance(feed, dict) else feed
    return f"{LABEL_PREFIX}{name}"
