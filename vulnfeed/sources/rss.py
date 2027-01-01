"""Advisories from a project's own feed, in RSS, Atom or JSON.

For projects that publish on their own site, where an advisory appears first. It is
the only place that has Drupal's risk ratings, which come in each item's title:

    Key auth - Moderately critical - Access bypass - SA-CONTRIB-2026-0419

Others give a CVSS vector or a severity in the text, or in fields of their own.

A feed lists only the latest items, so `SourceResult.oldest` records how far back
it went. Without that, whatever has scrolled off would look withdrawn.

Some projects also give notice here of a critical release that is still to come. PHP's
are among its other news, so a feed can be limited to one category, or to the items
with some text in their title.
"""

import json
import logging
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from functools import partial
from html import escape, unescape
from html.parser import HTMLParser
from urllib.parse import urljoin
from xml.etree import ElementTree

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult, osv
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
    "important": "high",
    "moderately critical": "medium",
    "moderate": "medium",
    "medium": "medium",
    "less critical": "low",
    "not critical": "low",
    "low": "low",
}

ADVISORY_ID = re.compile(
    r"\b(?!CVE-)[A-Z][A-Z-]*(?:-\d+){2,}\b(?!-)"
    r"|\bESA-\d{4}-[0-9a-z]{4}-[0-9a-z]{4}\b"  # Elastic's
    r"|\bVSV\d{5}\b"  # Varnish's
)
CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
CVSS_VECTOR = re.compile(r"\bCVSS:(?:3\.[01]|4\.0)/[A-Za-z:/]+")
# As a label: "Severity: high", or a heading with the rating under it.
SEVERITY_LABEL = re.compile(
    rf"\bseverity[:\s]*({'|'.join(sorted(RATINGS, key=len, reverse=True))})\b", re.IGNORECASE
)
SEVERITIES = ("critical", "high", "medium", "low")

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


def _from_json(entry: dict) -> ElementTree.Element:
    """An item of a JSON Feed (jsonfeed.org) as the RSS item it would have been."""
    fields = {
        "title": entry.get("title") or entry.get("summary"),
        "link": entry.get("url"),
        "description": entry.get("content_html"),
        # Kubernetes writes its text in Markdown, which is what an advisory needs.
        "markdown": entry.get("content_text"),
        "guid": entry.get("id"),
        "pubDate": entry.get("date_published"),
    }
    item = ElementTree.Element("item")
    for tag, text in fields.items():
        ElementTree.SubElement(item, tag).text = str(text or "")
    for name in entry.get("tags") or []:
        ElementTree.SubElement(item, "category").text = str(name)
    return item


def fetch_items(url: str) -> list[ElementTree.Element]:
    """Fetch a feed's items. One without any is an error, as these are never empty."""
    content = get_with_retries(url, headers={}).content
    if content.lstrip().startswith(b"{"):
        items = [_from_json(entry) for entry in json.loads(content).get("items") or []]
    else:
        root = ElementTree.fromstring(content)
        items = root.findall("channel/item")
        items = items or [_from_atom(entry) for entry in root.findall(f"{ATOM}entry")]
    if not items:
        raise ValueError(f"{url} is not an RSS, Atom or JSON feed with items in it")
    for link in (link for item in items for link in item.findall("link")):
        link.text = _complete_link(url, (link.text or "").strip())
    return items


def _complete_link(url: str, link: str) -> str:
    """A link as a full address. Some feeds leave out the site, as it is their own."""
    try:
        return urljoin(url, link) if link else ""
    except ValueError:
        return ""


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


def _declared_cve(item: ElementTree.Element, title: str) -> str | None:
    """The CVE that an item says it is the advisory for, and does not just mention."""
    # Grafana has a field for it, and in Kubernetes' feed it is the whole title.
    fields = {text for element in item.iter() if CVE_ID.fullmatch(text := element.text or "")}
    if len(fields) == 1:
        return fields.pop()
    start = CVE_ID.match(title)
    return start[0] if start else None


def _title_rating(title: str) -> str | None:
    """The rating in a title like Drupal's."""
    # Never the first part, which is the name of the module or project.
    parts = (part.strip().lower() for part in title.split(" - ")[1:])
    return next((RATINGS[part] for part in parts if part in RATINGS), None)


def _cvss(text: str) -> dict | None:
    """The highest score of the CVSS vectors in a text."""
    scores = []
    for vector in CVSS_VECTOR.findall(text):
        try:
            parsed = (CVSS4 if vector.startswith("CVSS:4") else CVSS3)(vector.rstrip("/:"))
        except CVSSError:
            continue
        scores.append({"score": float(parsed.base_score), "vector_string": parsed.vector})
    return max(scores, key=lambda cvss: cvss["score"], default=None)


def _labelled_rating(text: str) -> str | None:
    """The worst of the ratings that a text labels as a severity."""
    found = {RATINGS[rating.lower()] for rating in SEVERITY_LABEL.findall(text)}
    return next((severity for severity in SEVERITIES if severity in found), None)


def normalise(item: ElementTree.Element, label: str, page: str | None = None) -> dict:
    """Bring a feed item into the shared advisory shape.

    `page` is where to send readers if the feed's own links are of no use.
    """
    title = " ".join((item.findtext("title") or "").split())
    link = page or item.findtext("link") or ""
    html = item.findtext("description") or ""
    text = re.sub(r"<[^>]+>", " ", "\n".join(item.itertext()))

    declared = _declared_cve(item, title)
    # More than one could mean that others are only mentioned.
    cve_ids = {declared} if declared else set(CVE_ID.findall(f"{title} {html}"))
    if len(cve_ids) > 1:
        # There is no telling which of them a rating is for.
        text = ""
    cvss = _cvss(text)

    # The CVE is shown next to the title in any case.
    summary = title.removeprefix(declared or "").lstrip(" :-")
    if not summary:
        summary = unescape(re.sub(r"<[^>]+>", "", html)).strip().partition("\n")[0] or title

    return {
        # OSV's copies go by the CVE, so this is then the same item as one already published.
        # A guid is the last resort: Drupal's changed when its site moved.
        "ghsa_id": _advisory_id(title) or declared or item.findtext("guid") or link or title,
        "cve_id": cve_ids.pop() if len(cve_ids) == 1 else None,
        "html_url": link if link.startswith(("https://", "http://")) else "",
        "summary": summary,
        "description": item.findtext("markdown") or to_markdown(html, link),
        "severity": _title_rating(title) or osv.rating_of(cvss) or _labelled_rating(text),
        "published_at": _published_at(item),
        "repo": label,
    } | ({"cvss": cvss} if cvss else {})


def fetch_advisories(feed_config: dict, token: str | None = None) -> SourceResult:
    """Fetch every feed in one `source: rss` config entry. The token is not for them."""
    result = SourceResult()

    for feed in entries(feed_config, "feeds"):
        label = feed_label(feed)
        try:
            items = fetch_items(feed["url"])
            for page in range(1, int(feed.get("pages") or 1)):
                items += fetch_items(f"{feed['url']}?page={page}")
            # From every item, including those that are about to be left out. They show how
            # far back the feed goes, even if none of the others are in it at the moment.
            dates = [date for date in map(_published_at, items) if date]
            if category := str(feed.get("category") or ""):
                items = [item for item in items if _is_in_category(item, category)]
                if not items:
                    result.record_warning(f"Nothing in {label} has the category {category!r}")
            if match := str(feed.get("match") or "").lower():
                # Finding none is normal: the feed may just have nothing on it lately.
                items = [i for i in items if match in (i.findtext("title") or "").lower()]
            to_advisory = partial(normalise, page=feed.get("link"))
            advisories = result.normalise_all(label, items, to_advisory)
        except Exception as exc:
            result.record_failure(label, exc)
            continue

        if dates:
            result.oldest[label] = datetime.fromisoformat(min(dates))
        result.record_success(label, advisories)

    return result


def feed_label(feed: dict) -> str:
    """The origin label for one feed, from the name it is given in the config."""
    name = feed.get("name") or feed.get("url") if isinstance(feed, dict) else feed
    return f"{LABEL_PREFIX}{name}"
