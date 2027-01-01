"""Advisories from a project's own feed, in RSS, Atom or JSON.

For projects that publish on their own site, where an advisory appears first. It is
the only place that has Drupal's risk ratings, which come in each item's title:

    Key auth - Moderately critical - Access bypass - SA-CONTRIB-2026-0419

Others give a CVSS score or a severity in the text, or in fields of their own.

A feed lists only the latest items, so `SourceResult.oldest` records how far back
it went. Without that, whatever has scrolled off would look withdrawn.

Some projects also give notice here of a critical release that is still to come. PHP's
are among its other news, so a feed can be limited to one category, or to the items
with some text in their title or link. Where a feed has nothing but titles, as Node.js's
does, the text can come from the pages it links to. Those can be e-mails as well: Postfix
only announces its releases on a mailing list, which mail-archive.com has a feed of.
"""

import json
import logging
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from functools import partial
from html import escape, unescape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult, osv
from vulnfeed.sources.http import get_with_retries

log = logging.getLogger("vulnfeed")

LABEL_PREFIX = "rss:"

ATOM = "{http://www.w3.org/2005/Atom}"
FULL_TEXT = "{http://purl.org/rss/1.0/modules/content/}encoded"

# How many of a feed's latest items to read the page of.
FOLLOWED = 10

# Jenkins' advisories cover dozens of plugins at a time.
MAX_PAGE_TEXT = 10_000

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
    r"|\bCIVI-CONTRIB-\d{4}-[0-9A-Z]{3}-[0-9A-Z]{3}\b"  # Those of CiviCRM's extensions
    r"|\bESA-\d{4}-[0-9a-z]{4}-[0-9a-z]{4}\b"  # Elastic's
    r"|\bVSV\d{5}\b"  # Varnish's
)
CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
CVE_AT_END = re.compile(rf"\(({CVE_ID.pattern})\)$")
CVSS_VECTOR = re.compile(r"\bCVSS:(?:3\.[01]|4\.0)/[A-Za-z:/]+")
# In words: "CVSS v3.1: 8.8" or "CVSS Score has been rated as 7". The version of CVSS
# itself can look like a score, so once matched it is never tried as one (`?+`). A whole
# number has to end its sentence, as it could be a count of something.
CVSS_SCORE = re.compile(
    r"\bCVSS(?:[\s-]*v?[234](?:\.[01])?\b(?!\.\d))?+[^\d\n]{0,40}?"
    r"\b(10\.0|\d\.\d|(?:10|\d)(?=[ \t]*(?:[.,;)\n]|$)))\b(?![./]\w)"
)
# As a label: "Severity: high", or a heading with the rating under it. In a sentence:
# "The highest severity is 'High'." Postfix says what a release is for: "This release
# addresses medium-impact problems".
RATING = "|".join(sorted(RATINGS, key=len, reverse=True))
SEVERITY_LABEL = re.compile(
    rf"\b(?:severity|security risk)(?:\s+is)?[:\s'\"]*({RATING})\b"
    rf"|\b({RATING})-impact\s+problems\b",
    re.IGNORECASE,
)
# GitLab has a table of what a release fixes, with a column for the severity.
SEVERITY_TABLE = re.compile(
    r"<table\b(?:(?!</table>).)*<th\b[^>]*>\s*Severity\s*</th>.*?</table>", re.DOTALL
)
RATED_CELL = re.compile(rf"<td\b[^>]*>\s*({RATING})\s*</td>", re.IGNORECASE)
# "Upcoming critical PHP security release", but not "Less critical". Nor the name of a weakness,
# such as "Missing Authentication for Critical Function".
CRITICAL_TITLE = re.compile(
    r"(?<!moderately )(?<!less )(?<!not )\bcritical\b(?! (?:function|resource|state|information))",
    re.IGNORECASE,
)
SEVERITIES = ("critical", "high", "medium", "low")
# As Drupal writes them: "Affected versions: <10.6.24 || >=11.0.0 <11.4.15".
VERSION_LIMITS = r"(?:[<>]=?\s*[\w.-]+\s*)+"
AFFECTED_VERSIONS = re.compile(
    rf"\bAffected versions:\s*({VERSION_LIMITS}(?:\|\|\s*{VERSION_LIMITS})*)", re.IGNORECASE
)
# In words, as on CiviCRM's pages: "Affected Versions: CiviCRM v6.20.x and earlier".
VERSIONS_IN_WORDS = re.compile(r"^(Affected|Impacted|Fixed) Versions: (.+)$", re.MULTILINE)

# The name of a mailing list, in front of every subject.
LIST_NAME = re.compile(r"^\[[a-z][\w-]*\] ")
# An e-mail on a page of mail-archive.com, and what comes after the text in it: a
# signature, or what the list adds to every message.
MESSAGE = re.compile(r'<!--X-Body-of-Message-->(.*?)<div class="msgButtons', re.DOTALL)
END_OF_MESSAGE = re.compile(r"^(?:-- ?|_{20,})$", re.MULTILINE)

# The names of fields, in Drupal 7 and later.
LABEL_CLASSES = {"field-label", "field--label"}
SKIPPED_CLASSES = {
    # Long lists of people at the end of every advisory from Drupal and CiviCRM.
    "field-name-field-sa-reported-by",
    "field-name-field-sa-fixed-by",
    "field-name-field-sa-coordinated-by",
    "field--name-field-sa-credits",
    # Who wrote a post and when, on CiviCRM's and Icinga's blogs, and Icinga's other posts.
    "pane-node-created",
    "pane-node-author",
    "et_pb_title_meta_container",
    "blog_recommendation",
}
# What is on a page besides its text.
SKIPPED_TAGS = {"script", "style", "svg", "nav", "button"}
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
        self.skipped_tag = ""
        self.skipped_depth = 0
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
        if self.skipped_tag:
            self.skipped_depth += tag == self.skipped_tag
            return
        if tag in SKIPPED_TAGS or classes & SKIPPED_CLASSES:
            self.skipped_tag, self.skipped_depth = tag, 1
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
        elif classes & LABEL_CLASSES:
            self.in_label = True

    def handle_endtag(self, tag: str) -> None:
        if self.skipped_tag:
            self.skipped_depth -= tag == self.skipped_tag
            if not self.skipped_depth:
                self.skipped_tag = ""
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
            link = self.links.pop()
            if self.text.endswith("[") and not self.text.endswith("\\["):
                # An icon next to a heading, which links to the heading itself.
                self.text = self.text[:-1]
            else:
                self.text += f"](<{link}>)"
        elif tag == "div" and self.in_label:
            # Since Drupal 8 the colon comes from a style sheet.
            self.text = self.text.rstrip(" :") + ": "
            self.in_label = False
            self.after_label = True
        elif tag in BLOCKS or tag in HEADINGS:
            self._break()

    def handle_data(self, data: str) -> None:
        if self.skipped_tag:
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
        link = urljoin(url, link) if link else ""
    except ValueError:
        return ""
    # Others never changed theirs when the site moved to HTTPS.
    site = url.removeprefix("https://").partition("/")[0]
    return re.sub(rf"^http://(?={re.escape(site)}/)", "https://", link)


def _is_in_category(item: ElementTree.Element, category: str) -> bool:
    names = {(element.text or "").strip().lower() for element in item.findall("category")}
    return category.strip().lower() in names


def _title_and_link(item: ElementTree.Element) -> str:
    return f"{item.findtext('title') or ''} {item.findtext('link') or ''}"


def _has(text: str, wanted: object) -> bool:
    """Whether a text has what a feed is limited to, which can be several texts."""
    parts = wanted if isinstance(wanted, list) else [wanted]
    return all(str(part).lower() in text.lower() for part in parts)


def _text_of_page(html: str) -> str:
    """The HTML of a page's text, without the menus and footer around it."""
    # The title is the only <h1>, and the item has it already. Node.js puts a <section>
    # with the author after it.
    text = re.sub(r"^\s*<section>.*?</section>", "", html.partition("</h1>")[2], flags=re.DOTALL)
    return re.split(r"</article>|</main>|<footer\b", text, maxsplit=1)[0]


def _message_on_page(html: str) -> str:
    """The plain text of an e-mail, if the page is from the archive of a mailing list."""
    found = MESSAGE.search(html)
    text = unescape(re.sub(r"<[^>]+>", "", found[1])) if found else ""
    return END_OF_MESSAGE.split(text, maxsplit=1)[0].strip()


def _set_text(item: ElementTree.Element, tag: str, text: str) -> None:
    element = item.find(tag)
    if element is None:
        element = ElementTree.SubElement(item, tag)
    element.text = text


def add_page_text(items: list[ElementTree.Element], site: str) -> None:
    """Replace the text of the latest items with that of the pages they link to.

    Raises the first failure, as a site that is down would hold up every other page too.
    """
    for item in sorted(items, key=lambda item: _published_at(item) or "", reverse=True)[:FOLLOWED]:
        link = item.findtext("link") or ""
        # A feed has no business sending this to read anything elsewhere.
        if urlsplit(link).netloc != urlsplit(site).netloc:
            continue
        html = get_with_retries(link, headers={}).content.decode("utf-8", "replace")
        if message := _message_on_page(html):
            # The lists and headings that people type in an e-mail are those of Markdown.
            _set_text(item, "markdown", message)
        elif text := _text_of_page(html):
            _set_text(item, FULL_TEXT, text)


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
    if start := CVE_ID.match(title):
        return start[0]
    end = CVE_AT_END.search(title)
    return end[1] if end else None


def _title_rating(title: str) -> str | None:
    """The rating in a title like Drupal's."""
    # Never the first part, which is the name of the module or project.
    parts = (part.strip().lower() for part in title.split(" - ")[1:])
    return next((RATINGS[part] for part in parts if part in RATINGS), None)


def _vector_scores(text: str) -> list[dict]:
    """The score of each CVSS vector in a text."""
    scores = []
    for vector in CVSS_VECTOR.findall(text):
        try:
            parsed = (CVSS4 if vector.startswith("CVSS:4") else CVSS3)(vector.rstrip("/:"))
        except CVSSError:
            continue
        scores.append({"score": float(parsed.base_score), "vector_string": parsed.vector})
    return scores


def _rating(html: str, cves: int) -> tuple[str | None, dict | None]:
    """The worst of the ratings in an item's text, and its CVSS score if it has one.

    If there are several CVEs each has to have a rating, unless one is critical already.
    The worst of them might otherwise be the one that is still to come.
    """
    # Only real tags: in the text of an e-mail, "<=" is just that.
    text = unescape(re.sub(r"<[/!a-z][^>]*>", " ", html, flags=re.IGNORECASE))
    # Jenkins has the vector in the address of a link.
    vectors = _vector_scores(text) or _vector_scores(html)
    scores = vectors or [{"score": float(score)} for score in CVSS_SCORE.findall(text)]
    labels = [RATINGS["".join(found).lower()] for found in SEVERITY_LABEL.findall(text)]
    tables = " ".join(SEVERITY_TABLE.findall(html))
    cells = [RATINGS[rating.lower()] for rating in RATED_CELL.findall(tables)]

    worst = max(scores, key=lambda cvss: cvss["score"], default=None)
    severity = next((s for s in SEVERITIES if s in (osv.rating_of(worst), *labels, *cells)), None)
    if cves > 1 and severity != "critical" and max(len(scores), len(labels), len(cells)) < cves:
        return None, None
    return severity, worst


def _affected_versions(html: str, text: str) -> list[dict]:
    """The versions that a text says are affected, as ranges or in words."""
    if found := AFFECTED_VERSIONS.search(unescape(re.sub(r"<[^>]+>", " ", html))):
        ranges = found[1].split("||")
        return [{"vulnerable_version_range": " ".join(limits.split())} for limits in ranges]
    # Without the backslashes that Markdown needs.
    words = [
        (label, re.sub(r"\\(.)|`", r"\1", versions))
        for label, versions in VERSIONS_IN_WORDS.findall(text)
    ]
    affected = [versions for label, versions in words if label != "Fixed"]
    if len(affected) != 1:
        # GitLab gives them for each of 30 CVEs, which says nothing without those.
        return []
    fixed = next((versions for label, versions in words if label == "Fixed"), None)
    return [{"vulnerable_version_range": affected[0], "patched_versions": fixed}]


def _shortened(text: str, link: str) -> str:
    """A page's text up to the last line that fits, with a link to the rest."""
    if len(text) <= MAX_PAGE_TEXT:
        return text
    # Not the last paragraph: PostgreSQL's list of CVEs is a single one.
    start = text[:MAX_PAGE_TEXT].rpartition("\n")[0].rstrip()
    if start.count("```") % 2:
        start += "\n```"
    return f"{start}\n\n[Read the rest](<{link}>)"


def normalise(item: ElementTree.Element, label: str, page: str | None = None) -> dict:
    """Bring a feed item into the shared advisory shape.

    `page` is where to send readers if the feed's own links are of no use.
    """
    title = LIST_NAME.sub("", " ".join((item.findtext("title") or "").split()))
    link = page or item.findtext("link") or ""
    # The description is often just the start of it.
    html = item.findtext(FULL_TEXT) or item.findtext("description") or ""
    markdown = item.findtext("markdown") or ""
    text = markdown or to_markdown(html, link)

    guid = (item.findtext("guid") or "").strip()

    declared = _declared_cve(item, title)
    # More than one could mean that others are only mentioned.
    cve_ids = {declared} if declared else set(CVE_ID.findall(f"{title} {markdown or html}"))
    rating, cvss = _rating("\n".join(item.itertext()), len(cve_ids))

    # The CVE is shown next to the title in any case.
    summary = title.removeprefix(declared or "").removesuffix(f"({declared})").strip(" :-")
    if not summary:
        summary = unescape(re.sub(r"<[^>]+>", "", html)).strip().partition("\n")[0] or title

    return {
        # OSV's copies go by the CVE, so this is then the same item as one already published.
        # A guid is the last resort: Drupal's changed when its site moved.
        "ghsa_id": _advisory_id(title) or declared or guid or link or title,
        "cve_id": cve_ids.pop() if len(cve_ids) == 1 else None,
        "html_url": link if link.startswith(("https://", "http://")) else "",
        "summary": summary,
        "description": _shortened(text, link),
        "severity": _title_rating(title)
        or rating
        or ("critical" if CRITICAL_TITLE.search(title) else None),
        "published_at": _published_at(item),
        "repo": label,
    } | {
        field: value
        for field, value in {
            "cvss": cvss,
            "vulnerabilities": _affected_versions(html, text),
        }.items()
        if value
    }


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
            # Finding none is normal for these: the feed may just have nothing on it lately.
            if match := feed.get("match"):
                items = [item for item in items if _has(_title_and_link(item), match)]
            if contains := feed.get("contains"):
                items = [item for item in items if _has(" ".join(item.itertext()), contains)]
            if feed.get("follow_links"):
                try:
                    add_page_text(items, feed["url"])
                except Exception as exc:
                    # The feed itself still has the titles, which matter most.
                    result.record_warning(f"Could not read a page linked from {label}: {exc}")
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
