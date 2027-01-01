"""Tests for the RSS source, which reads projects' own advisory feeds."""

import json
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from html import escape
from unittest.mock import Mock, patch

import pytest
import requests
import yaml

from vulnfeed import notifications
from vulnfeed.advisory import affected_packages
from vulnfeed.aggregate import deduplicate_advisories, published_to_keep
from vulnfeed.feed import MARKDOWN, read_published_advisories
from vulnfeed.notifications import advisories_to_announce
from vulnfeed.run import main
from vulnfeed.sources import SourceResult, osv, rss

MODULES = "https://www.drupal.org/security/contrib/rss.xml"

# The markup of a real advisory, shortened.
DRUPAL_HTML = """\
<div class="field field-name-project-machine-name field-label-inline clearfix">\
<div class="field-label">Project machine name:&nbsp;</div><div class="field-items">\
<div class="field-item even"><code>key_auth</code></div></div></div>\
<div class="field field-name-field-affected-versions field-label-inline clearfix">\
<div class="field-label">Affected versions:&nbsp;</div><div class="field-items">\
<div class="field-item even">&lt;2.2.5</div></div></div>\
<div class="field field-name-field-sa-cve field-label-inline clearfix">\
<div class="field-label">CVE IDs:&nbsp;</div><div class="field-items">\
<div class="field-item even">CVE-2026-154274</div></div></div>\
<div class="field field-name-field-sa-solution field-label-above">\
<div class="field-label">Solution:&nbsp;</div><div class="field-items">\
<div class="field-item even"><p>Install the latest version:</p>
<ul>
<li>Upgrade to <a href="/project/key_auth/releases/2.2.5" rel="nofollow">Key auth 2.2.5</a>.</li>
</ul></div></div></div>\
<div class="field field-name-field-sa-fixed-by field-label-above">\
<div class="field-label">Fixed By:&nbsp;</div><div class="field-items">\
<div class="field-item even"><ul><li><a href="/u/someone">Someone</a></li></ul></div></div></div>"""


def days_ago(days: float) -> datetime:
    return (datetime.now(UTC) - timedelta(days=days)).replace(microsecond=0)


def item(number: int = 1, rating: str = "Critical", days: float = 1, **extra) -> dict:
    return {
        "title": f"Key auth - {rating} - Access bypass - SA-CONTRIB-2026-{number}",
        "link": f"https://classic.drupal.org/sa-contrib-2026-{number}",
        "description": f"<p>CVE-2026-{number:04}: details.</p>",
        "pubDate": format_datetime(days_ago(days)),
        "guid": f"{number} at https://classic.drupal.org",
    } | extra


def document(*items: dict) -> bytes:
    body = "".join(
        "<item>"
        + "".join(f"<{tag}>{escape(text)}</{tag}>" for tag, text in fields.items())
        + "</item>"
        for fields in items
    )
    return f'<?xml version="1.0"?><rss version="2.0"><channel>{body}</channel></rss>'.encode()


class FakeSite:
    def __init__(self) -> None:
        self.pages: dict[str, bytes | Exception] = {}
        self.calls: list[tuple] = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        page = self.pages.get(url, requests.HTTPError("404"))
        if isinstance(page, Exception):
            raise page
        return Mock(status_code=200, headers={}, content=page)


@pytest.fixture
def site():
    fake = FakeSite()
    with (
        patch("vulnfeed.sources.http.requests.get", side_effect=fake.get),
        patch("vulnfeed.sources.http.time.sleep"),
    ):
        yield fake


def fetch(site, *items, **kwargs):
    site.pages[MODULES] = document(*items)
    entry = {"source": "rss", "feeds": [{"name": "Drupal modules", "url": MODULES}]}
    return rss.fetch_advisories(entry, **kwargs)


def test_an_item_is_normalised(site) -> None:
    (advisory,) = fetch(
        site,
        item(419, "Moderately critical", description=DRUPAL_HTML)
        | {"pubDate": "Wed, 16 Dec 2026 19:48:37 +0100"},
    ).advisories

    assert advisory == {
        "ghsa_id": "DRUPAL-CONTRIB-2026-419",
        "cve_id": "CVE-2026-154274",
        "html_url": "https://classic.drupal.org/sa-contrib-2026-419",
        "summary": "Key auth - Moderately critical - Access bypass - SA-CONTRIB-2026-419",
        "severity": "medium",
        "published_at": "2026-12-16T18:48:37+00:00",
        "repo": "rss:Drupal modules",
        "description": (
            "Project machine name: `key_auth`\n\n"
            "Affected versions: \\<2.2.5\n\n"
            "CVE IDs: CVE-2026-154274\n\n"
            "Solution: Install the latest version:\n"
            "- Upgrade to [Key auth 2.2.5]"
            "(<https://classic.drupal.org/project/key_auth/releases/2.2.5>)."
        ),
        "vulnerabilities": [{"vulnerable_version_range": "<2.2.5"}],
    }


def test_every_range_of_affected_versions_is_read(site) -> None:
    text = "<p>Affected versions: <code>&lt;10.6.24 || &gt;=11.0.0 &lt;11.4.15 || 12.0.0</code></p>"
    (advisory,) = fetch(site, item(description=text)).advisories

    assert affected_packages(advisory) == ["<10.6.24", ">=11.0.0 <11.4.15"]


@pytest.mark.parametrize(
    ("title", "severity"),
    [
        ("Drupal core - Highly critical - XSS - SA-CORE-2026-1", "critical"),
        ("Drupal core - Critical - XSS - SA-CORE-2026-1", "critical"),
        ("Drupal core - Moderately critical - XSS - SA-CORE-2026-1", "medium"),
        ("Drupal core - Less critical - XSS - SA-CORE-2026-1", "low"),
        ("Drupal core - Not critical - XSS - SA-CORE-2026-1", "low"),
        ("Critical - Less critical - XSS - SA-CONTRIB-2026-1", "low"),
        ("Two - Part Name - Critical - XSS - SA-CONTRIB-2026-1", "critical"),
        ("A critical bug in something", "critical"),
        ("A bug in something", None),
    ],
)
def test_severity_comes_from_the_title(site, title, severity) -> None:
    assert fetch(site, item(title=title)).advisories[0]["severity"] == severity


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Drupal core - Critical - XSS - SA-CORE-2026-020", "DRUPAL-CORE-2026-020"),
        ("CIVI-SA-2026-24: RCE via File API", "CIVI-SA-2026-24"),
        ("CIVI-CONTRIB-2026-PQ9-JP9: Zapier", "CIVI-CONTRIB-2026-PQ9-JP9"),
        ("CIVI-CONTRIB-2026-528-XVQ: CKEditor 5", "CIVI-CONTRIB-2026-528-XVQ"),
        ("Kibana 9.5.8 Security Update (ESA-2026-v7mr-xjf7)", "ESA-2026-v7mr-xjf7"),
        ("Kibana 9.5.8 Security Update (ESA-2026-1234-5678)", "ESA-2026-1234-5678"),
        ("VSV00020 Vinyl Cache workspace overflow", "VSV00020"),
        ("Drupal 10 is end-of-life - PSA-2026-12-11", "PSA-2026-12-11"),
        ("SA-CORE-2026-020: Notice of increased risk - PSA-2026-12-21", "the guid"),
        ("Something about CVE-2026-1234", "the guid"),
    ],
)
def test_the_projects_own_number_is_the_id(site, title, expected) -> None:
    assert fetch(site, item(title=title, guid="the guid")).advisories[0]["ghsa_id"] == expected


def test_a_cve_is_not_guessed_when_several_are_mentioned(site) -> None:
    several = item(description="<p>CVE-2026-0001 follows CVE-2025-0002</p>")

    assert fetch(site, several).advisories[0]["cve_id"] is None


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        ("<p>One</p><p>Two</p>", "<p>One</p>\n<p>Two</p>\n"),
        ("a &lt;script&gt;alert(1)&lt;/script&gt; b", None),
        ("<script>alert(1)</script>", None),
        ("<p>*not* _emphasis_ `code` # [x](y)</p>", "<p>*not* _emphasis_ `code` # [x](y)</p>\n"),
        ("<code>a_b*c</code>", "<p><code>a_b*c</code></p>\n"),
        ("<pre>a\n  b</pre>", "<pre><code>a\n  b\n</code></pre>\n"),
        ("<h3>Title</h3>text", "<h4>Title</h4>\n<p>text</p>\n"),
        (
            "<ul><li><p>a</p></li><li>b<ol><li>c</li></ol></li></ul><p>d</p>",
            "<ul>\n<li>a</li>\n<li>b\n<ol>\n<li>c</li>\n</ol>\n</li>\n</ul>\n<p>d</p>\n",
        ),
        ('<a href="/x">y</a>', '<p><a href="https://e.org/x">y</a></p>\n'),
        ('<a href="https://e.org/a b>c">y</a>', None),
        ('<a href="javascript:alert(1)">y</a>', None),
        # Python refuses to read these addresses. A renderer would link to another host.
        ('see <a href="http://[internal]/x">the <b>PoC</b></a> now', "<p>see the PoC now</p>\n"),
        (
            '<a href="http://[::1">y</a> <a href="/x">z</a>',
            '<p>y <a href="https://e.org/x">z</a></p>\n',
        ),
        ('<img src=x onerror="alert(1)">', ""),
    ],
)
def test_html_is_rebuilt_from_safe_parts(html, expected) -> None:
    rendered = MARKDOWN.render(rss.to_markdown(html, "https://e.org/advisory"))

    if expected is not None:
        assert rendered == expected
    for unsafe in ("<script", "<img", 'href="javascript', "onerror="):
        assert unsafe not in rendered


def test_a_malformed_link_does_not_cost_the_advisory_or_the_others(site) -> None:
    """One in a Drupal advisory would have lost every advisory in that feed."""
    quoted = item(1, description='<p>Send <a href="http://[internal]/">this</a>.</p>')

    result = fetch(site, quoted, item(2))

    assert (result.failed, result.warnings) == ([], [])
    assert [a["description"] for a in result.advisories][0] == "Send this."
    assert len(result.advisories) == 2


def test_an_item_that_cannot_be_read_does_not_cost_the_others(site) -> None:
    with patch("vulnfeed.sources.rss.to_markdown", side_effect=[ValueError("unreadable"), "Fine."]):
        result = fetch(site, item(1), item(2))

    assert [a["ghsa_id"] for a in result.advisories] == ["DRUPAL-CONTRIB-2026-2"]
    assert "1 of 2 records from rss:Drupal modules" in result.warnings[0]


def test_the_token_is_not_sent(site) -> None:
    fetch(site, item(), token="ghp_secret")

    assert site.calls
    assert "ghp_secret" not in repr(site.calls)


@pytest.mark.parametrize("page", [b"<html><p>Moved</html>", document(), requests.HTTPError("503")])
def test_a_feed_that_cannot_be_used_does_not_stop_the_others(site, page) -> None:
    site.pages |= {"https://bad": page, "https://good": document(item())}
    feeds = [{"name": "Bad", "url": "https://bad"}, {"name": "Good", "url": "https://good"}]

    result = rss.fetch_advisories({"feeds": feeds})

    assert result.failed == ["rss:Bad"]
    assert result.succeeded == ["rss:Good"]


@pytest.mark.parametrize("feed", ["https://good", {"name": "No URL"}, None])
def test_a_malformed_entry_does_not_stop_the_run(tmp_path, site, feed) -> None:
    site.pages["https://good"] = document(item())
    feeds = [feed, {"name": "Good", "url": "https://good"}]
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump({"feeds": [{"source": "rss", "feeds": feeds}]}))

    assert main(str(config), str(tmp_path / "feed.xml")) == 0
    assert len(read_published_advisories(str(tmp_path / "feed.xml")) or []) == 1


@pytest.fixture
def run(tmp_path, site):
    """Run main() on one feed, and return what is published afterwards."""
    config = tmp_path / "config.yaml"
    config.write_text(
        f"feeds:\n  - source: rss\n    feeds: [{{name: Drupal modules, url: '{MODULES}'}}]\n"
    )
    feed = str(tmp_path / "feed.xml")

    def _run(*items) -> dict[str, dict]:
        site.pages[MODULES] = document(*items)
        assert main(str(config), feed, summary_path=str(tmp_path / "summary.md")) == 0
        return {a["ghsa_id"]: a for a in read_published_advisories(feed) or []}

    return _run


def test_items_that_scroll_off_the_feed_stay_published(run, tmp_path) -> None:
    before = run(item(1, days=9), item(2, days=5))
    after = run(item(2, days=5), item(3, days=1))

    assert set(after) == {f"DRUPAL-CONTRIB-2026-{n}" for n in (1, 2, 3)}
    assert after["DRUPAL-CONTRIB-2026-1"] == before["DRUPAL-CONTRIB-2026-1"]
    assert "kept" not in (tmp_path / "summary.md").read_text()


def test_scrolled_off_items_are_not_blamed_on_a_failed_target(tmp_path, site) -> None:
    config = tmp_path / "config.yaml"
    feeds = "[{name: Modules, url: 'https://modules'}, {name: Core, url: 'https://core'}]"
    config.write_text(f"feeds:\n  - source: rss\n    feeds: {feeds}\n")
    summary = tmp_path / "summary.md"
    site.pages |= {
        "https://modules": document(item(1, days=9)),
        "https://core": document(item(2), item(3)),
    }
    main(str(config), str(tmp_path / "feed.xml"))

    site.pages |= {
        "https://modules": document(item(4)),
        "https://core": requests.ConnectionError("boom"),
    }
    main(str(config), str(tmp_path / "feed.xml"), summary_path=str(summary))

    assert "Advisories published: 4" in summary.read_text()
    assert "2 previously published advisories were kept" in summary.read_text()


def test_an_item_removed_from_the_middle_is_dropped(run) -> None:
    run(item(1, days=9), item(2, days=5))

    assert set(run(item(1, days=9), item(3, days=1))) == {
        "DRUPAL-CONTRIB-2026-1",
        "DRUPAL-CONTRIB-2026-3",
    }


def osv_copy(number: int = 1, label: str = "osv:Packagist:drupal/*") -> dict:
    record = {
        "id": f"DRUPAL-CONTRIB-2026-{number}",
        "aliases": [f"CVE-2026-{number:04}"],
        "details": "This module does things.",
        "published": days_ago(1).isoformat(),
        "references": [{"url": f"https://www.drupal.org/sa-contrib-2026-{number}"}],
    }
    return osv.normalise(record, label, "drupal/key_auth")


@pytest.mark.parametrize("osv_first", [True, False])
def test_the_feeds_own_copy_is_preferred_to_osvs(site, osv_first) -> None:
    (own,) = fetch(site, item(1)).advisories
    copies = [osv_copy(1), own]

    (merged,) = deduplicate_advisories(copies if osv_first else copies[::-1])

    assert merged == own


def test_an_unrated_copy_does_not_use_up_the_alert(site) -> None:
    """If Drupal's feed is down for a day, OSV's unrated copy is published first."""
    (rated,) = fetch(site, item(1)).advisories
    unrated = osv_copy(1) | {"severity": "unknown"}
    settings = notifications.Settings(min_severity="critical")

    def announced(current, previous):
        return [a["ghsa_id"] for a in advisories_to_announce(current, previous, settings)]

    assert announced([unrated], []) == []
    assert announced([rated], [unrated]) == ["DRUPAL-CONTRIB-2026-1"]
    assert announced([rated], [rated]) == []
    # Listed by name, it was announced the first time.
    by_name = osv_copy(1, "osv:Packagist:drupal/key_auth") | {"severity": "unknown"}
    assert announced([by_name], []) == ["DRUPAL-CONTRIB-2026-1"]
    assert announced([rated], [by_name]) == []


PHP = "https://www.php.net/feed.atom"

# PHP's own markup, with the link to its front page first.
PHP_ENTRY = """\
<entry>
  <title>{title}</title>
  <id>https://www.php.net/archive/2026.php#{number}</id>
  <published>2026-12-16T19:30:14+01:00</published>
  <updated>2026-12-17T08:00:00+00:00</updated>
  <category term="frontpage" label="PHP.net frontpage news"/>
  <category term="{category}" label="{category}"/>
  <link href="https://www.php.net/index.php#{number}" rel="alternate" type="text/html"/>
  <link href="https://www.php.net/archive/2026.php#{number}" rel="via" type="text/html"/>
  {content}
</entry>"""

XHTML = """\
<content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">
  <p>Scheduled for <b>17 December</b>, see <a href="/downloads">downloads</a>.</p>
  <p>Use &lt;b&gt; with care.</p>
</div></content>"""


def atom_entry(
    number: int = 1, category: str = "security", content: str = XHTML, title: str = "Upcoming"
) -> str:
    return PHP_ENTRY.format(number=number, category=category, content=content, title=title)


def fetch_atom(site, *entries: str, **feed):
    body = "".join(entries)
    site.pages[PHP] = f'<feed xmlns="http://www.w3.org/2005/Atom">{body}</feed>'.encode()
    return rss.fetch_advisories({"feeds": [{"name": "PHP news", "url": PHP, **feed}]})


def test_an_atom_entry_is_normalised(site) -> None:
    result = fetch_atom(site, atom_entry(title="Upcoming Critical PHP Security Release"))

    assert result.advisories == [
        {
            "ghsa_id": "https://www.php.net/archive/2026.php#1",
            "cve_id": None,
            # Not the front page, where it is only until there is newer news.
            "html_url": "https://www.php.net/archive/2026.php#1",
            "summary": "Upcoming Critical PHP Security Release",
            "description": "Scheduled for 17 December, see "
            "[downloads](<https://www.php.net/downloads>).\n\nUse \\<b\\> with care.",
            "severity": "critical",
            "published_at": "2026-12-16T18:30:14+00:00",
            "repo": "rss:PHP news",
        }
    ]
    assert result.oldest == {"rss:PHP news": datetime(2026, 12, 16, 18, 30, 14, tzinfo=UTC)}


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ('<content type="html">&lt;p&gt;One &amp;lt; two&lt;/p&gt;</content>', "One \\< two"),
        ("<content>1 &lt; 2 &amp;amp; 3</content>", "1 \\< 2 &amp; 3"),
        ("<summary>In short.</summary>", "In short."),
        ("", ""),
    ],
)
def test_every_kind_of_atom_text_is_read(site, content, expected) -> None:
    (advisory,) = fetch_atom(site, atom_entry(content=content)).advisories

    assert advisory["description"] == expected


def test_an_atom_entry_with_little_in_it_is_still_read(site) -> None:
    entry = (
        "<entry><title>News</title><id>tag:1</id><updated>2026-12-17T08:00:00Z</updated></entry>"
    )

    (advisory,) = fetch_atom(site, entry).advisories

    assert (advisory["ghsa_id"], advisory["html_url"]) == ("tag:1", "")
    assert advisory["published_at"] == "2026-12-17T08:00:00+00:00"


def test_only_the_chosen_category_is_kept(site) -> None:
    news = [atom_entry(1, "conferences"), atom_entry(2, "security"), atom_entry(3, "releases")]

    assert len(fetch_atom(site, *news).advisories) == 3
    (advisory,) = fetch_atom(site, *news, category="Security").advisories
    assert advisory["ghsa_id"].endswith("#2")

    site.pages[MODULES] = document(item(1, category="core"), item(2, category="contrib"))
    result = rss.fetch_advisories({"feeds": [{"name": "x", "url": MODULES, "category": "core"}]})
    assert [a["ghsa_id"] for a in result.advisories] == ["DRUPAL-CONTRIB-2026-1"]


def test_a_category_that_matches_nothing_is_reported(site) -> None:
    result = fetch_atom(site, atom_entry(1, "conferences"), category="securty")

    assert (result.advisories, result.failed) == ([], [])
    assert result.succeeded == ["rss:PHP news"]
    assert "securty" in result.warnings[0]


def test_an_advance_notice_is_announced(site) -> None:
    """It has no rating, but the advisory itself only comes with the release."""
    (notice,) = fetch_atom(site, atom_entry()).advisories
    notice["published_at"] = days_ago(0.1).isoformat()

    assert advisories_to_announce([notice], [], notifications.Settings("critical")) == [notice]


V3_MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"  # 5.4
V4_CRITICAL = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"  # 9.2

GRAFANA_ITEM = f"""\
<item>
  <title>Incomplete fix for CVE-2026-42129</title>
  <link>https://grafana.com/security/security-advisories/cve-2026-111019/</link>
  <pubDate>Tue, 22 Dec 2026 00:00:00 +0000</pubDate>
  <guid>https://grafana.com/security/security-advisories/cve-2026-111019/</guid>
  <description>&lt;p&gt;The fix for CVE-2026-42129 missed a case.&lt;/p&gt;</description>
  <g:advisory xmlns:g="https://grafana.com/security/security-advisories/rss/1.0">
    <g:cve>CVE-2026-111019</g:cve>
    <g:cvssVector>{V4_CRITICAL}</g:cvssVector>
  </g:advisory>
</item>"""

ELASTIC_HTML = f"""\
<p>A flaw in Elasticsearch.</p>
<p><strong>Severity:</strong> CVSSv3.1: Medium ( 5.4 ) - {V3_MEDIUM}<br>
<strong>CVE ID:</strong> CVE-2026-151690</p>"""


def fetch_one(site, body: str | bytes, **feed) -> dict:
    """The only advisory in a feed, given as its items or as a whole document."""
    if isinstance(body, str):
        body = f'<rss version="2.0"><channel>{body}</channel></rss>'.encode()
    site.pages[MODULES] = body
    result = rss.fetch_advisories({"feeds": [{"name": "x", "url": MODULES, **feed}]})
    (advisory,) = result.advisories
    return advisory


def test_grafanas_own_fields_are_read(site) -> None:
    """The title and text can name another CVE, so the field for it decides."""
    advisory = fetch_one(site, GRAFANA_ITEM)

    assert (advisory["cve_id"], advisory["ghsa_id"]) == ("CVE-2026-111019", "CVE-2026-111019")
    assert advisory["severity"] == "critical"
    assert advisory["cvss"] == {"score": 9.2, "vector_string": V4_CRITICAL}
    assert advisory["html_url"].endswith("/cve-2026-111019/")


def test_a_title_that_starts_with_a_cve_says_which_one_it_is(site) -> None:
    page = document(item(title="CVE-2026-153061: Not fixed by CVE-2026-1111"))
    advisory = fetch_one(site, page)

    assert (advisory["cve_id"], advisory["ghsa_id"]) == ("CVE-2026-153061", "CVE-2026-153061")
    # Titles are published with the CVE at the end.
    assert advisory["summary"] == "Not fixed by CVE-2026-1111"


def test_a_title_that_ends_with_a_cve_in_brackets_says_which_one_it_is(site) -> None:
    """Elastic's do, whatever else their text refers to."""
    page = document(item(title="Elasticsearch Update, CVE-2026-1111 revisited (CVE-2026-114938)"))
    advisory = fetch_one(site, page)

    assert (advisory["cve_id"], advisory["ghsa_id"]) == ("CVE-2026-114938", "CVE-2026-114938")
    assert advisory["summary"] == "Elasticsearch Update, CVE-2026-1111 revisited"


def test_a_guid_written_over_several_lines_is_put_on_one(site) -> None:
    """Jenkins' were, and then never matched the item that was published."""
    page = document(item(title="Jenkins Security Advisory", guid="\n    https://x.org/1\n  "))

    assert fetch_one(site, page)["ghsa_id"] == "https://x.org/1"


def test_a_rating_is_read_from_the_text(site) -> None:
    page = document(item(title="Elasticsearch 9.5.8 Security Update", description=ELASTIC_HTML))
    advisory = fetch_one(site, page)

    assert (advisory["cve_id"], advisory["severity"]) == ("CVE-2026-151690", "medium")
    assert advisory["cvss"]["score"] == 5.4


def severity_table(column: str, *ratings: str) -> str:
    """The markup of GitLab's, which has a row for each thing that a release fixes."""
    rows = "".join(f"<tr>\n<td>Issue</td>\n<td>{rating}</td>\n</tr>" for rating in ratings)
    return f"<table><thead><tr><th>Title</th><th>{column}</th></tr></thead>{rows}</table>"


@pytest.mark.parametrize(
    ("description", "severity"),
    [
        ("<p><strong>Severity</strong>\nimportant</p>", "high"),
        ("<p>Severity: Moderate</p>", "medium"),
        # The worst of several, so that none is played down.
        ("<p>Severity: low</p><p>Severity: critical</p><p>Severity: medium</p>", "critical"),
        (f"<p>{V3_MEDIUM}</p><p>{V4_CRITICAL}</p>", "critical"),
        (f"<p>{V3_MEDIUM}. Severity: critical</p>", "critical"),
        (f"<p>{V4_CRITICAL}. Severity: low</p>", "critical"),
        ("<p>CVSS:3.1/AV:N/nonsense</p>", None),
        ("<p>CVSS:3.1/AV:N/nonsense. Severity: high</p>", "high"),
        # Only a label counts, as prose can be about anything.
        ("<p>A critical fix. The severity is unknown. Low risk.</p>", None),
        # Or what a notice says about a release that is still to come.
        ("<p>The highest\nseverity is &quot;High&quot;.</p>", "high"),
        ("<p>The highest severity is CRITICAL.</p>", "critical"),
        ("<p>This release addresses five low-impact problems.</p>", "low"),
        ("<p>A high-impact release. Critical-impact systems are not affected.</p>", None),
        # With several CVEs there is no telling which one it is for.
        (f"<p>CVE-2026-1111: {V3_MEDIUM}. CVE-2026-2222: to follow.</p>", None),
        # Unless each has one, or it cannot get any worse.
        (f"<p>CVE-2026-1111: {V3_MEDIUM}. CVE-2026-2222: {V3_MEDIUM}</p>", "medium"),
        (f"<p>CVE-2026-1111: {V4_CRITICAL}. CVE-2026-2222: to follow.</p>", "critical"),
        # Scores in words, as MongoDB, PostgreSQL and WordPress give them.
        ("<p>CVSS v3.1 Base Score: 8.8</p>", "high"),
        ("<p>This has a CVSS score of 7.5 and</p>", "high"),
        ("<p>CVSS Score has been rated as 9.</p>", "critical"),
        ("<p>CVSS v4.0: 6.3</p>", "medium"),
        # Neither the version of CVSS nor a count of something is a score.
        ("<p>Scored with CVSS v3.1.</p>", None),
        ("<p>CVSS 3.1 applies to 5 of them.</p>", None),
        ("<p>Scored with CVSS, and fixed in 9.0.4.</p>", None),
        (severity_table("Severity", "Medium", "Critical", "Low"), "critical"),
        (f"<p>CVE-2026-1111, CVE-2026-2222</p>{severity_table('Severity', 'High', 'Low')}", "high"),
        (f"<p>CVE-2026-1111, CVE-2026-2222</p>{severity_table('Severity', 'High')}", None),
        # One that is given twice is still only one of the two.
        (
            "<p>CVE-2026-1111, CVE-2026-2222. Severity: high</p>"
            + severity_table("Severity", "High"),
            None,
        ),
        # A column of something else says nothing, and neither does one in another table.
        (severity_table("Impact", "Critical"), None),
        (severity_table("Impact", "Critical") + severity_table("Severity", "Low"), "low"),
        # Jenkins only has it in the address of a link.
        (f'<p><a href="https://www.first.org/cvss/#{V3_MEDIUM}">Severity (CVSS)</a></p>', "medium"),
    ],
)
def test_a_rating_is_only_taken_when_it_is_clear(site, description, severity) -> None:
    page = document(item(title="News", description=description))

    assert fetch_one(site, page)["severity"] == severity


@pytest.mark.parametrize(
    ("title", "description", "severity"),
    [
        ("Upcoming Critical PHP Security Release", "", "critical"),
        ("GitLab Critical Patch Release: 19.6.4", "", "critical"),
        ("Upcoming highly critical release on May 20 - PSA-2026-05-18", "", "critical"),
        ("A moderately critical release", "", None),
        ("Less critical than it looked", "", None),
        ("This is not critical", "", None),
        ("Missing Authentication for Critical Functionality", "", None),
        ("Incorrect Permission Assignment for Critical Resource", "", None),
        # It can be about anything, so only when there is nothing better.
        ("Critical infrastructure and this bug", "<p>Severity: medium</p>", "medium"),
    ],
)
def test_a_title_can_say_that_it_is_critical(site, title, description, severity) -> None:
    page = document(item(title=title, description=description))

    assert fetch_one(site, page)["severity"] == severity


def test_the_titles_rating_comes_first(site) -> None:
    page = document(item(rating="Moderately critical", description="<p>Severity: low</p>"))

    assert fetch_one(site, page)["severity"] == "medium"


@pytest.mark.parametrize("title", ["", "CVE-2026-153061"])
def test_a_title_that_says_nothing_is_replaced(site, title) -> None:
    """Kubernetes' RSS gives only the CVE, and puts what would be the title in the text."""
    page = document(item(title=title, description="kubelet: a *bad* flaw in a_b\n\nMore."))

    assert fetch_one(site, page)["summary"] == "kubelet: a *bad* flaw in a_b"


def test_an_item_with_no_title_or_text_still_has_a_summary(site) -> None:
    page = document(item(title="CVE-2026-153061", description=""))

    assert fetch_one(site, page)["summary"] == "CVE-2026-153061"


def test_a_title_is_put_on_one_line(site) -> None:
    page = document(item(title="nginx-1.30.9\nstable version,\n  with fixes\n"))

    assert fetch_one(site, page)["summary"] == "nginx-1.30.9 stable version, with fixes"


def test_a_later_osv_copy_changes_nothing_that_readers_see(site) -> None:
    """They tell items apart by ID, and the CVE number is what OSV's copies go by."""
    own = fetch_one(site, GRAFANA_ITEM)
    copy = osv_copy(1, "osv:Bitnami:grafana") | {
        "cve_id": "CVE-2026-111019",
        "ghsa_id": "CVE-2026-111019",
        "published_at": "2026-12-31T08:44:34+00:00",
    }

    (merged,) = deduplicate_advisories([copy, own])

    assert merged == own
    assert advisories_to_announce([merged], [own], notifications.Settings("critical")) == []


def test_only_items_that_match_are_kept(site) -> None:
    titles = ["Kibana 9.5.8 Security Update", "Elasticsearch 9.5.8 Security Update"]
    page = document(*(item(n, title=title, guid=str(n)) for n, title in enumerate(titles)))

    assert fetch_one(site, page, match="elasticsearch")["ghsa_id"] == "1"


def test_items_can_be_chosen_by_their_link_and_by_several_texts(site) -> None:
    """Only the links of MongoDB's say which are about the server, and not all are CVEs."""
    found = [
        ("CVE-2026-1111: A flaw", "https://jira.example/browse/TOOLS-1"),
        ("Server 8.3 released", "https://jira.example/browse/SERVER-1"),
        ("CVE-2026-3333: A flaw", "https://jira.example/browse/SERVER-3"),
    ]
    page = document(*(item(title=title, link=link, guid=link) for title, link in found))

    assert fetch_one(site, page, match=["browse/SERVER-", "CVE-"])["cve_id"] == "CVE-2026-3333"


def test_items_can_be_chosen_by_their_text(site) -> None:
    """Some of GitLab's releases only fix bugs."""
    site.pages[MODULES] = document(
        item(1, title="Security fixes"), item(2, title="CVE-free", description="<p>Bugs.</p>")
    )
    feed = {"name": "GitLab", "url": MODULES, "contains": "cve-2026-"}
    result = rss.fetch_advisories({"feeds": [feed]})

    assert [advisory["summary"] for advisory in result.advisories] == ["Security fixes"]
    assert result.warnings == []


def test_earlier_matches_stay_published_when_none_are_left(site) -> None:
    """Elastic's feed covers a few weeks, which can pass with nothing on Elasticsearch."""
    site.pages[MODULES] = document(item(1, title="Kibana", days=1), item(2, title="APM", days=9))
    feed = {"name": "Elasticsearch", "url": MODULES, "match": "Elasticsearch"}
    result = rss.fetch_advisories({"feeds": [feed]})

    assert (result.advisories, result.failed, result.warnings) == ([], [], [])
    label = "rss:Elasticsearch"
    assert result.oldest == {label: days_ago(9)}
    old, withdrawn = ({"repo": label, "published_at": days_ago(n).isoformat()} for n in (20, 3))
    assert published_to_keep(result, [old, withdrawn]) == [old]


@pytest.mark.parametrize(
    ("link", "expected"),
    [
        ("/cve-1.html", "https://www.drupal.org/cve-1.html"),
        ("", ""),
        ("javascript:alert(1)", ""),
        ("http://[bad", ""),
        # The feed itself came over HTTPS, so its site has that.
        ("http://www.drupal.org/cve-1.html", "https://www.drupal.org/cve-1.html"),
        ("http://www.drupal.org.evil.example/", "http://www.drupal.org.evil.example/"),
        ("http://other.example/", "http://other.example/"),
    ],
)
def test_a_link_is_completed_from_the_feeds_address(site, link, expected) -> None:
    assert fetch_one(site, document(item(link=link)))["html_url"] == expected


def test_a_feed_with_broken_links_can_be_given_a_page(site) -> None:
    page = document(item(link="/gone.html"))

    assert (
        fetch_one(site, page, link="https://good.example/")["html_url"] == "https://good.example/"
    )


KUBERNETES = {
    "version": "https://jsonfeed.org/version/1.1",
    "items": [
        {
            "id": "CVE-2026-124275",
            "url": "https://github.com/kubernetes/kubernetes/issues/144000",
            "external_url": "https://www.cve.org/cverecord?id=CVE-2026-124275",
            "summary": "kube-apiserver remote code execution",
            "content_text": f"CVSS Rating: [{V3_MEDIUM}](https://first.org/#{V3_MEDIUM})\n\n"
            "### Am I vulnerable?\n\nIf you run `kube-apiserver`. Like CVE-2026-1111.",
            "date_published": "2026-12-08T16:28:26Z",
        }
    ],
}


def test_a_json_feed_is_read(site) -> None:
    assert fetch_one(site, json.dumps(KUBERNETES).encode()) == {
        "ghsa_id": "CVE-2026-124275",
        "cve_id": "CVE-2026-124275",
        "html_url": "https://github.com/kubernetes/kubernetes/issues/144000",
        "summary": "kube-apiserver remote code execution",
        "description": KUBERNETES["items"][0]["content_text"],
        "severity": "medium",
        "published_at": "2026-12-08T16:28:26+00:00",
        "repo": "rss:x",
        "cvss": {"score": 5.4, "vector_string": V3_MEDIUM},
    }


def test_a_json_feed_can_have_html_and_tags(site) -> None:
    entry = {"id": 7, "title": "A fix", "content_html": "<p>Go <b>now</b>.</p>", "tags": ["core"]}
    page = json.dumps({"items": [entry, entry | {"tags": []}]}).encode()
    advisory = fetch_one(site, page, category="core")

    assert (advisory["ghsa_id"], advisory["summary"]) == ("7", "A fix")
    assert advisory["description"] == "Go now."


@pytest.mark.parametrize("page", [b'{"items": []}', b'{"error": "gone"}', b"{broken"])
def test_json_that_is_not_a_feed_is_a_failure(site, page) -> None:
    site.pages[MODULES] = page

    assert rss.fetch_advisories({"feeds": [{"name": "x", "url": MODULES}]}).failed == ["rss:x"]


def test_more_than_one_page_can_be_read(site) -> None:
    """Elastic can publish as many advisories in an hour as its feed holds."""
    site.pages[MODULES] = document(item(1, days=1))
    site.pages[f"{MODULES}?page=1"] = document(item(2, days=5))
    site.pages[f"{MODULES}?page=2"] = document(item(3, days=9))
    result = rss.fetch_advisories({"feeds": [{"name": "x", "url": MODULES, "pages": 3}]})

    assert [a["ghsa_id"][-1] for a in result.advisories] == ["1", "2", "3"]
    assert result.oldest == {"rss:x": days_ago(9)}


def test_the_full_text_is_used_where_there_is_one(site) -> None:
    """In WordPress' feed the description is only the start of it."""
    page = document(item(title="WordPress 7.1.2", description="<p>It is out. […]</p>"))
    namespace = b'<rss xmlns:content="http://purl.org/rss/1.0/modules/content/" '
    full = b"<content:encoded>&lt;p&gt;CVE-2026-1234 is fixed.&lt;/p&gt;</content:encoded></item>"
    advisory = fetch_one(site, page.replace(b"<rss ", namespace).replace(b"</item>", full))

    assert advisory["description"] == "CVE-2026-1234 is fixed."
    assert advisory["cve_id"] == "CVE-2026-1234"


NODE = "https://www.drupal.org/en/blog/vulnerability/december-2026"

# The markup of a page on nodejs.org, shortened.
NODE_PAGE = f"""\
<html><head><title>x</title></head><body><nav>Learn, About, CVE-2020-0001</nav>
<main><h1>December security releases</h1><section><a href="/u">The Node.js Project</a></section>
<h2 id="a">Use-after-free (CVE-2026-5555)<a href="#a"><svg>x</svg></a></h2>
<p>{V4_CRITICAL}</p><ul><li>Affects <strong>24.x</strong>.</li></ul>
<pre><button>Copy</button>npm i
</pre></main><footer>CVE-2020-0002</footer></body></html>"""


def follow(site, *items: dict) -> SourceResult:
    site.pages[MODULES] = document(*items)
    feed = {"name": "Node.js", "url": MODULES, "follow_links": True}
    return rss.fetch_advisories({"feeds": [feed]})


def test_the_text_can_come_from_the_page_that_an_item_links_to(site) -> None:
    """Node.js' feed has only titles, which do not even name the CVEs."""
    site.pages[NODE] = NODE_PAGE.encode()
    (advisory,) = follow(site, item(title="December releases", link=NODE)).advisories

    assert advisory["description"] == (
        f"#### Use-after-free (CVE-2026-5555)\n\n{V4_CRITICAL}\n- Affects 24.x.\n\n```\nnpm i\n```"
    )
    assert (advisory["cve_id"], advisory["severity"]) == ("CVE-2026-5555", "critical")


# The markup of an advisory on civicrm.org, shortened. Its site runs on a later version of
# Drupal, where a field's name has no colon.
CIVICRM_PAGE = """\
<html><body><div><h1 class="page-header"><span>Zapier</span></h1></div>
<div class="container"><section><article class="advisory">
<div class="field field--name-body field--item"><p>Anyone can register a webhook.</p></div>
<div class="field field--name-field-sa-risk field--label-above">
  <div class="field--label">Security Risk</div>
  <div class="field--item">Highly Critical</div>
</div>
<div class="field field--name-field-sa-affected-versions field--label-above">
  <div class="field--label">Affected Versions</div>
  <div class="field--item"><p>Zapier (<code>zapier_x</code>) v1.0 and earlier</p></div>
</div>
<div class="field field--name-field-sa-fixed-versions field--label-above">
  <div class="field--label">Fixed Versions</div><div class="field--item"><p>v1.1</p></div>
</div>
<div class="field field--name-field-sa-credits field--label-above">
  <div class="field--label">Credits</div><div class="field--item"><p>Someone</p></div>
</div></article></section></div><section><h2>Work with an expert</h2></section><footer>x</footer>
</body></html>"""


def test_a_page_with_a_field_for_everything_is_read(site) -> None:
    site.pages[NODE] = CIVICRM_PAGE.encode()
    (advisory,) = follow(
        site, item(title="CIVI-CONTRIB-2026-PQ9-JP9: Zapier", link=NODE)
    ).advisories

    assert advisory["description"] == (
        "Anyone can register a webhook.\n\n"
        "Security Risk: Highly Critical\n\n"
        "Affected Versions: Zapier (`zapier_x`) v1.0 and earlier\n\n"
        "Fixed Versions: v1.1"
    )
    assert advisory["severity"] == "critical"
    assert affected_packages(advisory) == ["Zapier (zapier_x) v1.0 and earlier (patched: v1.1)"]


def test_affected_versions_can_be_known_without_the_fixed_ones(site) -> None:
    site.pages[NODE] = CIVICRM_PAGE.replace("Fixed Versions", "Fixed In").encode()
    (advisory,) = follow(site, item(title="Zapier", link=NODE)).advisories

    assert affected_packages(advisory) == ["Zapier (zapier_x) v1.0 and earlier"]


IMPACTED = "<p><strong>Impacted Versions:</strong> GitLab CE/EE: all before 19.4.13<br>CVSS 6.7</p>"


@pytest.mark.parametrize(
    ("description", "expected"),
    [
        (IMPACTED, ["GitLab CE/EE: all before 19.4.13"]),
        # Nobody could tell which of the CVEs these are for.
        (IMPACTED * 2, []),
        # Even if the second is in the part that is cut off.
        (IMPACTED + "<p>More.</p>" * 3000 + IMPACTED, []),
    ],
)
def test_impacted_versions_are_read_if_they_are_for_everything(site, description, expected) -> None:
    advisory = fetch_one(site, document(item(title="GitLab 19.6.4", description=description)))

    assert affected_packages(advisory) == expected


def test_a_blog_post_starts_with_its_text(site) -> None:
    """An alert only has room for the first few lines."""
    site.pages[NODE] = b"""<h1>Security Release</h1><article><div class="panel">
<div class="panel-pane pane-node-created"><span>Published</span><div>2026-12-02</div></div>
<div class="panel-pane pane-node-author"><span>Written by</span><div>dev-team</div></div></div>
<div class="content"><p>There has been a security release.</p></div></article>"""
    (advisory,) = follow(site, item(title="Security Release", link=NODE)).advisories

    assert advisory["description"] == "There has been a security release."


# The markup of an e-mail on mail-archive.com, shortened.
MAIL_PAGE = """\
<html><body><h1><span>[pfx-ann] Postfix 3.11.8</span></h1><p>Mon, 23 Nov 2026 CVE-2020-0001</p>
<div itemprop="articleBody" class="msgBody">
<!--X-Body-of-Message-->
<pre>See <a rel="nofollow" href="https://www.postfix.org/">https://www.postfix.org/</a></pre><pre>

Relevant if your configuration has &quot;&lt;=&quot; in it.

This release addresses medium-impact problems
that need to be fixed.

Bugs
----

  * &quot;&gt;=&quot; was ignored. This is
    CVE-2026-5555.

{ending}
Postfix-announce mailing list. To unsubscribe, CVE-2020-0002
</pre>

</div>
<div class="msgButtons margintopdouble"><a href="msg00115.html">Previous message</a></div>
</body></html>"""


@pytest.mark.parametrize("ending", ["_" * 47, "-- ", "--"])
def test_an_email_in_the_archive_of_a_mailing_list_is_read(site, ending) -> None:
    """Postfix announces its releases on a mailing list, and nowhere else."""
    site.pages[NODE] = MAIL_PAGE.format(ending=ending).encode()
    old_address = NODE.replace("https:", "http:")
    (advisory,) = follow(site, item(title="[pfx-ann] Postfix 3.11.8", link=old_address)).advisories

    assert (advisory["summary"], advisory["html_url"]) == ("Postfix 3.11.8", NODE)
    assert (advisory["severity"], advisory["cve_id"]) == ("medium", "CVE-2026-5555")
    html = MARKDOWN.render(advisory["description"])
    assert "<p>This release addresses medium-impact problems\nthat need to be fixed.</p>" in html
    assert (
        "Bugs</h2>\n<ul>\n<li>&quot;&gt;=&quot; was ignored. This is\nCVE-2026-5555.</li>" in html
    )
    assert "mailing list" not in html


def test_titles_are_still_published_if_a_page_cannot_be_read(site) -> None:
    result = follow(site, item(1, link=NODE, days=2), item(2, link=f"{NODE}-2", days=1))

    assert len(result.advisories) == 2
    assert result.succeeded == ["rss:Node.js"]
    assert "Could not read a page linked from rss:Node.js" in result.warnings[0]
    # Giving up on a page takes a while, and the others would very likely fail as well.
    assert {url for url, _ in site.calls} == {MODULES, f"{NODE}-2"}


def test_only_pages_on_the_feeds_own_site_are_read(site) -> None:
    page = "https://169.254.169.254/latest/meta-data"
    result = follow(site, item(link=page))

    assert [url for url, _ in site.calls] == [MODULES]
    assert (len(result.advisories), result.warnings) == (1, [])


def test_only_the_pages_of_the_latest_items_are_read(site) -> None:
    links = [f"https://www.drupal.org/{n}" for n in range(rss.FOLLOWED + 5)]
    site.pages |= dict.fromkeys(links, NODE_PAGE.encode())
    # The latest is last.
    follow(site, *(item(n, link=link, days=50 - n) for n, link in enumerate(links)))

    assert {url for url, _ in site.calls} == {MODULES, *links[5:]}


def test_a_long_text_ends_at_a_line_and_links_to_the_rest(site) -> None:
    """PostgreSQL's list of CVEs is one paragraph, and was left out altogether."""
    lines = "".join(f"<li>CVE number {n} of many more than could fit here</li>" for n in range(900))
    advisory = fetch_one(site, document(item(title="Out now", description=f"<ul>{lines}</ul>")))
    *listed, blank, rest = advisory["description"].splitlines()

    assert len(advisory["description"]) < rss.MAX_PAGE_TEXT + 100
    assert len(listed) > 200
    assert all(line.endswith("could fit here") for line in listed)
    assert (blank, rest) == ("", "[Read the rest](<https://classic.drupal.org/sa-contrib-2026-1>)")


def test_a_long_text_that_ends_in_code_does_not_take_the_link_along(site) -> None:
    code = "echo a line of code\n" * 900
    advisory = fetch_one(site, document(item(title="Out now", description=f"<pre>{code}</pre>")))

    assert advisory["description"].count("```") == 2
    html = MARKDOWN.render(advisory["description"])
    assert html.endswith(
        '<p><a href="https://classic.drupal.org/sa-contrib-2026-1">Read the rest</a></p>\n'
    )
