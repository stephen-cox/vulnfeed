"""Tests for the RSS source, which reads projects' own advisory feeds."""

from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from html import escape
from unittest.mock import Mock, patch

import pytest
import requests
import yaml

from vulnfeed import notifications
from vulnfeed.aggregate import deduplicate_advisories
from vulnfeed.feed import MARKDOWN, read_published_advisories
from vulnfeed.notifications import advisories_to_announce
from vulnfeed.run import main
from vulnfeed.sources import osv, rss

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
    }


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
        ("A critical bug in something", None),
    ],
)
def test_severity_comes_from_the_title(site, title, severity) -> None:
    assert fetch(site, item(title=title)).advisories[0]["severity"] == severity


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Drupal core - Critical - XSS - SA-CORE-2026-020", "DRUPAL-CORE-2026-020"),
        ("CIVI-SA-2026-24: RCE via File API", "CIVI-SA-2026-24"),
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
            "severity": None,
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
