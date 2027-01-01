"""Tests for the published landing page."""

import re
from datetime import UTC, datetime, timedelta, timezone
from html.parser import HTMLParser
from unittest.mock import patch

import pytest

from vulnfeed.feed import read_build_time, read_published_advisories
from vulnfeed.page import generate_index
from vulnfeed.run import main

VOID_ELEMENTS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track"}
)

CONFIG = {
    "site": {
        "url": "https://example.github.io/vulnfeed",
        "github": "https://github.com/example/vulnfeed",
    },
    "feeds": [
        {"source": "github", "repos": ["owner/repo", "other/project"]},
        {"source": "ghsa", "packages": [{"ecosystem": "composer", "name": "vendor/widget"}]},
    ],
}

ADVISORIES = [
    {
        "ghsa_id": "GHSA-1",
        "html_url": "https://github.com/owner/repo/security/advisories/GHSA-1",
        "summary": "SQL injection in query parser",
        "severity": "critical",
        "published_at": "2026-04-01T12:00:00Z",
        "repo": "owner/repo",
        "cve_id": "CVE-2026-1234",
        "cvss": {"score": 9.8, "vector_string": "CVSS:3.1/AV:N"},
    },
    {
        "ghsa_id": "GHSA-2",
        "html_url": "https://github.com/owner/repo/security/advisories/GHSA-2",
        "summary": "Open redirect",
        "severity": "low",
        "published_at": "2026-03-01T00:00:00Z",
        "repo": "owner/repo",
    },
]


class TagBalanceChecker(HTMLParser):
    """Confirms every non-void element is closed, in order."""

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        if tag not in VOID_ELEMENTS:
            self.stack.append(tag)

    def handle_endtag(self, tag) -> None:
        if tag in VOID_ELEMENTS:
            return
        if not self.stack:
            self.errors.append(f"closing </{tag}> with nothing open")
        elif self.stack[-1] != tag:
            self.errors.append(f"closing </{tag}> while <{self.stack[-1]}> is open")
        else:
            self.stack.pop()


def assert_well_formed(html: str) -> None:
    checker = TagBalanceChecker()
    checker.feed(html)
    checker.close()
    assert checker.errors == [], checker.errors
    assert checker.stack == [], f"unclosed tags: {checker.stack}"


def test_index_with_advisories_is_well_formed() -> None:
    assert_well_formed(generate_index(CONFIG, ADVISORIES))


def test_index_without_advisories_is_well_formed() -> None:
    assert_well_formed(generate_index(CONFIG, []))
    assert_well_formed(generate_index(CONFIG))


def test_index_renders_each_advisory() -> None:
    html = generate_index(CONFIG, ADVISORIES)

    assert "SQL injection in query parser" in html
    assert "https://github.com/owner/repo/security/advisories/GHSA-1" in html
    assert "CVE-2026-1234" in html
    assert "CVSS 9.8 (CVSS:3.1/AV:N)" in html
    assert "1 Apr 2026" in html
    assert "owner/repo" in html


def test_index_distinguishes_severities() -> None:
    html = generate_index(CONFIG, ADVISORIES)

    assert '<span class="badge critical">CRITICAL</span>' in html
    assert '<span class="badge low">LOW</span>' in html


def test_index_falls_back_to_the_unknown_badge() -> None:
    html = generate_index(CONFIG, [{**ADVISORIES[1], "severity": None}])

    assert '<span class="badge unknown">UNKNOWN</span>' in html


def test_index_says_when_the_advisories_were_fetched() -> None:
    summer = datetime(2026, 7, 1, 1, 30, tzinfo=timezone(timedelta(hours=2)))
    html = generate_index(CONFIG, ADVISORIES, summer)

    assert ">2 advisories, last updated 30 Jun 2026 at 23:30 UTC.<" in html


def test_index_claims_no_time_it_does_not_know() -> None:
    html = generate_index(CONFIG, ADVISORIES)

    assert ">2 advisories.<" in html
    assert "last updated" not in html


@pytest.mark.parametrize("built", ["Thu, 01 Jan 2026 08:17:05 +0000", "soon", None])
def test_rebuilding_the_page_does_not_make_the_feed_look_fresh(tmp_path, built) -> None:
    """Every push did, which could hide that scheduled updates had stopped."""
    from vulnfeed.feed import generate_feed

    config_file, feed_path = tmp_path / "config.yaml", tmp_path / "feed.xml"
    config_file.write_text("feeds:\n  - source: github\n    repos: [owner/repo]\n")
    element = f"<lastBuildDate>{built}</lastBuildDate>" if built else ""
    feed = generate_feed(ADVISORIES).decode()
    feed_path.write_text(re.sub("<lastBuildDate>.*</lastBuildDate>", element, feed))

    main(config_path=str(config_file), output_path=str(feed_path), index_only=True)

    html = (tmp_path / "index.html").read_text()
    if built and built.startswith("Thu"):
        assert "2 advisories, last updated 1 Jan 2026 at 08:17 UTC." in html
    else:
        assert "2 advisories." in html
        assert "last updated" not in html


def test_a_run_shows_the_same_time_on_the_page_and_in_the_feed(tmp_path) -> None:
    config_file, feed_path = tmp_path / "config.yaml", tmp_path / "feed.xml"
    config_file.write_text("feeds:\n  - source: github\n    repos: [owner/repo]\n")

    before = datetime.now(UTC).replace(second=0, microsecond=0)
    with patch("vulnfeed.sources.github.fetch_repo_advisories", return_value=[dict(ADVISORIES[0])]):
        main(config_path=str(config_file), output_path=str(feed_path))

    (shown,) = re.findall(r"last updated ([^.]+)\.", (tmp_path / "index.html").read_text())
    on_page = datetime.strptime(shown, "%d %b %Y at %H:%M UTC").replace(tzinfo=UTC)
    assert before <= on_page <= datetime.now(UTC)
    assert abs(read_build_time(str(feed_path)) - on_page) < timedelta(minutes=2)


def test_index_declares_feed_autodiscovery() -> None:
    """Without this, browsers and reader extensions cannot find the feed."""
    html = generate_index(CONFIG, ADVISORIES)

    assert (
        '<link rel="alternate" type="application/rss+xml" '
        'title="VulnFeed — Security Advisories" '
        'href="https://example.github.io/vulnfeed/feed.xml">'
    ) in html


def test_index_without_a_fetch_shows_a_placeholder_not_an_empty_claim() -> None:
    """--index-only renders before any fetch; it must not claim zero advisories."""
    html = generate_index(CONFIG)

    assert "has not been generated yet" in html
    assert "No advisories are currently published" not in html


def test_index_with_an_empty_feed_says_so() -> None:
    html = generate_index(CONFIG, [])

    assert "No advisories are currently published" in html
    assert ">0 advisories.<" in html


def test_index_lists_both_source_types() -> None:
    html = generate_index(CONFIG, ADVISORIES)

    assert "Repository security advisories" in html
    assert "<li>owner/repo</li>" in html
    assert "Advisory database, by package" in html
    assert "<li>composer:vendor/widget</li>" in html


def test_index_lists_osv_and_kev_targets() -> None:
    feeds = [
        {"source": "osv", "repos": ["owner/repo", "https://gitlab.com/group/repo"]},
        {"source": "osv", "packages": [{"ecosystem": "Packagist", "name": "vendor/widget"}]},
        {"source": "cve", "products": ["nodejs node"]},
        {"source": "kev", "products": ["wordpress core"]},
        {"source": "rss", "feeds": [{"name": "Drupal core", "url": "https://x"}]},
    ]
    html = generate_index({"feeds": feeds}, [])

    assert "CVEs from OSV.dev, by repository" in html
    assert "<li>owner/repo</li>" in html
    assert "<li>gitlab.com/group/repo</li>" in html
    assert "<li>Packagist:vendor/widget</li>" in html
    assert "The CVE list, by product" in html
    assert "<li>nodejs node</li>" in html
    assert "Known exploited vulnerabilities, by product" in html
    assert "<li>wordpress core</li>" in html
    assert "<li>Drupal core</li>" in html
    assert_well_formed(html)


def test_index_handles_malformed_entries() -> None:
    """The page is built after everything is fetched, so an error here lost the whole run."""
    keys = {
        "github": "repos",
        "ghsa": "packages",
        "osv": "repos",
        "kev": "products",
        "cve": "products",
    }
    blank = [{"source": source, key: None} for source, key in keys.items()]
    feeds = ["github", None, *blank, {"source": "ghsa", "packages": ["vendor/widget"]}]
    html = generate_index({"feeds": [*feeds, {"source": "github", "repos": [None, "o/r"]}]}, [])

    assert "<li>vendor/widget</li>" in html
    assert "<li>o/r</li>" in html
    assert_well_formed(html)


def test_index_handles_a_config_with_no_feeds() -> None:
    html = generate_index({"site": {}}, [])

    assert "Nothing is configured." in html
    assert_well_formed(html)


def test_index_escapes_advisory_text() -> None:
    """Advisory summaries are third-party text and must not inject markup."""
    hostile = {
        **ADVISORIES[1],
        "summary": '<script>alert("xss")</script>',
        "html_url": 'https://example.com/"><script>alert(1)</script>',
        "repo": "owner/<b>repo</b>",
    }

    html = generate_index(CONFIG, [hostile])

    # The page has one of its own, for the filters.
    assert html.count("<script") == generate_index(CONFIG, ADVISORIES).count("<script") == 1
    assert "<b>" not in html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html
    assert "&lt;b&gt;repo&lt;/b&gt;" in html
    assert_well_formed(html)


class FilterReader(HTMLParser):
    """Collects what the filters offer, and what they compare it with."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.applications: list[str] = []
        self.severities: list[str] = []
        self.advisories: list[tuple[str, str]] = []
        self.in_option = False
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs) -> None:
        attributes = dict(attrs)
        self.in_option = tag == "option" and "value" not in attributes
        if attributes.get("name") == "severity":
            self.severities.append(attributes["value"])
        if attributes.get("class") == "advisory":
            self.advisories.append((attributes["data-application"], attributes["data-severity"]))

    def handle_data(self, data) -> None:
        if self.in_option:
            self.applications.append(data)
            self.in_option = False


def test_index_filters_by_application_whatever_the_source() -> None:
    config = {**CONFIG, "applications": ["Zebra", {"name": "Widget <3", "also": "owner"}]}
    labels = ["owner/repo", "osv:Ubuntu:widget-3", "kev:alpha"]
    page = FilterReader(
        generate_index(config, [{**ADVISORIES[0], "repo": label} for label in labels])
    )

    assert page.applications == ["alpha", "Widget <3", "Zebra"]
    assert [application for application, _ in page.advisories] == [
        "Widget <3",
        "Widget <3",
        "alpha",
    ]


@pytest.mark.parametrize(
    ("severity", "counts_as"),
    [
        ("exploited", "exploited"),
        ("critical", "critical"),
        ("HIGH", "high"),
        ("medium", "medium"),
        ("low", "low"),
        ("unknown", "unknown"),
        ("moderate", "unknown"),
        (None, "unknown"),
    ],
)
def test_every_severity_can_be_filtered(severity, counts_as) -> None:
    page = FilterReader(generate_index(CONFIG, [{**ADVISORIES[0], "severity": severity}]))

    assert page.advisories == [("owner/repo", counts_as)]
    assert page.severities == ["exploited", "critical", "high", "medium", "low", "unknown"]


def test_filters_are_hidden_until_the_script_has_something_to_filter() -> None:
    """They do nothing without JavaScript, or on a page with no advisories."""
    for advisories in (None, [], ADVISORIES):
        html = generate_index(CONFIG, advisories)
        assert '<form class="filters" id="filters" autocomplete="off" hidden>' in html


def test_index_handles_advisories_missing_optional_fields() -> None:
    bare = {"ghsa_id": "GHSA-bare", "repo": "owner/repo"}

    html = generate_index(CONFIG, [bare])

    assert "Untitled advisory" in html
    assert "date unknown" in html
    assert_well_formed(html)


def test_index_declares_a_dark_mode_palette() -> None:
    assert "@media (prefers-color-scheme: dark)" in generate_index(CONFIG, ADVISORIES)


def test_index_declares_a_mobile_breakpoint() -> None:
    html = generate_index(CONFIG, ADVISORIES)

    assert 'name="viewport"' in html
    assert "@media (max-width: 32rem)" in html


def test_read_published_advisories_returns_none_without_a_feed(tmp_path) -> None:
    assert read_published_advisories(str(tmp_path / "missing.xml")) is None


def test_read_published_advisories_survives_a_corrupt_feed(tmp_path, caplog) -> None:
    corrupt = tmp_path / "feed.xml"
    corrupt.write_text("<rss><channel>truncated")

    with caplog.at_level("WARNING", logger="vulnfeed"):
        assert read_published_advisories(str(corrupt)) is None

    assert "Could not parse" in caplog.text


def test_index_only_reuses_the_published_feed(tmp_path) -> None:
    """A push rebuilds the page without fetching; it must not wipe the advisories."""
    from vulnfeed.feed import generate_feed

    config_file = tmp_path / "config.yaml"
    config_file.write_text("feeds:\n  - source: github\n    repos: [owner/repo]\n")
    feed_path = tmp_path / "public" / "feed.xml"
    feed_path.parent.mkdir()
    feed_path.write_bytes(generate_feed(ADVISORIES))

    main(config_path=str(config_file), output_path=str(feed_path), index_only=True)

    html = (feed_path.parent / "index.html").read_text()
    assert "SQL injection in query parser" in html
    assert "Open redirect" in html
    assert "has not been generated yet" not in html


def test_index_only_round_trips_severity_repo_and_cve(tmp_path) -> None:
    from vulnfeed.feed import generate_feed

    feed_path = tmp_path / "feed.xml"
    feed_path.write_bytes(generate_feed(ADVISORIES))

    recovered = read_published_advisories(str(feed_path))

    assert [a["summary"] for a in recovered] == [
        "SQL injection in query parser",
        "Open redirect",
    ]
    assert [a["severity"] for a in recovered] == ["critical", "low"]
    assert [a["repo"] for a in recovered] == ["owner/repo", "owner/repo"]
    assert [a["cve_id"] for a in recovered] == ["CVE-2026-1234", None]
    assert [a["ghsa_id"] for a in recovered] == ["GHSA-1", "GHSA-2"]


@pytest.mark.parametrize(
    ("cvss", "shown"),
    [
        ({"score": 9.8, "vector_string": "CVSS:3.1/AV:N"}, "<span>CVSS 9.8 (CVSS:3.1/AV:N)</span>"),
        ({"score": 7, "vector_string": None}, "<span>CVSS 7</span>"),
        ({"score": None, "vector_string": "CVSS:3.1/AV:N"}, "<span>CVSS CVSS:3.1/AV:N</span>"),
        (None, None),
    ],
    ids=["both", "score", "vector", "neither"],
)
def test_cvss_survives_being_read_back_from_the_feed(tmp_path, cvss, shown) -> None:
    from vulnfeed.feed import generate_feed

    feed_path = tmp_path / "feed.xml"
    feed_path.write_bytes(generate_feed([{**ADVISORIES[0], "cvss": cvss}]))

    html = generate_index(CONFIG, read_published_advisories(str(feed_path)))

    assert shown in html if shown else "<span>CVSS" not in html


def test_index_only_before_any_feed_exists_shows_the_placeholder(tmp_path) -> None:
    config_file = tmp_path / "config.yaml"
    config_file.write_text("feeds:\n  - source: github\n    repos: [owner/repo]\n")
    feed_path = tmp_path / "public" / "feed.xml"

    main(config_path=str(config_file), output_path=str(feed_path), index_only=True)

    html = (feed_path.parent / "index.html").read_text()
    assert "has not been generated yet" in html


def test_index_only_round_trips_dates() -> None:
    """RSS pubDate is RFC 2822, not the API's ISO 8601 — both must parse."""
    from vulnfeed.advisory import published_at

    assert published_at({"published_at": "Wed, 14 Jun 2023 04:00:00 +0000"}).year == 2023
    assert published_at({"published_at": "2026-04-01T12:00:00Z"}).year == 2026


def test_index_only_renders_real_dates_from_a_published_feed(tmp_path) -> None:
    from vulnfeed.feed import generate_feed

    config_file = tmp_path / "config.yaml"
    config_file.write_text("feeds:\n  - source: github\n    repos: [owner/repo]\n")
    feed_path = tmp_path / "public" / "feed.xml"
    feed_path.parent.mkdir()
    feed_path.write_bytes(generate_feed(ADVISORIES))

    main(config_path=str(config_file), output_path=str(feed_path), index_only=True)

    html = (feed_path.parent / "index.html").read_text()
    assert "1 Apr 2026" in html
    assert "date unknown" not in html
