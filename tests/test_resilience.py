"""One bad advisory, config entry or target must not cost subscribers the feed."""

import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest
import requests

from vulnfeed.run import collect_advisories, main

PREVIOUS_FEED = b"<rss>previously published</rss>"


def advisory(ghsa_id: str, **extra) -> dict:
    return {
        "ghsa_id": ghsa_id,
        "html_url": f"https://github.com/owner/repo/security/advisories/{ghsa_id}",
        "summary": f"Summary of {ghsa_id}",
        "severity": "high",
        "published_at": "2026-04-01T12:00:00Z",
        "description": "Body",
        **extra,
    }


@pytest.fixture
def run(tmp_path):
    """Run main() against canned per-repo results, returning its exit code."""

    def _run(fetched: dict, feeds: str | None = None, **kwargs) -> int:
        repos = "".join(f"      - {repo}\n" for repo in fetched)
        config_file = tmp_path / "config.yaml"
        config_file.write_text(feeds or f"feeds:\n  - source: github\n    repos:\n{repos}")

        def fake_fetch(repo, token=None):
            if isinstance(fetched[repo], Exception):
                raise fetched[repo]
            return [dict(item) for item in fetched[repo]]

        with patch("vulnfeed.sources.github.fetch_repo_advisories", side_effect=fake_fetch):
            return main(
                config_path=str(config_file), output_path=str(tmp_path / "feed.xml"), **kwargs
            )

    return _run


def feed_items(tmp_path) -> dict[str, dict]:
    channel = ET.parse(tmp_path / "feed.xml").getroot().find("channel")
    return {
        item.findtext("guid"): {child.tag: child.text for child in item}
        for item in channel.findall("item")
    }


@pytest.mark.parametrize(
    "bad", ["\x1b", "\x00", "\x08", "\ufffe", "\ud800"], ids=["esc", "nul", "bs", "fffe", "lone"]
)
def test_characters_xml_cannot_hold_are_removed(run, tmp_path, bad) -> None:
    """They reach the API in proof-of-concept text and used to abort the run."""
    exotic = advisory(
        "GHSA-bad",
        summary=f"Escape{bad} injection",
        description=f"PoC: {bad}[31m\ttabs,\nnewlines, é and 🔥 survive",
        vulnerabilities=[{"package": {"ecosystem": "pip", "name": f"wid{bad}get"}}],
    )

    assert run({"owner/repo": [exotic, advisory("GHSA-ok")]}) == 0

    items = feed_items(tmp_path)
    assert set(items) == {"GHSA-bad", "GHSA-ok"}
    assert items["GHSA-bad"]["title"] == "[HIGH] owner/repo — Escape injection"
    assert "pip/widget" in items["GHSA-bad"]["description"]
    assert "[31m\ttabs,\nnewlines, é and 🔥 survive" in items["GHSA-bad"]["description"]
    assert "Escape injection" in (tmp_path / "index.html").read_text()


def test_unparseable_published_at_is_published_without_a_date(run, tmp_path) -> None:
    assert run({"owner/repo": [advisory("GHSA-undated", published_at="soon")]}) == 0

    assert "pubDate" not in feed_items(tmp_path)["GHSA-undated"]
    assert "date unknown" in (tmp_path / "index.html").read_text()


@pytest.mark.parametrize(
    "malformed", [{"vulnerabilities": ["not a mapping"]}, {"summary": None}], ids=["feed", "page"]
)
def test_an_unrenderable_advisory_is_left_out_of_feed_and_page(
    run, tmp_path, caplog, malformed
) -> None:
    """Whichever output it breaks, both must still list the same advisories."""
    broken = advisory("GHSA-broken", **malformed)

    assert run({"owner/repo": [broken, advisory("GHSA-ok")]}) == 0

    assert set(feed_items(tmp_path)) == {"GHSA-ok"}
    page = (tmp_path / "index.html").read_text()
    assert "GHSA-ok" in page
    assert "GHSA-broken" not in page
    assert "GHSA-broken" in caplog.text


def test_feed_is_kept_when_no_advisory_can_be_rendered(run, tmp_path) -> None:
    """Every record failing means the API or this code changed, not bad data."""
    (tmp_path / "feed.xml").write_bytes(PREVIOUS_FEED)

    assert run({"owner/repo": [advisory("GHSA-1", summary=None)]}) == 1

    assert (tmp_path / "feed.xml").read_bytes() == PREVIOUS_FEED


@pytest.mark.parametrize(
    "feeds",
    [
        "feeds:\n  - source: githb\n    repos: [owner/repo]\n",
        "feeds:\n  - source: github\n    repo: [owner/repo]\n",
        "feeds:\n  - source: ghsa\n    packages:\n      - nme: widget\n",
        "feeds: []\n",
        "feed:\n  - source: github\n    repos: [owner/repo]\n",
    ],
    ids=["source-typo", "repos-typo", "name-typo", "no-feeds", "feeds-typo"],
)
def test_an_invalid_config_does_not_replace_the_feed(run, tmp_path, feeds) -> None:
    """Fetching nothing was reported as success, publishing an empty feed."""
    (tmp_path / "feed.xml").write_bytes(PREVIOUS_FEED)

    assert run({"owner/repo": [advisory("GHSA-1")]}, feeds=feeds) == 1

    assert (tmp_path / "feed.xml").read_bytes() == PREVIOUS_FEED


@pytest.mark.parametrize(
    ("entry", "reported"),
    [
        ("  - source: githb\n    repos: [owner/other]\n", "githb"),
        ("  - source: github\n    repo: [owner/other]\n", "github"),
        ("  - source: ghsa\n    packages:\n      - nme: widget\n", "widget"),
        ("  - source: ghsa\n    packages: [vendor/widget]\n", "vendor/widget"),
        ("  - source: ghsa\n    packages:\n", "ghsa"),
        ("  - source: github\n    repos:\n", "github"),
        ("  - source: github\n    repos:\n      -\n", "None"),
        ("  - source: kev\n    products:\n", "kev"),
        ("  - source: osv\n    repos:\n", "osv"),
        ("  - source: rss\n    feeds:\n", "rss"),
        ("  - github\n", "github"),
        ("  -\n", "None"),
    ],
    ids=[
        "source-typo",
        "repos-typo",
        "name-typo",
        "package-as-text",
        "blank-packages",
        "blank-repos",
        "blank-repo",
        "blank-products",
        "blank-osv-repos",
        "blank-rss-feeds",
        "entry-as-text",
        "blank-entry",
    ],
)
def test_an_invalid_entry_is_a_failure_but_valid_ones_still_publish(
    run, tmp_path, caplog, entry, reported
) -> None:
    feeds = f"feeds:\n  - source: github\n    repos: [owner/repo]\n{entry}"

    assert run({"owner/repo": [advisory("GHSA-1")]}, feeds=feeds) == 0

    assert set(feed_items(tmp_path)) == {"GHSA-1"}
    failures = [r.getMessage() for r in caplog.records if "that failed" in r.getMessage()]
    assert len(failures) == 1
    assert reported in failures[0]


@pytest.mark.parametrize("section", ["site", "feed", "notifications"])
def test_a_section_left_blank_is_the_same_as_none(run, tmp_path, section) -> None:
    feeds = f"{section}:\nfeeds:\n  - source: github\n    repos: [owner/repo]\n"

    assert run({"owner/repo": [advisory("GHSA-1")]}, feeds=feeds) == 0

    assert set(feed_items(tmp_path)) == {"GHSA-1"}


def test_a_single_value_is_read_as_a_list_of_one(run, tmp_path) -> None:
    feeds = "feeds:\n  source: github\n  repos: owner/repo\n"

    assert run({"owner/repo": [advisory("GHSA-1")]}, feeds=feeds) == 0

    assert set(feed_items(tmp_path)) == {"GHSA-1"}


@pytest.mark.parametrize("content", ["", "just some text\n"])
def test_a_config_with_no_settings_is_refused(run, tmp_path, content) -> None:
    """Also when only the page is rebuilt, which would publish one that watches nothing."""
    config = tmp_path / "empty.yaml"
    config.write_text(content)
    (tmp_path / "feed.xml").write_bytes(PREVIOUS_FEED)

    for index_only in (False, True):
        with pytest.raises(ValueError, match="no settings"):
            main(str(config), str(tmp_path / "feed.xml"), index_only=index_only)

    assert (tmp_path / "feed.xml").read_bytes() == PREVIOUS_FEED
    assert not (tmp_path / "index.html").exists()


@pytest.mark.parametrize("source", ["github", "ghsa"])
def test_a_record_that_is_not_a_mapping_is_left_out(tmp_path, source) -> None:
    """The others are published. With no others, the target counts as failed."""
    entry = {"source": source, "repos": ["owner/repo"], "packages": [{"name": "owner/repo"}]}
    fetch = {"github": "fetch_repo_advisories", "ghsa": "fetch_package_advisories"}[source]

    with patch(f"vulnfeed.sources.{source}.{fetch}", return_value=["message", advisory("GHSA-ok")]):
        some = collect_advisories({"feeds": [entry]})
    with patch(f"vulnfeed.sources.{source}.{fetch}", return_value=["message"]):
        none = collect_advisories({"feeds": [entry]})

    assert [a["ghsa_id"] for a in some.advisories] == ["GHSA-ok"]
    assert some.failed == []
    assert "1 of 2 records from owner/repo" in some.warnings[0]
    assert none.failed == ["owner/repo"]


DETAILED = {
    "cve_id": "CVE-2026-0001",
    "cvss": {"score": 9.8, "vector_string": "CVSS:3.1/AV:N/AC:L"},
    "cwes": [{"cwe_id": "CWE-79"}],
    "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "widget"}}],
    "description": "## Heading\n\n---\n\nBody with <b>markup</b> & more",
}
DOWN = requests.ConnectionError("down")


def test_a_failed_target_keeps_its_published_advisories(run, tmp_path) -> None:
    """They vanished until the next successful fetch, then looked new again."""
    healthy = {
        "owner/flaky": [advisory("GHSA-flaky", **DETAILED)],
        "owner/repo": [advisory("GHSA-ok")],
    }
    run(healthy)
    before = feed_items(tmp_path)
    page_before = (tmp_path / "index.html").read_text()
    assert "CVSS 9.8" in page_before

    # Twice, because the second run reads back what the first one kept.
    for _ in range(2):
        assert run({**healthy, "owner/flaky": DOWN}) == 0
        assert feed_items(tmp_path) == before
        assert "CVSS 9.8 (CVSS:3.1/AV:N/AC:L)" in (tmp_path / "index.html").read_text()


def test_fresh_data_replaces_kept_advisories_after_recovery(run, tmp_path) -> None:
    other = {"owner/repo": [advisory("GHSA-ok")]}
    run({"owner/flaky": [advisory("GHSA-1"), advisory("GHSA-gone")], **other})
    run({"owner/flaky": DOWN, **other})
    run({"owner/flaky": [advisory("GHSA-1", summary="Corrected")], **other})

    items = feed_items(tmp_path)
    assert set(items) == {"GHSA-1", "GHSA-ok"}
    assert items["GHSA-1"]["title"] == "[HIGH] owner/flaky — Corrected"


def test_targets_removed_from_the_config_are_not_kept(run, tmp_path) -> None:
    run({"owner/dropped": [advisory("GHSA-dropped")], "owner/flaky": [advisory("GHSA-flaky")]})
    run({"owner/repo": [advisory("GHSA-ok")], "owner/flaky": DOWN})

    assert set(feed_items(tmp_path)) == {"GHSA-ok", "GHSA-flaky"}


def test_kept_advisories_still_count_towards_the_limits(run, tmp_path) -> None:
    feeds = (
        "feed:\n  max_items: 1\nfeeds:\n  - source: github\n    repos: [owner/flaky, owner/repo]\n"
    )
    newer = advisory("GHSA-newer", published_at="2026-05-01T00:00:00Z")
    run({"owner/flaky": [advisory("GHSA-older")], "owner/repo": []}, feeds=feeds)
    run({"owner/flaky": DOWN, "owner/repo": [newer]}, feeds=feeds)

    assert set(feed_items(tmp_path)) == {"GHSA-newer"}


def test_run_summary_lists_failures_and_empty_package_lookups(run, tmp_path) -> None:
    """A partial failure leaves the run green, so the summary has to show it."""
    summary = tmp_path / "summary.md"
    summary.write_text("earlier step\n")
    feeds = (
        "feeds:\n  - source: github\n    repos: [owner/flaky, owner/repo]\n"
        "  - source: ghsa\n    packages:\n      - {ecosystem: pip, name: typo}\n"
    )
    fetched = {"owner/flaky": [advisory("GHSA-flaky")], "owner/repo": [advisory("GHSA-ok")]}

    with patch("vulnfeed.sources.ghsa.fetch_package_advisories", return_value=[]):
        run(fetched, feeds=feeds)
        run({**fetched, "owner/flaky": DOWN}, feeds=feeds, summary_path=str(summary))

    text = summary.read_text()
    assert text.startswith("earlier step\n")
    assert "Advisories published: 2" in text
    assert "- `owner/flaky`" in text
    assert "1 previously published" in text
    assert "No advisories found for pip:typo" in text
    assert "`owner/repo`" not in text


def test_run_summary_is_brief_when_nothing_is_wrong(run, tmp_path) -> None:
    summary = tmp_path / "summary.md"

    run({"owner/repo": [advisory("GHSA-ok")]}, summary_path=str(summary))

    text = summary.read_text()
    assert "Advisories published: 1" in text
    assert "Failed" not in text
    assert "Warnings" not in text
