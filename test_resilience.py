"""One bad advisory, config entry or target must not cost subscribers the feed."""

import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest

from vulnfeed import main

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

        with patch("sources.github.fetch_repo_advisories", side_effect=fake_fetch):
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
        description=f"PoC: {bad}[31m\n\ttabs, newlines, é and 🔥 survive",
        vulnerabilities=[{"package": {"ecosystem": "pip", "name": f"wid{bad}get"}}],
    )

    assert run({"owner/repo": [exotic, advisory("GHSA-ok")]}) == 0

    items = feed_items(tmp_path)
    assert set(items) == {"GHSA-bad", "GHSA-ok"}
    assert items["GHSA-bad"]["title"] == "[HIGH] owner/repo — Escape injection"
    assert "pip/widget" in items["GHSA-bad"]["description"]
    assert "[31m\n\ttabs, newlines, é and 🔥 survive" in items["GHSA-bad"]["description"]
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
    ],
    ids=["source-typo", "repos-typo", "name-typo"],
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
