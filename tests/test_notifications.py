"""Tests for alerts about newly published advisories."""

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import pytest
import requests

import notifications
from vulnfeed import main

SECRET = "T000-secret-token"


def advisory(ghsa_id: str, severity: str = "critical", days_old: float = 1, **extra) -> dict:
    published = datetime.now(UTC) - timedelta(days=days_old)
    return {
        "ghsa_id": ghsa_id,
        "html_url": f"https://github.com/owner/repo/security/advisories/{ghsa_id}",
        "summary": f"Summary of {ghsa_id}",
        "severity": severity,
        "published_at": published.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "description": "Body",
        **extra,
    }


@pytest.fixture
def webhook():
    """A real HTTP endpoint, recording what is delivered. `statuses` queues replies."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - name fixed by BaseHTTPRequestHandler
            body = self.rfile.read(int(self.headers["Content-Length"]))
            status = self.server.statuses.pop(0) if self.server.statuses else 200
            if status == 200:
                self.server.received.append(json.loads(body))
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args) -> None:
            """Silence per-request logging to stderr."""

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.received, server.statuses = [], []
    server.url = f"http://127.0.0.1:{server.server_address[1]}/services/{SECRET}"
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    with patch("sources.http.time.sleep"):
        yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def run(tmp_path, webhook):
    def _run(
        fetched, settings="notifications:\n  min_severity: critical\n", database=None, **kwargs
    ) -> int:
        config = tmp_path / "config.yaml"
        packages = "  - source: ghsa\n    packages: [{ecosystem: pip, name: widget}]\n"
        config.write_text(
            f"{settings}feeds:\n  - source: github\n    repos: [owner/repo]\n"
            f"{packages if database else ''}"
        )
        outcome = {"side_effect": fetched} if isinstance(fetched, Exception) else {}
        if not outcome:
            outcome = {"return_value": [dict(item) for item in fetched]}
        kwargs.setdefault("webhook_url", webhook.url)
        with (
            patch("sources.github.fetch_repo_advisories", **outcome),
            patch("sources.ghsa.fetch_package_advisories", return_value=database or []),
        ):
            return main(str(config), str(tmp_path / "feed.xml"), **kwargs)

    return _run


def notified(webhook) -> list[str]:
    return [payload["ghsa_id"] for payload in webhook.received]


def test_only_newly_published_advisories_are_notified_once(run, webhook) -> None:
    run([advisory("GHSA-old")])
    webhook.received.clear()

    run([advisory("GHSA-old"), advisory("GHSA-new")])
    run([advisory("GHSA-old"), advisory("GHSA-new")])

    assert notified(webhook) == ["GHSA-new"]


def test_the_very_first_run_notifies_nothing(run, webhook) -> None:
    """With no published feed to compare with, every advisory would look new."""
    run([advisory("GHSA-1"), advisory("GHSA-2")])

    assert webhook.received == []


def test_enabling_notifications_does_not_announce_history(run, webhook) -> None:
    run([advisory("GHSA-1"), advisory("GHSA-2")], settings="")
    run([advisory("GHSA-1"), advisory("GHSA-2")])

    assert webhook.received == []


def test_nothing_is_sent_unless_configured(run, webhook) -> None:
    run([], settings="")
    run([advisory("GHSA-1")], settings="")

    assert webhook.received == []


def test_an_old_advisory_entering_the_feed_is_not_news(run, webhook) -> None:
    """Topping up quiet projects, or raising max_items, brings back old ones."""
    run([])
    run([advisory("GHSA-ancient", days_old=200), advisory("GHSA-week", days_old=7)])

    assert notified(webhook) == ["GHSA-week"]


def test_a_failed_run_does_not_lose_an_advisory(run, webhook) -> None:
    run([])
    assert run(requests.ConnectionError("down")) == 1
    run([advisory("GHSA-1")])

    assert notified(webhook) == ["GHSA-1"]


def test_the_same_cve_under_another_id_is_not_new(run, webhook) -> None:
    """Deduplication can switch between a repository's record and the database's."""
    run([advisory("GHSA-repo", cve_id="CVE-2026-0001")])
    webhook.received.clear()
    run([advisory("GHSA-database", cve_id="CVE-2026-0001")])

    assert webhook.received == []


def test_a_later_database_copy_is_not_new(run, webhook) -> None:
    """The database lists an advisory again once reviewed, under a newer date."""
    settings = "feed:\n  max_items: 1\nnotifications:\n  min_severity: critical\n"
    fetched = [advisory("GHSA-latest", days_old=5), advisory("GHSA-old", days_old=60)]
    run(fetched, settings)

    reviewed = advisory("GHSA-old", days_old=2, cwes=[{"cwe_id": "CWE-79"}])
    run(fetched, settings, database=[reviewed])

    assert webhook.received == []


@pytest.mark.parametrize(
    ("threshold", "expected"),
    [
        ("exploited", set()),
        ("critical", {"critical", None}),
        ("high", {"critical", "high", None}),
        ("low", {"critical", "high", "medium", "low", None}),
    ],
)
def test_severity_threshold(run, webhook, threshold, expected) -> None:
    """An unrated advisory is announced, since nothing says it is not critical."""
    run([])
    severities = ["critical", "high", "medium", "low", None]
    run(
        [advisory(f"GHSA-{severity}", severity=severity) for severity in severities],
        settings=f"notifications:\n  min_severity: {threshold}\n",
    )

    assert {payload["severity"] for payload in webhook.received} == expected


@pytest.mark.parametrize(
    ("label", "severity", "announced"),
    [
        ("osv:Packagist:drupal/core", None, True),
        ("osv:Packagist:drupal/webform", "unknown", True),
        ("osv:Packagist:drupal/*", None, False),
        ("osv:Packagist:drupal/*", "medium", False),
        ("osv:Packagist:drupal/*", "critical", True),
    ],
)
def test_a_wildcard_match_has_to_be_rated_to_be_announced(label, severity, announced) -> None:
    """Otherwise every Drupal module there is would be announced, in use or not."""
    settings = notifications.Settings(min_severity="critical")

    assert settings.covers({"repo": label, "severity": severity}) is announced


def test_transient_failures_are_retried(run, webhook) -> None:
    run([])
    webhook.statuses = [503, 429]
    run([advisory("GHSA-1")])

    assert notified(webhook) == ["GHSA-1"]


def test_a_delivery_failure_is_reported_but_the_feed_still_publishes(
    run, webhook, tmp_path, caplog
) -> None:
    run([])
    webhook.statuses = [404]
    summary = tmp_path / "summary.md"

    assert run([advisory("GHSA-1"), advisory("GHSA-2")], summary_path=str(summary)) == 0

    assert "GHSA-1" in (tmp_path / "feed.xml").read_text()
    # One failure does not stop the next, and it is named so it is not lost.
    assert len(webhook.received) == 1
    assert "Could not send a notification for GHSA-1 (HTTP 404)" in summary.read_text()


@pytest.mark.parametrize("fault", ["status", "unreachable", "invalid"])
def test_the_webhook_url_is_never_logged(run, webhook, tmp_path, caplog, fault) -> None:
    """It is a credential, Actions logs are public, and requests' errors contain it."""
    run([])
    url = {
        "status": webhook.url,
        "unreachable": f"http://127.0.0.1:1/services/{SECRET}",
        "invalid": f"hooks.example.test/services/{SECRET}",
    }[fault]
    webhook.statuses = [500] * 10
    summary = tmp_path / "summary.md"
    with caplog.at_level("DEBUG"):
        run([advisory("GHSA-1")], webhook_url=url, summary_path=str(summary), verbose=True)

    assert "Could not send a notification for GHSA-1" in caplog.text
    assert SECRET not in caplog.text
    assert SECRET not in summary.read_text()


@pytest.mark.parametrize(
    ("settings", "kwargs", "problem"),
    [
        ("notifications:\n  min_severity: critcal\n", {}, "critcal"),
        ("notifications:\n  format: teams\n", {}, "teams"),
        ("notifications: critical\n", {}, "notifications"),
        ("notifications:\n  min_severity: high\n", {"webhook_url": ""}, "VULNFEED_WEBHOOK_URL"),
    ],
    ids=["severity", "format", "shape", "no-url"],
)
def test_a_configuration_mistake_is_reported_without_stopping_the_feed(
    run, webhook, tmp_path, settings, kwargs, problem
) -> None:
    run([])
    summary = tmp_path / "summary.md"

    assert run([advisory("GHSA-1")], settings, summary_path=str(summary), **kwargs) == 0

    assert webhook.received == []
    assert problem in summary.read_text()
    assert "GHSA-1" in (tmp_path / "feed.xml").read_text()


def exploited(cve: str, days_old: float = 1) -> dict:
    return advisory(f"KEV-{cve}", "exploited", days_old, cve_id=cve)


@pytest.mark.parametrize("threshold", ["low", "critical", "exploited"])
def test_exploited_items_are_announced_at_every_threshold(run, webhook, threshold) -> None:
    settings = f"notifications:\n  min_severity: {threshold}\n"
    run([], settings)
    run([exploited("CVE-2026-1")], settings)
    run([exploited("CVE-2026-1")], settings)

    assert notified(webhook) == ["KEV-CVE-2026-1"]


def test_exploitation_is_news_even_if_the_cve_was_seen(run, webhook) -> None:
    known = advisory("GHSA-1", "low", cve_id="CVE-2026-1")
    run([known])
    run([known, exploited("CVE-2026-1")])

    assert notified(webhook) == ["KEV-CVE-2026-1"]


def test_an_advisory_is_news_even_if_its_cve_was_already_exploited(run, webhook) -> None:
    """Zammad's advisory, with the fix, came six days after CISA listed the CVE."""
    run([exploited("CVE-2026-1")])
    run([exploited("CVE-2026-1"), advisory("GHSA-1", cve_id="CVE-2026-1")])

    assert notified(webhook) == ["GHSA-1"]


def test_whitespace_pasted_around_the_url_is_ignored(run, webhook) -> None:
    run([])
    run([advisory("GHSA-1")], webhook_url=f" {webhook.url}\n")

    assert notified(webhook) == ["GHSA-1"]


def test_dry_run_sends_nothing(run, webhook, caplog) -> None:
    run([])
    with caplog.at_level("INFO"):
        run([advisory("GHSA-1")], dry_run=True)

    assert webhook.received == []
    assert "would notify about GHSA-1" in caplog.text


HOSTILE = {
    "ghsa_id": "GHSA-1",
    "html_url": "https://example.com/1",
    "severity": "critical",
    "repo": "owner/repo",
    "cve_id": "CVE-2026-1",
    "published_at": "2026-01-01T00:00:00Z",
}


def test_slack_payload_cannot_ping_the_channel() -> None:
    payload = notifications.build_payload(HOSTILE, "Bad <!channel> & <b>", "slack")

    assert payload == {"text": "Bad &lt;!channel&gt; &amp; &lt;b&gt;\nhttps://example.com/1"}


def test_discord_payload_cannot_ping_and_fits_the_limit() -> None:
    payload = notifications.build_payload(HOSTILE, "@everyone " + "x" * 3000, "discord")

    assert payload["allowed_mentions"] == {"parse": []}
    assert len(payload["content"]) <= 2000
    assert payload["content"].endswith("\nhttps://example.com/1")


def test_json_payload_carries_the_facts() -> None:
    assert notifications.build_payload(HOSTILE, "Title", "json") == {
        "title": "Title",
        "url": "https://example.com/1",
        "severity": "critical",
        "project": "owner/repo",
        "ghsa_id": "GHSA-1",
        "cve_id": "CVE-2026-1",
        "published_at": "2026-01-01T00:00:00Z",
    }
