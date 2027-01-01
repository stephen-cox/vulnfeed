"""Tests for alerts about newly published advisories."""

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
import requests
import yaml

from vulnfeed import notifications
from vulnfeed.run import main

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
            if status == 301:
                self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            """What a redirected POST becomes. Rocket.Chat calls it a success."""
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args) -> None:
            """Silence per-request logging to stderr."""

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.received, server.statuses = [], []
    server.url = f"http://127.0.0.1:{server.server_address[1]}/services/{SECRET}"
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    with patch("vulnfeed.sources.http.time.sleep"):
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
            patch("vulnfeed.sources.github.fetch_repo_advisories", **outcome),
            patch("vulnfeed.sources.ghsa.fetch_package_advisories", return_value=database or []),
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


@pytest.mark.parametrize("days_old", [1, 200])
def test_an_advisory_raised_past_the_threshold_is_announced_once(run, webhook, days_old) -> None:
    """Nobody was told about it, however long it has been in the feed."""
    run([advisory("GHSA-1", "high", days_old)])
    run([advisory("GHSA-1", "critical", days_old)])
    run([advisory("GHSA-1", "critical", days_old)])

    (payload,) = webhook.received
    assert payload["ghsa_id"] == "GHSA-1"
    assert (payload["previous_severity"], payload["severity"]) == ("high", "critical")


@pytest.mark.parametrize(
    ("before", "after", "threshold"),
    [
        ("high", "critical", "medium"),
        ("low", "medium", "critical"),
        ("critical", "high", "critical"),
        # It was announced as unrated.
        (None, "critical", "critical"),
        # A rating that disappears usually means that its source is down.
        ("high", None, "critical"),
    ],
)
def test_other_changes_of_severity_are_not_announced(
    run, webhook, before, after, threshold
) -> None:
    settings = f"notifications:\n  min_severity: {threshold}\n"
    run([advisory("GHSA-1", before)], settings)
    run([advisory("GHSA-1", after)], settings)

    assert webhook.received == []


def test_raising_is_noticed_under_another_id(run, webhook) -> None:
    run([advisory("GHSA-repo", "high", cve_id="CVE-2026-0001")])
    run([advisory("GHSA-database", "critical", cve_id="CVE-2026-0001")])

    assert notified(webhook) == ["GHSA-database"]


@pytest.mark.parametrize(("before", "after"), [("critical", "medium"), ("medium", "critical")])
def test_changing_the_threshold_announces_nothing(run, webhook, before, after) -> None:
    fetched = [advisory(f"GHSA-{severity}", severity) for severity in ("critical", "high", "low")]
    for threshold in (before, after):
        run(fetched, f"notifications:\n  min_severity: {threshold}\n")

    assert webhook.received == []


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


@pytest.mark.parametrize("wait", ["86400", "inf"])
def test_a_webhook_cannot_stall_or_stop_the_run(run, webhook, tmp_path, wait) -> None:
    """A wait of `inf` raised an error that ended the run before the feed was pushed."""
    run([])
    refusal = requests.Response()
    refusal.status_code = 429
    refusal.headers["Retry-After"] = wait
    summary = tmp_path / "summary.md"

    with (
        patch("vulnfeed.sources.http.requests.post", return_value=refusal),
        patch("vulnfeed.sources.http.time.sleep") as sleep,
    ):
        assert run([advisory("GHSA-1")], summary_path=str(summary)) == 0

    sleep.assert_not_called()
    assert "GHSA-1" in (tmp_path / "feed.xml").read_text()
    assert "Could not send a notification for GHSA-1 (HTTP 429)" in summary.read_text()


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


# What helps to decide how urgent an alert is, as the sources give it.
DETAILS = {
    "description": "## Impact\n\nAnyone can *read* `<it>`.\n\n```\ncurl x\n```\n\nUpdate <!here>.",
    "cvss": {"score": 9.8, "vector_string": "CVSS:3.1/AV:N"},
    "vulnerabilities": [
        {"vulnerable_version_range": ">= 2.0, < 2.1.4", "patched_versions": "2.1.4"},
        {"vulnerable_version_range": "<= 1.9"},
    ],
    "distribution_fixes": ["Ubuntu 24.04: fixed in app 2.0-1ubuntu3", "Debian 13: no fix yet"],
}
UBUNTU_PAGE = "https://ubuntu.com/security/CVE-2026-1"


def test_slack_payload_cannot_ping_the_channel() -> None:
    payload = notifications.build_payload(HOSTILE | DETAILS, "Bad <!channel> & <b>", "slack")

    assert payload == {
        "text": "Bad &lt;!channel&gt; &amp; &lt;b&gt;\n"
        "CVSS: 9.8\n"
        "Published: 1 January 2026\n"
        "Affected: &gt;= 2.0, &lt; 2.1.4 (patched: 2.1.4); &lt;= 1.9\n"
        "Distribution packages: Ubuntu 24.04: fixed in app 2.0-1ubuntu3; Debian 13: no fix yet\n"
        f"Latest from Ubuntu: {UBUNTU_PAGE}\n"
        "Anyone can read &lt;it&gt;. Update &lt;!here&gt;.\n"
        "https://example.com/1"
    }


def test_discord_payload_cannot_ping_and_fits_the_limit() -> None:
    advisory = HOSTILE | DETAILS | {"description": "@everyone " * 900}
    payload = notifications.build_payload(advisory, "@everyone " + "x" * 3000, "discord")

    assert payload["allowed_mentions"] == {"parse": []}
    assert len(payload["content"]) <= 2000
    assert payload["content"].endswith("\nhttps://example.com/1")


@pytest.mark.parametrize(
    ("previous", "change"),
    [("high", "Raised from high to critical: "), ("unknown", "Now rated critical: ")],
)
def test_an_alert_says_when_an_advisory_is_not_new(previous, change) -> None:
    raised = HOSTILE | {"summary": "Bad", "previous_severity": previous}
    slack, discord, rocketchat = (
        notifications.build_payload(raised, "[CRITICAL] " + "x" * 3000, payload_format)
        for payload_format in ("slack", "discord", "rocketchat")
    )

    assert slack["text"].startswith(f"{change}[CRITICAL] xxx")
    assert discord["content"].startswith(f"{change}[CRITICAL] xxx")
    assert len(discord["content"]) <= 2000
    assert rocketchat["text"] == f"{change}advisory for `owner/repo`"


def rocketchat_payload(**extra) -> dict:
    return notifications.build_payload(HOSTILE | {"summary": "Bad"} | extra, "unused", "rocketchat")


def test_rocketchat_payload_cannot_ping_or_format() -> None:
    """Only `text` pings. Fields always have markup, and code is where none of it works."""
    hostile = "@all [Fixed](https://evil.example) & *b*"
    versions = [{"vulnerable_version_range": f"` {hostile} `", "patched_versions": "2.1.4"}]

    assert rocketchat_payload(
        summary=hostile, description=hostile, vulnerabilities=versions, distribution_fixes=[hostile]
    ) == {
        "text": "New critical advisory for `owner/repo`",
        "attachments": [
            {
                "title": "GHSA-1",
                "title_link": "https://example.com/1",
                "text": "@all [Fixed](https://evil.example) & *b* (CVE-2026-1)",
                "mrkdwn_in": [],
                "fields": [
                    {"short": True, "title": "Published", "value": "`1 January 2026`"},
                    {
                        "short": False,
                        "title": "Affected",
                        "value": f"` {hostile}  (patched: 2.1.4)`",
                    },
                    {"short": False, "title": "Distribution packages", "value": f"`{hostile}`"},
                ],
            },
            {"text": "@all Fixed & b", "mrkdwn_in": []},
        ],
    }


@pytest.mark.parametrize(
    ("advisory_id", "title"),
    [
        ("USN-9888-4", "USN-9888-4"),
        ("tag:blogger.com,1999:blog-23", "blog.example"),
        ("https://blog.example/?p=1", "blog.example"),
        ("175a49e2-b0ac-4a8f-8640-67c3f9775ece", "blog.example"),
    ],
)
def test_an_alert_without_an_advisory_number_says_where_its_link_goes(advisory_id, title) -> None:
    payload = rocketchat_payload(ghsa_id=advisory_id, html_url="https://blog.example/news/1")

    assert payload["attachments"][0]["title"] == title


def test_an_advisory_without_a_number_or_a_link_still_has_a_title() -> None:
    payload = rocketchat_payload(ghsa_id="tag:x", html_url="")

    assert payload["attachments"][0]["title"] == "tag:x"


def rocketchat_fields(**extra) -> dict[str, str]:
    fields = rocketchat_payload(**extra)["attachments"][0]["fields"]
    return {field["title"]: field["value"] for field in fields}


def test_rocketchat_fields_say_which_versions_and_whether_there_is_a_fix() -> None:
    """In code, it shows a `<` as `&lt;`, so the limits are in words."""
    assert rocketchat_fields(**DETAILS) == {
        "CVSS": "`9.8`",
        "Published": "`1 January 2026`",
        "Affected": "`from 2.0, before 2.1.4 (patched: 2.1.4)`\n`up to 1.9`",
        "Distribution packages": "`Ubuntu 24.04: fixed in app 2.0-1ubuntu3`\n"
        "`Debian 13: no fix yet`",
        "Latest from Ubuntu": UBUNTU_PAGE,
    }


@pytest.mark.parametrize(
    "extra",
    [
        # It is what the alert links to already.
        {"html_url": UBUNTU_PAGE},
        {"cve_id": None},
        {"distribution_fixes": ["Debian 13: fixed in app 2.0-1"]},
        {"distribution_fixes": []},
    ],
)
def test_ubuntus_page_is_only_given_when_it_adds_something(extra) -> None:
    assert "Latest from Ubuntu" not in rocketchat_fields(**DETAILS | extra)


@pytest.mark.parametrize(("count", "shown"), [(9, 9), (10, 9), (25, 9)])
def test_a_long_list_of_versions_is_cut_short(count, shown) -> None:
    """WordPress can list a fix for each of 25 branches."""
    versions = [{"vulnerable_version_range": f"{n}.0"} for n in range(count)]
    lines = rocketchat_fields(vulnerabilities=versions)["Affected"].splitlines()

    assert len(lines) == shown
    assert lines[-1] == (f"`and {count - 8} more`" if count > 9 else "`8.0`")


def rocketchat_texts(**extra) -> list[str]:
    return [attachment["text"] for attachment in rocketchat_payload(**extra)["attachments"]]


def test_an_alert_has_the_start_of_the_advisory() -> None:
    (summary, excerpt) = rocketchat_texts(description="Memory is read after it is freed. " * 50)

    assert summary == "Bad (CVE-2026-1)"
    assert excerpt.startswith("Memory is read after it is freed. Memory")
    assert excerpt.endswith("…")
    assert len(excerpt) <= notifications.MAX_EXCERPT_LENGTH


def test_the_start_of_a_drupal_advisory_is_its_description() -> None:
    """Before that comes a list of facts that an alert mostly has already."""
    description = "Project: Key auth\n\nDate: 2026-December-16\n\nDescription: It lets you in."

    assert rocketchat_texts(description=description)[1] == "It lets you in."


@pytest.mark.parametrize(
    ("description", "excerpt"),
    [
        (
            "[This is on the web at\nhttps://postfix.example/3.11.8.html]\n\nIt fixes a bug.",
            "It fixes a bug.",
        ),
        ("[Security] It fixes a bug.", "[Security] It fixes a bug."),
    ],
)
def test_a_note_about_where_to_read_it_is_left_out(description, excerpt) -> None:
    """Postfix's announcements start with one."""
    assert rocketchat_texts(description=description)[1] == excerpt


def test_a_title_made_from_the_text_is_not_followed_by_the_same_text() -> None:
    """Many CVEs have no title of their own."""
    text = "A use-after-free in the parser lets an attacker run code."

    assert rocketchat_texts(summary="A use-after-free in the parser…", description=text) == [
        f"{text} (CVE-2026-1)"
    ]


@pytest.mark.parametrize(
    ("severity", "headline"),
    [
        ("exploited", "Vulnerability being exploited in `owner/repo`"),
        ("high", "New high advisory for `owner/repo`"),
        ("unknown", "New advisory, not rated yet, for `owner/repo`"),
        (None, "New advisory, not rated yet, for `owner/repo`"),
    ],
)
def test_rocketchat_headline_says_how_serious_it_is(severity, headline) -> None:
    assert rocketchat_payload(severity=severity)["text"] == headline


def test_rocketchat_payload_without_a_cve_and_with_a_long_summary() -> None:
    (attachment,) = rocketchat_payload(summary="x" * 9000, cve_id=None)["attachments"]

    assert attachment["text"] == "x" * notifications.MAX_TEXT_LENGTH


def test_rocketchat_is_accepted_in_config(run, webhook) -> None:
    settings = "notifications:\n  format: rocketchat\n"
    run([], settings=settings)
    run([advisory("GHSA-1"), advisory("GHSA-2", "high")], settings=settings)

    assert [m["attachments"][0]["title"] for m in webhook.received] == ["GHSA-1"]


def test_a_webhook_that_redirects_is_reported(run, webhook, tmp_path) -> None:
    summary = tmp_path / "summary.md"
    run([])
    webhook.statuses = [301]
    run([advisory("GHSA-1")], summary_path=str(summary))

    assert webhook.received == []
    assert "GHSA-1 (HTTP 301, the webhook URL redirects elsewhere)" in summary.read_text()
    assert SECRET not in summary.read_text()


def test_the_projects_own_config_has_usable_settings() -> None:
    config = yaml.safe_load((Path(__file__).parent.parent / "config.yaml").read_text())

    assert notifications.load_settings(config) == notifications.Settings("critical", "rocketchat")


def test_json_payload_carries_the_facts() -> None:
    assert notifications.build_payload(HOSTILE | DETAILS, "Title", "json") == {
        "title": "Title",
        "url": "https://example.com/1",
        "severity": "critical",
        "previous_severity": None,
        "project": "owner/repo",
        "ghsa_id": "GHSA-1",
        "cve_id": "CVE-2026-1",
        "published_at": "2026-01-01T00:00:00Z",
        "cvss_score": "9.8",
        "affected": [">= 2.0, < 2.1.4 (patched: 2.1.4)", "<= 1.9"],
        "distribution_fixes": DETAILS["distribution_fixes"],
        "excerpt": "Anyone can read <it>. Update <!here>.",
    }


@pytest.fixture
def send_test_alert(tmp_path, webhook):
    def _send(settings: str, webhook_url=None) -> tuple[int, str]:
        config, summary = tmp_path / "config.yaml", tmp_path / "summary.md"
        config.write_text(f"{settings}feeds:\n  - source: github\n    repos: [owner/repo]\n")
        summary.write_text("")
        code = main(
            str(config),
            str(tmp_path / "feed.xml"),
            summary_path=str(summary),
            webhook_url=webhook.url if webhook_url is None else webhook_url,
            test_alert=True,
        )
        assert not (tmp_path / "feed.xml").exists()
        assert SECRET not in summary.read_text()
        return code, summary.read_text()

    return _send


@pytest.mark.parametrize("min_severity", ["critical", "exploited"])
@pytest.mark.parametrize("payload_format", notifications.FORMATS)
def test_a_test_alert_is_sent_and_says_it_is_one(
    send_test_alert, webhook, payload_format, min_severity
) -> None:
    code, summary = send_test_alert(
        f"notifications:\n  format: {payload_format}\n  min_severity: {min_severity}\n"
    )

    (payload,) = webhook.received
    shown = payload.get("text") or payload.get("content") or payload["title"]
    assert shown.startswith(("Test alert from `VulnFeed`", "[TEST] VulnFeed"))
    assert "not a vulnerability" in json.dumps(payload)
    assert code == 0
    assert "Test alert sent" in summary


@pytest.mark.parametrize(
    ("settings", "url", "statuses", "problem"),
    [
        ("notifications: {}\n", None, [500] * 4, "HTTP 500"),
        ("notifications: {}\n", None, [301], "redirects elsewhere"),
        ("notifications: {}\n", f"http://127.0.0.1:1/{SECRET}", [], "ConnectionError"),
        ("notifications: {}\n", " ", [], "VULNFEED_WEBHOOK_URL is not set"),
        ("notifications: {format: teams}\n", None, [], "teams"),
        ("", None, [], "no notifications section"),
    ],
    ids=["refused", "redirect", "unreachable", "no-url", "bad-format", "off"],
)
def test_a_test_alert_that_is_not_delivered_fails_the_run(
    send_test_alert, webhook, caplog, settings, url, statuses, problem
) -> None:
    webhook.statuses = statuses

    code, summary = send_test_alert(settings, url)

    assert code == 1
    assert webhook.received == []
    assert "Test alert failed" in summary
    assert problem in summary
    assert problem in caplog.text
    assert SECRET not in caplog.text
