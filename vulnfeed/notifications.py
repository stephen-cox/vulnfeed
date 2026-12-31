"""Webhook alerts for new advisories, and for ones whose severity was raised.

Off unless config.yaml has a `notifications:` section. The webhook URL comes from
the VULNFEED_WEBHOOK_URL environment variable, never from config: anyone who has
it can post to the channel behind it.
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from html import escape

from vulnfeed.advisory import is_exploited, may_be_same_project, published_at
from vulnfeed.feed import advisory_title
from vulnfeed.sources.http import DeliveryError, post_json
from vulnfeed.sources.osv import is_wildcard

log = logging.getLogger("vulnfeed")

WEBHOOK_URL_VARIABLE = "VULNFEED_WEBHOOK_URL"

# Least to most severe. Exploited is an entry on CISA's list, so every threshold
# includes it, and it can be a threshold itself.
SEVERITIES = ("low", "medium", "high", "critical", "exploited")
FORMATS = ("json", "slack", "discord", "rocketchat")

# Advisories older than this are not announced when they first enter the feed.
# Raising max_items or min_per_project brings in old ones that are not news.
NOTIFY_WITHIN = timedelta(days=30)

# Discord rejects longer messages. The rest of the 2000 is left for the URL.
MAX_TITLE_LENGTH = 1500


def is_rated(advisory: dict) -> bool:
    return (advisory.get("severity") or "").lower() in SEVERITIES


@dataclass(frozen=True)
class Settings:
    min_severity: str = "critical"
    format: str = "json"

    def __post_init__(self) -> None:
        if self.min_severity not in SEVERITIES:
            raise ValueError(f"min_severity {self.min_severity!r} is not one of {SEVERITIES}")
        if self.format not in FORMATS:
            raise ValueError(f"format {self.format!r} is not one of {FORMATS}")

    def covers(self, advisory: dict) -> bool:
        if not is_rated(advisory):
            # Drupal's advisories arrive unrated, and by the time a rating is filled in
            # they are no longer new. Silence could hide a critical one. That is not
            # worth hearing about every module there is, most of them not in use.
            return self.min_severity != "exploited" and not is_wildcard(advisory["repo"])
        severity = SEVERITIES.index(advisory["severity"].lower())
        return severity >= SEVERITIES.index(self.min_severity)


def load_settings(config: dict) -> Settings | None:
    """Settings from the optional config section, or None when it is absent.

    Raises ValueError if the section is there but unusable.
    """
    section = config.get("notifications")
    if section is None:
        return None
    if not isinstance(section, dict):
        raise ValueError("notifications must be a mapping, with min_severity and format")
    return Settings(
        min_severity=section.get("min_severity", Settings.min_severity),
        format=section.get("format", Settings.format),
    )


def _rating_change(advisory: dict) -> str:
    """What to say first about an advisory that is not new, but was rated or raised."""
    previous = advisory.get("previous_severity")
    if not previous:
        return ""
    severity = advisory["severity"].lower()
    if previous == "unknown":
        return f"Now rated {severity}: "
    return f"Raised from {previous} to {severity}: "


def build_payload(advisory: dict, title: str, payload_format: str) -> dict:
    """The JSON body for one advisory. Titles are untrusted, so none may ping a channel."""
    url = advisory["html_url"]
    line = f"{_rating_change(advisory)}{title}"[:MAX_TITLE_LENGTH]
    if payload_format == "slack":
        # Slack reads <!channel> as a mention, and asks for exactly these escapes.
        return {"text": f"{escape(line, quote=False)}\n{url}"}
    if payload_format == "discord":
        return {
            "content": f"{line}\n{url}",
            "allowed_mentions": {"parse": []},
        }
    if payload_format == "rocketchat":
        return _rocketchat_payload(advisory)
    return {
        "title": title,
        "url": url,
        "severity": advisory.get("severity"),
        "previous_severity": advisory.get("previous_severity"),
        "project": advisory.get("repo"),
        "ghsa_id": advisory["ghsa_id"],
        "cve_id": advisory.get("cve_id"),
        "published_at": advisory.get("published_at"),
    }


def _rocketchat_payload(advisory: dict) -> dict:
    """A headline, with the advisory's own words in an attachment.

    In `text`, @all pings everyone, or gets the message refused if the bot may not use
    it. Attachments never ping, and an empty `mrkdwn_in` turns off markup in them. The
    headline is still needed, because it is all that a desktop notification shows.
    """
    severity = (advisory.get("severity") or "unknown").lower()
    headline = {
        "exploited": "Vulnerability being exploited in",
        "unknown": "New advisory, not rated yet, for",
        "test": "Test alert from",
    }.get(severity, f"New {severity} advisory for")
    if change := _rating_change(advisory):
        headline = f"{change}advisory for"
    summary = advisory["summary"][:MAX_TITLE_LENGTH]
    if advisory.get("cve_id"):
        summary = f"{summary} ({advisory['cve_id']})"
    return {
        "text": f"{headline} `{advisory['repo']}`",
        "attachments": [
            {
                # Long titles are cut short on screen, so the summary cannot go here.
                "title": advisory["ghsa_id"],
                "title_link": advisory["html_url"],
                "text": summary,
                "mrkdwn_in": [],
            }
        ],
    }


def send(advisory: dict, title: str, settings: Settings, webhook_url: str) -> str | None:
    """Send one alert. Returns a description of the problem if it could not be sent."""
    ghsa_id = advisory["ghsa_id"]
    try:
        post_json(webhook_url, build_payload(advisory, title, settings.format))
    except DeliveryError as exc:
        return f"Could not send a notification for {ghsa_id} ({exc})"
    log.info("Sent a notification for %s", ghsa_id)
    return None


def _is_same_advisory(advisory: dict, published: dict) -> bool:
    """Whether a published advisory is an earlier version of this one, by ID or CVE."""
    if advisory["ghsa_id"] == published["ghsa_id"]:
        return True
    # That a CVE is exploited and that it has an advisory are separate news.
    if is_exploited(advisory) or is_exploited(published):
        return False
    return (
        bool(advisory.get("cve_id"))
        and advisory["cve_id"] == published.get("cve_id")
        and may_be_same_project(advisory, published)
    )


def advisories_to_announce(
    current: list[dict], previous: list[dict] | None, settings: Settings
) -> list[dict]:
    """Advisories in the feed that call for an alert, and did not when last published.

    The published feed is the only record of what has been seen, and it is only
    replaced by a run that succeeds, so a failed or skipped run loses nothing.
    With no earlier feed everything would look new, so nothing is.

    An advisory that was there but not covered by the settings is news once its severity
    is raised far enough, or an unrated wildcard match gets its first rating. These have
    `previous_severity` set. Both versions are held to today's settings, so that changing
    them announces nothing.
    """
    if previous is None:
        return []

    cutoff = datetime.now(UTC) - NOTIFY_WITHIN
    found = []
    for advisory in filter(settings.covers, current):
        earlier = [copy for copy in previous if _is_same_advisory(advisory, copy)]
        if any(settings.covers(copy) for copy in earlier):
            continue
        if not earlier:
            if published_at(advisory) >= cutoff:
                found.append(advisory)
        elif is_rated(advisory):
            # Unrated here means that the source of its rating is missing, not that it rose.
            found.append({**advisory, "previous_severity": earlier[0]["severity"]})
    return found


def notify(
    config: dict,
    current: list[dict],
    previous: list[dict] | None,
    webhook_url: str | None,
    dry_run: bool,
) -> list[str]:
    """Send any alerts, if configured to. Returns any problems, never raises them:
    by now the feed is ready, and an alert is no reason to lose it."""
    try:
        settings = load_settings(config)
    except ValueError as exc:
        return [f"Notifications are off: {exc}"]
    if settings is None:
        return []

    matching = advisories_to_announce(current, previous, settings)
    if dry_run:
        for advisory in matching:
            log.info("Dry run: would notify about %s", advisory["ghsa_id"])
        return []
    webhook_url = (webhook_url or "").strip()
    if not webhook_url:
        return [f"Notifications are off: {WEBHOOK_URL_VARIABLE} is not set"]

    problems = [
        send(advisory, advisory_title(advisory), settings, webhook_url) for advisory in matching
    ]
    return [problem for problem in problems if problem]


def send_test_alert(config: dict, webhook_url: str | None, summary_path: str | None) -> int:
    """Send one message labelled as a test. Returns a process exit code.

    An alert that cannot be delivered does not fail a normal run, and there may be none
    to send for days. This is how to find out that the webhook works.
    """
    advisory = {
        "ghsa_id": "TEST-ALERT",
        "html_url": config.get("site", {}).get("url") or "https://example.org",
        "summary": "Alerts are working. This is not a vulnerability, and there is nothing to do.",
        "severity": "test",
        "repo": "VulnFeed",
    }
    webhook_url = (webhook_url or "").strip()
    problem: str | None
    try:
        settings = load_settings(config)
    except ValueError as exc:
        problem = f"Notifications are off: {exc}"
    else:
        if settings is None:
            problem = "Notifications are off: the config has no notifications section"
        elif not webhook_url:
            problem = f"Notifications are off: {WEBHOOK_URL_VARIABLE} is not set"
        else:
            problem = send(advisory, advisory_title(advisory), settings, webhook_url)

    if problem:
        log.error("%s", problem)
    if summary_path:
        outcome = problem or "The webhook accepted it. Check that it is in the channel."
        with open(summary_path, "a") as summary_file:
            summary_file.write(f"## Test alert {'failed' if problem else 'sent'}\n\n{outcome}\n")
    return 1 if problem else 0
