---
id: TASK-20
title: Notify on new critical advisories
status: Done
assignee: []
created_date: '2026-08-22T05:40:00Z'
updated_date: '2026-12-30T09:51:26Z'
labels:
  - feature
milestone: m-1
dependencies:
  - TASK-13
priority: low
ordinal: 20000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
VulnFeed publishes a feed and nothing else. Noticing a critical advisory requires the subscriber to open their reader. For the severities that matter most, a push is more appropriate than a pull — 23 of the 233 advisories currently in the feed are CRITICAL.

Add an opt-in notification path for newly seen advisories at or above a configured severity:
- New optional `notifications:` section in `config.yaml` — a minimum severity threshold and one or more destinations. Absent means no notifications, so forks are unaffected.
- Support a generic webhook destination (works for Slack and Discord incoming webhooks), with the URL supplied via an environment variable rather than committed to config. Document the Actions secret setup in `README.md`.
- Optionally support opening a GitHub issue per new critical advisory, which needs no external service and gives a natural triage workflow.

The hard part is **"newly seen"**. The design spec is explicit that there is no database and no state file, and each run regenerates the full feed idempotently. Naively notifying on everything above the threshold would fire on every run for every historic critical advisory.

Resolve this before implementing. The most likely approach is to diff against the previously committed `public/feed.xml` — it is already in git, already the record of what was last published, and requires no new state. Note that TASK-18 may stop committing the feed, so coordinate with whatever it decides. Whichever mechanism is chosen, the first run after enabling notifications must not spam every historic advisory, and a failed or skipped run must not cause an advisory to be silently missed on the next one.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 config.yaml supports an optional notifications section with a minimum severity threshold
- [x] #2 Notifications are off by default so existing fork configs are unaffected
- [x] #3 A generic webhook destination is supported, with the URL read from an environment variable
- [x] #4 The Actions secret setup for the webhook is documented in README.md
- [x] #5 The mechanism for determining a newly seen advisory is chosen and documented, and does not require a new state file
- [x] #6 The first run after enabling notifications does not notify for historic advisories
- [x] #7 A skipped or failed run does not cause an advisory to be missed on the following run
- [x] #8 Only advisories at or above the configured severity trigger a notification
- [x] #9 A notification delivery failure is logged and does not abort feed generation
- [x] #10 Tests cover threshold filtering, new-vs-seen detection, the first-run case, and a webhook delivery failure
- [x] #11 ruff check . and ruff format --check . pass with no errors
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 All acceptance criteria verified and marked as done
- [x] #2 All tests pass
- [x] #3 All linting checks pass
- [x] #4 Any manual tests pass
<!-- DOD:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Added `notifications.py` and an optional `notifications:` config section with `min_severity` and `format` (slack, discord or json). The webhook URL comes from the `VULNFEED_WEBHOOK_URL` Actions secret.

**Newly seen** means in the feed now but not in the last published `public/feed.xml`, by GHSA ID or CVE. No state file is needed, and because only a successful run replaces that file, a failed or skipped run loses nothing. With no earlier feed, nothing is announced. Advisories over 30 days old are never announced, because `min_per_project` and `max_items` can bring old ones into the feed.

The webhook URL is a credential and Actions logs are public, so it is kept out of logs, errors and the run summary, including in verbose mode. Slack and Discord payloads cannot ping a channel.

Limits: an alert that still fails after four attempts is named in the run summary and not sent again. If the feed cannot be pushed after alerts were sent, the next run repeats them. The optional GitHub issue destination was not built.

Verification: 187 tests pass, 24 of them new, using a real local HTTP endpoint. Six deliberate faults, covering URL leaks, repeat alerts and announcing history, were each caught by a test. No message has been sent to a real Slack or Discord channel.
<!-- SECTION:FINAL_SUMMARY:END -->
