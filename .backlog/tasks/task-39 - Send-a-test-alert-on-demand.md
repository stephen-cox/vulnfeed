---
id: TASK-39
title: Send a test alert on demand
status: Done
assignee: []
created_date: '2026-12-31T09:23:19Z'
updated_date: '2026-12-31T09:23:20Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-38
priority: medium
ordinal: 39000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
An alert that cannot be delivered only shows in the run's summary, on a run that is green, and is not sent again. There may be nothing to announce for days, so a webhook that does not work could go unnoticed until it matters.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Run workflow has an option to send a test alert instead of updating the feed
- [x] #2 The message says it is a test, in every format, and is sent whatever min_severity is
- [x] #3 The run fails and says why if it cannot be delivered or alerts are not set up
- [x] #4 A normal, scheduled or pull request run never sends one
- [x] #5 The webhook URL is not shown in the log or summary
- [x] #6 README has the steps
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
Added `--test-alert`, and a `test_alert` option on the workflow that runs it in a job of its own.

The job has no permission to write to the repository and skips the feed update, so a test never publishes anything. It uses the same sending code as real alerts.

Checked with the real command against a Rocket.Chat 9.1 server: a working URL posts one message. A redirect, a wrong token, an unreachable server and a missing secret each fail with a reason and post nothing. Nine deliberate faults were tried and the tests catch all of them.
<!-- SECTION:FINAL_SUMMARY:END -->
