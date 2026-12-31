---
id: TASK-42
title: Stop one slow server from hanging the run
status: Done
assignee: []
created_date: '2026-12-31T10:22:35Z'
updated_date: '2026-12-31T10:22:35Z'
labels:
  - bug
  - ci
milestone: m-1
dependencies: []
priority: high
ordinal: 42000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Retries waited as long as a server's `Retry-After` header asked. A value of 86400 meant sleeping for a day, three times over. No job had a time limit, so GitHub would have stopped it only after six hours, with every later run queued behind it. A value of `inf` from the webhook ended the run with an error after alerts were sent and before the feed was pushed.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 No wait between attempts is longer than a minute
- [x] #2 A server that asks for longer is a failed target, and is not tried again sooner than it asked
- [x] #3 The same applies to the webhook, and the feed is still published
- [x] #4 Every job in the feed workflow has a time limit, and a scheduled run ends before the next one is due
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
A `Retry-After` of up to 60 seconds is honoured as before, which covers GitHub's usual answer to too many requests. Past that the request fails at once. Retrying early instead could get the client blocked for longer, and published advisories are kept until the next run anyway.

The limits are 10 minutes for the checks, page rebuild and test alert, 30 for the feed and 15 for the deploy. In recent runs no job took more than a minute.

The new tests fail without the fix. The time limits themselves have not been reached on GitHub.
<!-- SECTION:FINAL_SUMMARY:END -->
