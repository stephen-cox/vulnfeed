---
id: TASK-40
title: Update the feed every two hours
status: Done
assignee: []
created_date: '2026-12-31T09:28:40Z'
updated_date: '2026-12-31T09:28:41Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-38
priority: medium
ordinal: 40000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The feed is built once a day, and GitHub has been starting that run 5 to 20 hours late, so an alert can arrive more than a day after the advisory. Every run also adds a commit, even if only the build time changed. Only 29 of the last 360 two-hour periods had a new advisory.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The workflow is scheduled every two hours, away from the start of the hour
- [x] #2 A run that changes only the build time adds no commit, and the site still shows the new time
- [x] #3 README, CLAUDE.md and the page no longer say daily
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
Scheduled for 17 minutes past every second hour. GitHub may still start runs late or skip some, and the README says so.

`commit-and-push.sh` ignores the two lines that hold the build time when it decides whether there is anything to commit. The site is deployed from the job's own files, so it is updated either way. A test ties those patterns to the real output, so rewording the page cannot quietly bring the extra commits back.

Checked by building the published feed twice: only those two lines differ, and the commit is skipped. Three deliberate faults were tried and the tests catch all of them.
<!-- SECTION:FINAL_SUMMARY:END -->
