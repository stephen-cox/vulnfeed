---
id: TASK-45
title: Show when the feed was really updated
status: Done
assignee: []
created_date: '2026-12-31T10:33:16Z'
updated_date: '2026-12-31T10:33:16Z'
labels:
  - bug
milestone: m-1
dependencies: []
priority: medium
ordinal: 45000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The page's "last updated" was the time the page was built. A push to main rebuilds the page without fetching anything, so each one made the feed look fresh. If scheduled runs had stopped, a push would have hidden it.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 After a push the page shows when the feed it is deployed with was built
- [x] #2 A run that fetches still shows the time of that run, even if it found nothing new
- [x] #3 No time is shown if it is not known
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
`--index-only` reads the time from the feed's own `lastBuildDate`. `generate_index` no longer assumes that the time is now, and leaves it out if none is given.

One effect to expect: a run that finds nothing new does not commit, so after a push the time can go back to the last run that did find something. That is the feed being served. The next run brings it up to date.

Checked by rebuilding the published page with the old and new code. Only the time differs, and the new one matches the feed.
<!-- SECTION:FINAL_SUMMARY:END -->
