---
id: TASK-44
title: Announce advisories whose severity is raised
status: Done
assignee: []
created_date: '2026-12-31T10:32:32Z'
updated_date: '2026-12-31T10:32:32Z'
labels:
  - bug
  - notifications
milestone: m-1
dependencies: []
priority: high
ordinal: 44000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
An advisory was only announced when it first appeared. One that came in as high and was later raised to critical sent nothing to a channel set to critical. In the feeds published since 7 December this happened to DRUPAL-CORE-2026-017 and DRUPAL-CORE-2026-020.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 An advisory raised to the threshold or above is announced once, whatever its age
- [x] #2 The alert says that it is not new, and what its severity was
- [x] #3 Nobody is told twice about an advisory that was already announced
- [x] #4 A rating that disappears, or a changed threshold, announces nothing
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
An advisory now counts as announced if the settings cover it as it was last published. Both versions are held to today's settings, which is why changing `min_severity` announces nothing. Unrated wildcard matches had a rule of their own that did the same, so that is gone.

Messages start with, for example, `Raised from high to critical`. The `json` format has a new field, `previous_severity`.

Replaying the last 31 published feeds gives 23 critical alerts instead of 21. The two extra are the advisories named above.

One limit: if two sources rate an advisory differently and the one with the higher rating is down for a run, it is announced again when that source returns. The feed is the only record of what was seen, and it held the lower rating in between.
<!-- SECTION:FINAL_SUMMARY:END -->
