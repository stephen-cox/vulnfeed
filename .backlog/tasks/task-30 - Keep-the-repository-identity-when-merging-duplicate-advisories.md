---
id: TASK-30
title: Keep the repository identity when merging duplicate advisories
status: Done
assignee: []
created_date: '2026-12-30T10:42:37Z'
updated_date: '2026-12-30T10:45:37Z'
labels:
  - bug
  - feed
milestone: m-1
dependencies:
  - TASK-27
priority: high
ordinal: 30000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Deduplication keeps whichever copy of an advisory has more detail, including its label, link and date. The database copy usually wins, so one project appears under several labels: on the first live run after TASK-27, Traefik counted as three projects and each got its own top-up. All 26 package-labelled items were copies of advisories from watched repositories. The database date can also be later, so an old advisory could re-enter the feed and be announced again.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 When a repository and the database describe the same advisory, the item keeps the repository label, link, ID and publication date
- [x] #2 The more detailed copy still supplies everything else
- [x] #3 The result does not depend on the order of sources in config.yaml
- [x] #4 Advisories found only in the database keep their package label
- [x] #5 min_per_project counts a project once when its packages only repeat its own advisories
- [x] #6 A later database copy of a known advisory is not announced as new
- [x] #7 Tests cover each case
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
Merged duplicates now keep the repository ID, link, label and date, and take everything else from the fuller copy. A package is recognised by the colon in its label, because the label is all that survives in the published feed.

Rehearsed on inputs rebuilt from the live feed of 2026-12-30: 145 items become 120, none carry a package label, the feed goes from 655 KB to about 416 KB, and nothing is announced as new after the switch. Reversing the input order gives the same result.

Known limit: while a repository fails to fetch but its package succeeds, a few of its older advisories can appear under the package name until the next good run.
<!-- SECTION:FINAL_SUMMARY:END -->
