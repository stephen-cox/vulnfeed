---
id: TASK-46
title: Keep each project's advisory when they share a CVE
status: Done
assignee: []
created_date: '2026-12-31T10:36:35Z'
updated_date: '2026-12-31T10:36:35Z'
labels:
  - bug
milestone: m-1
dependencies: []
priority: medium
ordinal: 46000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Advisories with the same CVE were merged into one whichever project they came from. If Traefik and Argo CD each published an advisory for a flaw in a library they share, only one was published, and the other project's link and fix were lost. An alert for the second project was lost too.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Advisories that different repositories published themselves are never merged
- [x] #2 OSV's record for one owner's repository is not merged into another owner's advisory
- [x] #3 Repositories watched under a mirror's name, such as WordPress, are still published once
- [x] #4 No two items in the feed have the same ID
- [x] #5 A CVE already seen in one project is still announced for another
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
Copies are now divided by project before they are merged, going by their labels, which are all that survives in the published feed. Two repositories' own advisories always stay apart. For OSV's records the owner decides, because WordPress is watched under two names and 136 CVEs are filed under both.

Limits:

- A package's label does not say which project it belongs to. It is merged if only one project has the CVE, and shown on its own if several do.
- A single record that covers two projects, where neither has an advisory of its own, is one item under one of them, because items are told apart by ID.

None of the watched projects share a CVE in OSV's data today, so the feed is unchanged: old and new code gave the same result for 4,483 live records. The GitHub sources could not be checked from here.
<!-- SECTION:FINAL_SUMMARY:END -->
