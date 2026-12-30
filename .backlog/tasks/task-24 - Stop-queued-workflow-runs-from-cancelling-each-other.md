---
id: TASK-24
title: Stop queued workflow runs from cancelling each other
status: Done
assignee: []
created_date: '2026-12-30T08:31:50Z'
updated_date: '2026-12-30T08:37:10Z'
labels:
  - ci
  - bug
milestone: m-1
dependencies: []
priority: high
ordinal: 24000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Every trigger of update-feed.yml shares one concurrency group, and GitHub cancels a pending run when another joins its group. Five Dependabot pull requests opened together on 2026-08-23 had their checks cancelled and never ran tests, and a pull request can cancel a waiting nightly run the same way.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Each pull request has its own concurrency group
- [x] #2 Runs that push to main still share one group and never overlap
- [x] #3 A pull request cannot cancel a queued scheduled run
- [x] #4 The workflow validates against the official GitHub workflow schema
- [x] #5 Tests cover how the group resolves for each trigger
- [x] #6 A run that waited behind one that pushed to main can still push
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
Each pull request now has its own concurrency group, and every trigger that pushes to main shares one. `queue: max` keeps all pending runs; the default keeps one and cancels the rest.

`build-index` and `update-feed` now check out `github.ref` rather than the triggering commit. A queued run would otherwise start from a commit that the run ahead of it had already superseded, and its push would be rejected.

Verification: 134 tests pass, four of them new. They resolve the group expression for each trigger. The workflow has no errors under the official `@actions/workflow-parser`, which rejected a bad queue value, a misspelled key and an unknown context when each was introduced on purpose. A local git simulation confirmed that a push from the stale commit is rejected and one from the branch tip is accepted.

Not run on GitHub yet: the workflow only triggers on pull requests, main, the schedule and manual dispatch, so the first pull request will be its first real run.
<!-- SECTION:FINAL_SUMMARY:END -->
