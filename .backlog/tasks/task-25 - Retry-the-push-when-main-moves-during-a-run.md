---
id: TASK-25
title: Retry the push when main moves during a run
status: Done
assignee: []
created_date: '2026-12-30T09:36:07Z'
updated_date: '2026-12-30T09:37:08Z'
labels:
  - ci
  - bug
milestone: m-1
dependencies:
  - TASK-24
priority: high
ordinal: 25000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
TASK-24 made queued runs start from the tip of `main`, but a pull request merged between the checkout and the push still makes the push non-fast-forward. Two of the eight push runs on 2026-12-30 failed this way (after #11 and #9 merged). A later run republished the page, but the nightly job pushes the same way and would lose that update until the next night.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A push rejected because main moved is rebased onto the new tip and retried
- [x] #2 Retries are bounded, and the job fails if the push never succeeds
- [x] #3 A rebase conflict fails the job without changing main
- [x] #4 Nothing is committed when the generated files are unchanged
- [x] #5 Both jobs that push use the same tested script
- [x] #6 Tests run the script against real git repositories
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
Moved the commit-and-push shell that `build-index` and `update-feed` each carried inline into `.github/commit-and-push.sh`. When a push is rejected it runs `git pull --rebase` and tries again, up to five times, then fails the job. A rebase conflict means the merge changed the generated files too, so that also fails the job and leaves main alone.

Verification: seven tests run the script against real repositories with a shallow checkout like the one in CI. They cover main moving before the push, which is what failed on 2026-12-30, and moving again during each retry. The retry tests failed with the previous inline shell. All 141 tests, ruff, mypy and shellcheck pass, and the workflow passes the official parser.

The jobs that push only run on main, the schedule and manual dispatch, so their first real run is after merging.
<!-- SECTION:FINAL_SUMMARY:END -->
