---
id: TASK-26
title: Apply the dependency updates that were closed and group future ones
status: Done
assignee: []
created_date: '2026-12-30T09:36:08Z'
updated_date: '2026-12-30T09:37:45Z'
labels:
  - ci
  - security
milestone: m-1
dependencies: []
priority: high
ordinal: 26000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Dependabot pull requests #4 (checkout), #5 (mypy) and #7 (pytest) conflicted with their neighbours after the others merged and were closed, and Dependabot will not offer the #4 and #7 releases again. `requests` 2.32.3 and `pytest` 8.3.5 have published vulnerabilities, and `requests` was never offered because the pull request limit was full.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 requests and pytest are at versions with no known vulnerabilities
- [x] #2 mypy and types-requests are updated to match
- [x] #3 Every workflow uses actions/checkout@v7
- [x] #4 Dependabot groups each ecosystem into one pull request
- [x] #5 All tests, lint and type checks pass with the new versions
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
requests 2.32.3 to 2.34.2, pytest 8.3.5 to 9.1.1, mypy 1.15.0 to 2.3.1, types-requests to 2.33.0.20261030, and actions/checkout v4 to v7 in both workflows. pytest, mypy and checkout are the versions Dependabot proposed in #7, #5 and #4.

Dependabot now opens one grouped pull request per ecosystem. The separate ones edited neighbouring lines, so merging some left the others in conflict.

The checkout v7 release notes list one breaking change, for `pull_request_target` and `workflow_run`, and neither is used here.

Verification: all 141 tests, ruff and mypy pass on Python 3.12 and 3.13 with the new versions. pip-audit reports no known vulnerabilities, where it previously flagged requests and pytest. dependabot.yml and both workflows pass schema validation. checkout v7 can only be exercised by GitHub: the pull request covers the checks job, and the jobs that push first use it after merging.
<!-- SECTION:FINAL_SUMMARY:END -->
