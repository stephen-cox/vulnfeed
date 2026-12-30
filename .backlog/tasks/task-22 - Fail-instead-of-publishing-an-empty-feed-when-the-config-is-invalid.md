---
id: TASK-22
title: Fail instead of publishing an empty feed when the config is invalid
status: Done
assignee: []
created_date: '2026-12-30T08:31:49Z'
updated_date: '2026-12-30T08:33:28Z'
labels:
  - reliability
  - bug
milestone: m-1
dependencies: []
priority: high
ordinal: 22000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A mistyped `source:` value, or a mistyped key such as `repo:` for `repos:`, yields no targets at all. That is neither a success nor a failure, so the run replaces the published feed with an empty one and exits 0.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A run in which nothing was fetched successfully exits non-zero and leaves the published feed unchanged
- [x] #2 A config entry with an unknown source, or with nothing to fetch, is recorded as a failure
- [x] #3 One invalid entry does not stop valid entries from being published
- [x] #4 A config watching quiet repos still exits zero
- [x] #5 Tests cover each case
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
`main()` now exits 1 without writing whenever no target succeeded, rather than only when targets failed. That covers unknown sources, misspelled `repos:`, `packages:` or `feeds:` keys, and an empty config.

`collect_advisories()` records an unknown source, or an entry with nothing to fetch, in `SourceResult.failed`, and the ghsa source does the same for a package with no name. Valid entries still publish. `test_collect_advisories_skips_unknown_sources` previously asserted that an unknown source was not a failure, so its expectation was changed.

Verification: 120 tests pass, eight of them new and failing before the change. The existing quiet-repos test still exits 0. ruff and mypy pass.
<!-- SECTION:FINAL_SUMMARY:END -->
