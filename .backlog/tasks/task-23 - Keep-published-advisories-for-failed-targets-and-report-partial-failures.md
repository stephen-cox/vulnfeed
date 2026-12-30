---
id: TASK-23
title: Keep published advisories for failed targets and report partial failures
status: Done
assignee: []
created_date: '2026-12-30T08:31:49Z'
updated_date: '2026-12-30T08:35:09Z'
labels:
  - reliability
  - bug
milestone: m-1
dependencies: []
priority: high
ordinal: 23000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The feed is rebuilt from scratch on every run, so when one repo fails its advisories vanish until the next successful fetch, while the run stays green. TASK-20 would also treat them as new when they return. Package lookups that match nothing are only visible in the log: `composer:espocrm/espocrm` has been returning nothing unnoticed.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Advisories already published for a failed target stay in the feed and on the page with unchanged content
- [x] #2 Fresh data replaces kept advisories once the target recovers
- [x] #3 Targets removed from the config are not kept
- [x] #4 Failed targets and package lookups that match nothing are listed in the Actions run summary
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
When a target fails, `main()` adds its advisories back from the published feed before aggregating, so retention limits and deduplication still apply. `read_published_advisories()` now also returns the published description, which `describe_advisory()` reuses verbatim, and the CVSS score. Advisories are matched on origin label, so a target removed from the config is not kept.

`main(summary_path=...)` appends a Markdown summary of failed targets and warnings, using `GITHUB_STEP_SUMMARY` when run as a script. `SourceResult.warnings` carries package lookups that matched nothing.

Side effect: `--index-only` no longer drops CVSS scores from the page, because it reads the same recovered data.

A target that fails permanently, such as a deleted repo, keeps its advisories until they age out or it is removed from the config. The summary lists it on every run.

Verification: 130 tests pass, ten of them new. With the committed feed as the starting point and Open WebUI failing, all 100 items are unchanged. An `--index-only` rebuild shows 93 CVSS scores, matching the published page, where it previously showed none. ruff and mypy pass. The live API was not exercised.
<!-- SECTION:FINAL_SUMMARY:END -->
