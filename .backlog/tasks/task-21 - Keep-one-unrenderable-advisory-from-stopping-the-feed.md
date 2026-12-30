---
id: TASK-21
title: Keep one unrenderable advisory from stopping the feed
status: Done
assignee: []
created_date: '2026-12-30T08:31:48Z'
updated_date: '2026-12-30T08:33:25Z'
labels:
  - reliability
  - bug
milestone: m-1
dependencies: []
priority: high
ordinal: 21000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A control character in an advisory body, such as a terminal escape in a proof of concept, makes lxml raise while the feed is serialised. An unparseable `published_at` does the same. Nothing is written, and because the same advisory is fetched again the next night, the feed stays frozen until it falls out of the newest `max_items`.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Characters that XML 1.0 cannot represent are removed from advisories before the feed and page are rendered
- [x] #2 An advisory with an unparseable published_at is published without a pubDate
- [x] #3 An advisory that still cannot be rendered is logged and left out of both the feed and the page
- [x] #4 If no advisory can be rendered, the run exits non-zero and leaves the published feed unchanged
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
Added `renderable_advisories()`, which `main()` runs before aggregation. It removes characters outside XML 1.0 from every string, then renders each advisory for both the feed and the page and logs and leaves out any that raises. It runs before deduplication because `detail_score()` reads the same fields and would raise on the same records. `_build_entry()` was split out of `generate_feed()` so one entry can be checked alone.

An unparseable `published_at` now gives an item with no `pubDate`, matching how a null one was already handled. If every advisory fails to render, the run exits 1 and leaves the feed alone: that means the API or this code changed, and skipping them all would publish an empty feed.

Verification: 112 tests pass, nine of them new and failing before the change. ruff and mypy pass. Regenerating the committed feed gives byte-identical output to the previous code, apart from the build date.
<!-- SECTION:FINAL_SUMMARY:END -->
