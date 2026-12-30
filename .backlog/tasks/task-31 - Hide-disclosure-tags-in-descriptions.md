---
id: TASK-31
title: Hide disclosure tags in descriptions
status: Done
assignee: []
created_date: '2026-12-30T10:42:38Z'
updated_date: '2026-12-30T10:45:38Z'
labels:
  - bug
  - feed
milestone: m-1
dependencies:
  - TASK-29
priority: low
ordinal: 31000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
GitHub renders `<details>` and `<summary>` as collapsible sections, but TASK-29 shows HTML as text, so eight Traefik items display the literal tags. Exploit code for cross-site scripting uses the same tags with event attributes, and that must stay visible.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Bare details and summary tags in body text are not displayed, and their contents are kept
- [x] #2 The same tags stay visible in code, and anywhere they carry attributes other than open
- [x] #3 Tests cover each case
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
Bare `<details>` and `<summary>` tags are removed from body text, and paragraphs or headings left empty are dropped. Tags in code, escaped tags and tags with other attributes are still shown.

Checked on the published advisories: eight items showed the tags before and none do now, with all other text unchanged.
<!-- SECTION:FINAL_SUMMARY:END -->
