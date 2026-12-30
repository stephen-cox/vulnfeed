---
id: TASK-29
title: Publish advisory descriptions as safe HTML
status: Done
assignee: []
created_date: '2026-12-30T09:46:24Z'
updated_date: '2026-12-30T09:49:24Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies: []
priority: medium
ordinal: 29000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
RSS readers treat `<description>` as HTML, but the feed puts raw Markdown there. 93 of 100 current items use headings or code fences, which collapse into one run of text, and text such as `<script>` or `<name>` is read as a tag and disappears. TASK-14 kept plain text to avoid a dependency and the risk of mangling the body.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Markdown in advisory bodies is rendered as HTML
- [x] #2 HTML in an advisory is shown as text and never passed through
- [x] #3 Links with unsafe schemes are not rendered, and file names such as setup.py do not become links
- [x] #4 The metadata block is escaped, so version ranges display correctly
- [x] #5 CVSS scores are still recovered from feeds published in either format
- [x] #6 Tests cover each case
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
`describe_advisory()` now returns HTML: an escaped metadata block followed by the body rendered with markdown-it-py. HTML in the source is shown as text, unsafe link schemes are refused, and only text written as a URL becomes a link, because .py, .sh and .md are real top-level domains.

This reverses the TASK-14 choice of plain text, which was made to avoid a dependency and the risk of mangling. The new dependency is markdown-it-py with its linkify extra, and pip-audit reports nothing for it.

CVSS scores are recovered from feeds in either format, because the first page rebuild after merging reads a feed published in the old one.

Verification: 163 tests pass, 18 of them new. Existing tests that asserted the plain-text format were updated. Rendering the 100 published advisories gives balanced HTML in which all 226 links are https, and the total size grows by 1%.

Subscribers may see existing items marked as updated once, if their reader compares content.
<!-- SECTION:FINAL_SUMMARY:END -->
