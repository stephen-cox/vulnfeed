---
id: TASK-43
title: Keep one bad record or config entry from stopping the run
status: Done
assignee: []
created_date: '2026-12-31T10:25:31Z'
updated_date: '2026-12-31T10:25:31Z'
labels:
  - bug
  - resilience
milestone: m-1
dependencies: []
priority: high
ordinal: 43000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Sources are meant to isolate failures, but some slipped through. An entry on CISA's list without a date, a key left blank such as `repos:`, or a package written as plain text ended the run, so nothing from any source was published. Other bad records cost a whole target: a link to `http://[internal]/` in one Drupal advisory would have lost that entire feed until it scrolled off.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A record that cannot be read is left out, the target's others are published, and the run summary says so
- [x] #2 If none of a target's records can be read it counts as failed, and its published advisories are kept
- [x] #3 A blank key, blank list item or entry of the wrong type is reported as a failure and the rest still publish
- [x] #4 The page can be built from every config that the run accepts
- [x] #5 A malformed link in an RSS item does not cost the item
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
`SourceResult.normalise_all` now normalises records for every source, one at a time. `entries()` reads every list in the config, for the page as well as the run. A blank one is empty, and a single value counts as a list of one, so `repos: owner/repo` works.

A link in an RSS item that Python refuses to read becomes plain text. The Markdown renderer would have repaired `http://[internal]/` into a link to `http://internal/`.

A config file with nothing in it is still refused, now with a clear message.

One limit: a published advisory whose record later becomes unreadable drops out of the feed, unless the whole target failed.

Old and new code gave the same result for 4,483 live records from OSV, Drupal and CISA, and the same page. The GitHub sources were tested with canned responses only. Deliberate faults in the new code are all caught by the tests.
<!-- SECTION:FINAL_SUMMARY:END -->
