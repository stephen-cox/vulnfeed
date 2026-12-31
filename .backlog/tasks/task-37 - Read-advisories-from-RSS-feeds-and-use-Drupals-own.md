---
id: TASK-37
title: Read advisories from RSS feeds, and use Drupal's own
status: Done
assignee: []
created_date: '2026-12-31T08:27:47Z'
updated_date: '2026-12-31T08:27:47Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-36
priority: medium
ordinal: 37000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
OSV's records of Drupal advisories have no severity, so 111 modules in the feed are marked UNKNOWN and a critical one cannot trigger an alert. Drupal's security feeds give its own rating in each title. The one for modules lists only the latest 50, and 45 were published on 2026-12-02 alone.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A source: rss entry lists feeds by name and URL
- [x] #2 Severity comes from the rating in the title, with Drupal's five levels mapped to critical, medium and low
- [x] #3 HTML in a feed is rebuilt from safe parts, never passed through
- [x] #4 A published item stays after it scrolls off the feed, and is dropped if it was removed from the middle
- [x] #5 Drupal core and modules use their RSS feeds, with OSV as a backstop, and no advisory appears twice or changes its ID
- [x] #6 An unrated module that is rated later can still be announced
- [x] #7 A feed that is empty, moved or down is reported and its published items stay
- [x] #8 README and config.yaml describe it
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
Added `sources/rss.py`, and `SourceResult.oldest` to say how far back a feed went.

Decisions:

- Drupal's "Critical" and "Highly critical" both become CRITICAL, so an item says the same as the advisory it links to.
- SA-CONTRIB-2026-0419 is stored as DRUPAL-CONTRIB-2026-0419, the ID OSV uses. Copies match by it, and items already published keep their ID.
- HTML is converted to Markdown, which is rendered with HTML switched off like every other advisory.
- OSV stays as a backstop for days when the feed is down or more than 50 modules are published. Entries ending in `*` are no longer topped up by min_per_project, which would have kept old unrated modules in the feed.
- The Drupal repository entry in OSV is gone. It was only there for severity.

Checked against the live feeds: all 100 items have a rating and a number, 50 of the 111 unrated modules get a severity, and no published item is lost. The older ones stay UNKNOWN until they age out. Eighteen deliberate faults were tried and the tests catch all of them.
<!-- SECTION:FINAL_SUMMARY:END -->
