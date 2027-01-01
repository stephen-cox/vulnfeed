---
id: TASK-50
title: Give notice of critical releases before they come out
status: Done
assignee: []
created_date: '2027-01-01T15:00:00Z'
updated_date: '2027-01-01T15:00:00Z'
labels:
  - feature
  - feed
  - notifications
milestone: m-1
dependencies:
  - TASK-37
  - TASK-48
priority: medium
ordinal: 50000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Drupal and PHP announce critical releases in advance, so that people can set time aside. Neither notice reached the feed: Drupal posts them in a feed of their own, and PHP among its general news, which is in Atom.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Drupal's and PHP's advance notices are in the feed, and are sent as alerts
- [x] #2 The RSS source reads Atom too
- [x] #3 A feed can be limited to one category, and one that matches nothing is reported
- [x] #4 PHP's ordinary releases and conferences are left out
- [x] #5 Both feeds are checked against the live services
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
An Atom entry is turned into the RSS item it would have been, so the rest of the source is unchanged. It links to PHP's news archive and not the front page, which the news soon leaves.

Drupal's feed had ten items in 2026. Six gave notice of a critical release, one of them PHP's in October; the rest were about policy, support ending and a flaw being exploited. PHP had seven in its security category, of which three were advance notices: on 20 October, 18 November and 16 December, each less than a day before the release. All are sent as alerts, as none has a rating.

Node.js needed nothing: it announces releases in advance in the posts that are already read. The other projects were not checked for advance notices.
<!-- SECTION:FINAL_SUMMARY:END -->
