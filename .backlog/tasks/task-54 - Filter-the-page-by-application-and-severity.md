---
id: TASK-54
title: Filter the page by application and severity
status: Done
assignee: []
created_date: '2027-01-01T17:00:00Z'
updated_date: '2027-01-01T17:00:00Z'
labels:
  - feature
  - site
milestone: m-1
dependencies:
  - TASK-17
  - TASK-53
priority: medium
ordinal: 54000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The page lists almost a thousand advisories in one go. Let readers narrow it down to one application, and to the severities they care about.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The page can be filtered by application, by one or more severities, and by both
- [x] #2 Choosing an application shows its advisories from every source
- [x] #3 The filters survive a reload and can be bookmarked
- [x] #4 The page says how many advisories match, and when none do
- [x] #5 Without JavaScript the page still lists everything, and shows no filters
- [x] #6 Forks need no new settings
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
An advisory's label says where it came from, not what it is about: the 968 on the page had 106 labels, and GitLab's were under three of them. The new `applications:` list in `config.yaml` names 41 applications, and `applications.py` looks for those names in the labels. All 228 labels that the config can produce, or that are in the published feed, match exactly one. A label that matches none is in the filter under its own name, so a fork without the list still has a working filter.

The filtering is done in the browser by a short script in the template. What is chosen is kept in the address. Every application in the config is offered, even with no advisories, so that a bookmark does not start showing everything when the last one drops out.

Checked in Chromium with the published feed: each application and some combinations, reload, going back, clearing, unknown names in the address, keyboard only, dark mode, a phone's width and no JavaScript. The script has no automated test, as the test suite has no browser.

Not changed: long CVSS vectors make the page wider than a phone's screen, as they did before.
<!-- SECTION:FINAL_SUMMARY:END -->
