---
id: TASK-36
title: Watch every Drupal module with one entry
status: Done
assignee: []
created_date: '2026-12-30T15:49:34Z'
updated_date: '2026-12-30T15:51:20Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-34
priority: medium
ordinal: 36000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The Drupal security team published 414 advisories for about 275 contributed modules over the last year. OSV has them all, but its API only answers for one named package, and listing every module would miss new ones. None of them carries a severity, so announcing unrated advisories, as TASK-34 does, would announce every one: 44 on 2026-12-02 alone.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A package name ending in * matches every package that starts with what comes before it
- [x] #2 Each title starts with the module's name
- [x] #3 All matches count as one project towards min_per_project
- [x] #4 Unrated matches are in the feed but not announced, and a module also listed by name is announced as usual
- [x] #5 A package listed by name in the same entry is not fetched twice
- [x] #6 If the download fails, published items stay in the feed
- [x] #7 Nothing in the feed without the modules is pushed out by adding them
- [x] #8 README and config.yaml describe it, including the download size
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
A package name ending in `*` reads OSV's export of the whole ecosystem, which is rebuilt within minutes of a change and is 12 MB for Packagist. `drupal/*` is in config.yaml.

Unrated advisories matched this way are not announced. Drupal's own risk rating is not in OSV; getting it would mean reading drupal.org directly.

`max_items` goes from 250 to 400. Rehearsed on live data, 250 would have pushed out 66 items, mostly from Moodle and GitLab, and 400 pushes out none. The feed goes from 285 to 431 items, 144 of them modules, and still reaches back two months.
<!-- SECTION:FINAL_SUMMARY:END -->
