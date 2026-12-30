---
id: TASK-27
title: Guarantee quiet projects a place in the feed
status: Done
assignee: []
created_date: '2026-12-30T09:46:23Z'
updated_date: '2026-12-30T09:47:13Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies: []
priority: medium
ordinal: 27000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The newest 100 of about 850 advisories cover 38 days, and Open WebUI alone holds 36 of them, while Kimai, Mautic, WordPress and Taiga have none. A cap per project would lose data: Open WebUI published 35 advisories on 2026-12-17, and a cap of 10 would have dropped 25 that no subscriber ever saw. Topping up quiet projects instead displaces nothing.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 An optional min_per_project setting adds the newest advisories of any project with fewer than that many in the feed
- [x] #2 Advisories within max_items are never displaced
- [x] #3 Items stay sorted newest first, and max_age_days still applies
- [x] #4 Configs without the setting behave as before
- [x] #5 The setting is documented and enabled in config.yaml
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
Added `feed.min_per_project`. After trimming to `max_items`, `aggregate_advisories()` adds the next newest advisories of any repository or package with fewer than that many. It adds rather than caps because Open WebUI has published 35 advisories in one day, and a cap would drop some before any subscriber saw them.

It is off by default, so forks are unaffected. `config.yaml` sets it to 5, with `max_age_days: 365` so that long-quiet projects do not bring back advisories several years old. The current feed only spans 38 days, so the age limit removes nothing that is published now.

A project watched as both a repository and a package counts as two, because advisories are grouped by origin label.

Verification: 145 tests pass, four of them new. ruff and mypy pass. The effect on the live feed will show on the first scheduled run: subscribers will see a one-time batch of older advisories from quiet projects.
<!-- SECTION:FINAL_SUMMARY:END -->
