---
id: TASK-34
title: Search OSV.dev by package, and for repositories that are not on GitHub
status: Done
assignee: []
created_date: '2026-12-30T15:15:18Z'
updated_date: '2026-12-30T15:20:42Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies: []
priority: medium
ordinal: 34000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The OSV source turns every entry into a github.com address. Drupal and GitLab host their own code, and OSV files their CVEs under git.drupalcode.org and gitlab.com, so they cannot be watched.

Drupal needs more than that. Its CVE records reached OSV up to 41 days after the advisory in 2026, about three weeks in the typical case, and SA-CORE-2026-017 was exploited within two days. The Drupal security team also files its own records in OSV, under the drupal/core package, on the day of the advisory. They have no title and no severity.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 An osv entry can be a full repository URL, and owner/name still means GitHub
- [x] #2 Items are labelled osv:host/path, and the label survives a run in which the repository could not be fetched
- [x] #3 The page lists the repository without its scheme
- [x] #4 An entry that is not text fails by itself
- [x] #5 README describes it
- [x] #6 An osv entry can list packages, using OSV's ecosystem names
- [x] #7 When a CVE or GitHub copy of a security team's own record arrives later, the item keeps its ID, title, link and date, and only gains what was missing
- [x] #8 A security team's own record links to the advisory itself
- [x] #9 An advisory with no severity is announced at every min_severity except exploited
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
The `osv` source takes full repository URLs and a `packages` list. A record written by a security team itself, such as DRUPAL-CORE-2026-020, keeps its own ID and links to the advisory.

Between copies that all come from OSV, the first to be published now wins and later ones only fill in gaps. Before, the fullest won, so an advisory would have come back weeks later as a new item.

Unrated advisories are now announced. A rating that arrives later never triggers an alert, because by then the item is not new, so a critical Drupal advisory would have gone unannounced.

Fourteen deliberate faults were tried and the tests caught all of them.
<!-- SECTION:FINAL_SUMMARY:END -->
