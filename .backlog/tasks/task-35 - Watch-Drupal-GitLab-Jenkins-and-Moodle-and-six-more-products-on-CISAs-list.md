---
id: TASK-35
title: Watch Drupal, GitLab, Jenkins and Moodle, and six more products on CISA's list
status: Done
assignee: []
created_date: '2026-12-30T15:15:19Z'
updated_date: '2026-12-30T15:20:43Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-34
priority: medium
ordinal: 35000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
None of these publish advisories on GitHub, but OSV has their CVEs: over the last year 19 for Drupal core, 330 for GitLab, 39 for Jenkins core and 53 for Moodle. CISA listed four exploited vulnerabilities each for Drupal and GitLab in the same period. GitLab can publish dozens in a day, which would push other projects out of a 100-item feed.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Drupal core, GitLab, Jenkins core and Moodle are watched through OSV
- [x] #2 Drupal, GitLab, Jenkins, Moodle, CiviCRM and Symfony are watched on CISA's list
- [x] #3 max_items is 250, and no item from a project already watched drops out as a result of the additions
- [x] #4 Every new entry is checked against the live services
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
Drupal core is listed twice under `osv`: by package for the advisories, and by repository for the severity that its CVE records add later. GitLab, Jenkins and Moodle are listed by repository. Jenkins records are dated the same day as the advisory and GitLab ones within a day or two; Moodle records have no date to compare with.

Rehearsed against the live OSV and CISA services with the GitHub side rebuilt from the published feed. The old and new configs were run on the same data: 136 items became 285, and nothing the old config published was dropped. The newest 250 reach back two months.

Symfony is only on the CISA list. It published 76 advisories on 2026-12-16 alone, and is worth watching directly only for projects built on it. CiviCRM has no records in OSV for 2026 and needs a source of its own.
<!-- SECTION:FINAL_SUMMARY:END -->
