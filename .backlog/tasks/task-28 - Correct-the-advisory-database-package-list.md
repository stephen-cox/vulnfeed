---
id: TASK-28
title: Correct the advisory database package list
status: Done
assignee: []
created_date: '2026-12-30T09:46:24Z'
updated_date: '2026-12-30T09:47:54Z'
labels:
  - coverage
milestone: m-1
dependencies: []
priority: medium
ordinal: 28000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The package names were never confirmed against the database. `composer:espocrm/espocrm` has matched nothing on every run, Argo CD is only watched under its old v2 module path, and Kimai and Traefik are not watched at all, so third-party advisories against them would be missed.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every configured package has advisories in the GitHub Advisory Database
- [x] #2 Argo CD and Traefik are watched under their current module paths
- [x] #3 Kimai is watched
- [x] #4 The unconfirmed-names comment in config.yaml is replaced with what was checked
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
Added kimai/kimai, the v3 modules of Argo CD and v2 and v3 of Traefik, and three Rocket.Chat npm packages. Removed espocrm/espocrm, which has no advisories in the database.

Names were checked against the public OSV export of the GitHub Advisory Database, because the live API is not reachable from the development session. Its counts for packages that were already configured match the last live run closely: 17 for composer/composer, 40 for Argo CD v2 and 57 against 58 for mautic/core.

What this adds today is small. Kimai has four advisories missing from its security tab, the newest from February 2026. All three Rocket.Chat ones are from 2024 or earlier. Every Argo CD v3 and Traefik v3 advisory is already covered by the repository source, so those entries only matter for future third-party reports.
<!-- SECTION:FINAL_SUMMARY:END -->
