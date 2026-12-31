---
id: TASK-47
title: Split vulnfeed.py into a package
status: Done
assignee: []
created_date: '2026-12-31T19:44:56Z'
updated_date: '2026-12-31T19:44:56Z'
labels:
  - enhancement
milestone: m-1
dependencies: []
priority: medium
ordinal: 47000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
vulnfeed.py had grown to 1,113 lines doing six jobs, and most changes to the project ended up in it. Split it by job, and keep the new files out of the root of the repository.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The code is in a vulnfeed package, with one module per job
- [x] #2 The sources, notifications and page template are in the package too
- [x] #3 The workflow, README and CLAUDE.md use python -m vulnfeed
- [x] #4 Nothing about the feed, page or alerts changes
- [x] #5 The commands that the workflow runs are tested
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
Everything moved into vulnfeed/, and the command is now `python -m vulnfeed` instead of `python vulnfeed.py`. A few helpers lost their leading underscore because other modules use them. Nothing else in the code changed: all 139 definitions were compared with the ones they came from.

Writing and reading the feed share a module, because the reader relies on the exact format that the writer produces.

Old and new code gave the same feed, page, alerts and run summary from the same responses: live ones from OSV, Drupal and CISA, and stand-ins for GitHub's, made from the published feed.
<!-- SECTION:FINAL_SUMMARY:END -->
