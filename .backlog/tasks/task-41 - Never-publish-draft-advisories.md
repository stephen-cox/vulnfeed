---
id: TASK-41
title: Never publish draft advisories
status: Done
assignee: []
created_date: '2026-12-31T10:22:34Z'
updated_date: '2026-12-31T10:22:34Z'
labels:
  - bug
  - security
milestone: m-1
dependencies: []
priority: high
ordinal: 41000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The repository endpoint also returns drafts, private reports and closed drafts if the token's owner administers the repository or collaborates on one of its advisories. VulnFeed did not ask for published advisories only, so running it with such a token could put an unfixed vulnerability in a public feed. A configured `max_age_days` hides this, because drafts have no publication date, but it is off by default.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Drafts, private reports and closed drafts are not published, whoever the token belongs to
- [x] #2 This does not depend on `max_age_days`
- [x] #3 Every page of results is limited the same way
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
The request now has `state=published`, which GitHub carries over to the links for later pages.

Withdrawn advisories have a state of their own, so they are no longer returned. They were dropped after fetching before, so the feed is the same.

The test serves the endpoint over real HTTP the way GitHub documents it, with unpublished advisories included unless `state` leaves them out. It fails without the fix. Not run against GitHub with a token that can read drafts.
<!-- SECTION:FINAL_SUMMARY:END -->
