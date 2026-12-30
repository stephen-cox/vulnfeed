---
id: TASK-32
title: Add OSV.dev as a source of CVEs reported by third parties
status: Done
assignee: []
created_date: '2026-12-30T11:15:06Z'
updated_date: '2026-12-30T11:20:28Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies: []
priority: high
ordinal: 32000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Neither GitHub source returns CVEs that outside researchers get assigned to a project directly. Sixteen were found that affect watched projects and never appeared in the feed since April 2026: 11 for Rocket.Chat, 3 for Taiga, 1 each for Kimai and EspoCRM. Two are critical. OSV.dev returns all of them when queried by repository.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A source: osv entry lists repositories and publishes CVEs the project did not publish itself, labelled osv:owner/name
- [x] #2 Repository names match whatever their capitalisation
- [x] #3 A CVE is merged with an advisory only when OSV lists that advisory as an alias, never because it links to it
- [x] #4 When merged, OSV only fills in a missing CVE number, CVSS score or CWE
- [x] #5 Severity is worked out from CVSS v3 and v4 vectors
- [x] #6 If a repository cannot be fetched, OSV copies of its own advisories do not appear as new items
- [x] #7 The run still fails when nothing can be fetched from GitHub
- [x] #8 The GitHub token is never sent to OSV
- [x] #9 README and config.yaml describe the source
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
Added `sources/osv.py`. CVEs a project did not publish itself appear as `osv:owner/name`; for the rest, OSV only fills in a missing CVE number, severity, CVSS score or CWE.

Decisions, each based on the 482 records OSV holds for these projects over the last year:

- Copies are matched by alias, not by link. Records link to unrelated advisories too: CVE-2026-113672 links to three. The cost is that a CVE OSV has not tied to its advisory can appear twice.
- OSV stores repository names in lower case and answers any other case with an empty result, so names are lowercased.
- Severity is worked out with the `cvss` package, which agreed with GitHub on all 103 scores in the feed.
- The run still fails if GitHub is configured and nothing came from it, so a bad token cannot hide behind OSV.

Rehearsed against the live OSV API with the GitHub side rebuilt from the published feed. The live GitHub API was not used.
<!-- SECTION:FINAL_SUMMARY:END -->
