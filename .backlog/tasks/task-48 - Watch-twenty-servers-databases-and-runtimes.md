---
id: TASK-48
title: Watch twenty servers, databases and runtimes
status: Done
assignee: []
created_date: '2027-01-01T09:00:00Z'
updated_date: '2027-01-01T09:00:00Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-34
  - TASK-37
priority: medium
ordinal: 48000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Add Apache HTTP Server, nginx, Varnish, MariaDB, MySQL, PostgreSQL, Kubernetes, Postfix, Solr, Grafana, ClamAV, Docker, Elasticsearch, Indico, Matomo, MongoDB, PHP, Node.js, Redis and OpenSSH.

Searching OSV by repository is not enough for these. It had nothing for PostgreSQL or Postfix in 2026, and was missing the Kubernetes API server's remote code execution (CVE-2026-124275), the critical JSON.parse flaw in Node.js (CVE-2026-143945) and the CVEs fixed in OpenSSH 10.7.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Each of the twenty is watched through at least one source, and on CISA's list
- [x] #2 CVEs that OSV has not linked to a repository are found through Debian's and Bitnami's packages
- [x] #3 Copies of one CVE from several lists are one item, with a severity, whose ID does not depend on which came first
- [x] #4 Debian's unrated notices do not repeat CVEs that are already in the feed
- [x] #5 No item from a project already watched drops out as a result of the additions
- [x] #6 Every new OSV, RSS and CISA entry is checked against the live services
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
Most are listed under `osv` twice or more: by repository, and by the package that Debian or Bitnami makes. Debian's CVEs come within days but leave out what it does not ship; Bitnami's are complete but have come 3 to 27 days late at the median, depending on the project. Node.js also has its own RSS feed, which is out on the day.

Checked against the projects' own security pages: none of the 103 CVEs from 2025 and 2026 on PostgreSQL's is missing, nor any on Varnish's. Matomo announces security fixes in its changelog, mostly without a CVE, so its RSS feed is included. It lists every release, and each is sent as an alert because it has no rating.

The OSV source now reads Bitnami's ratings, which are on the affected package and not the record. It takes the CVE number from a Debian record's ID, and uses that number as the item's ID for both. A Debian notice (DSA or DLA) is left out if it names CVEs, and kept if it does not: two for Postfix in 2026 have no CVE at all.

Rehearsed against the live OSV, Drupal, Matomo, Node.js and CISA services, with the GitHub side rebuilt from the published feed. All 102 targets worked. With max_items at 400, 149 items that the old config published were dropped; at 800 none are, and the newest 800 reach back to 2026-10-26. The feed grows from 0.9 to 1.4 MB. The first run will send about 15 alerts.

GitHub's API could not be reached for the new repositories. They were chosen because OSV's records link to advisories that each has published, and the packages because OSV has GitHub's advisories for them.

MySQL has only OSV's repository search. Docker is the Engine, CLI and Compose, without runc, containerd or BuildKit. Debian's PostgreSQL package is named after its version, so the entry has to change when Debian moves to a new one.
<!-- SECTION:FINAL_SUMMARY:END -->
