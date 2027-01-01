---
id: TASK-52
title: Read advisories from the developers' own feeds
status: Done
assignee: []
created_date: '2027-01-01T13:00:00Z'
updated_date: '2027-01-01T13:00:00Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-48
  - TASK-50
priority: high
ordinal: 52000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Bitnami's copies of CVEs come late. A critical flaw in Grafana was announced on 22 December 2026 and reached the feed on 31 December. Use the developers' own feeds where there are any.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Grafana, Elasticsearch, Solr, Kubernetes, nginx and Varnish are read from their developers' feeds
- [x] #2 Their items have a severity wherever the feed gives one
- [x] #3 A later copy of the same CVE does not show up as a new item or send another alert
- [x] #4 Bitnami is only used where it has CVEs that no other source has
- [x] #5 The feeds are checked against the live services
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
Median time from the developer's announcement to the copy, for CVEs since July 2026: Grafana 13 days, Solr 17 and Elasticsearch 8 (Bitnami); Kubernetes 42 (the earliest of OSV's copies). Grafana's feed also had 16 CVEs that OSV did not, and Kubernetes' had 6 (GitHub's database was not compared). Elastic's had CVE-2026-114938 (Java4Shell, remote code execution), which Bitnami never listed and the published feed did not have.

The RSS source now also reads JSON Feed, CVSS vectors, labelled severities and Grafana's field for the CVE. A feed can be limited to titles with some text in them, read for several pages, and given a page to link to. Kubernetes is read as JSON because its RSS has no ratings. Elastic's feed is read for four pages because it once published 24 advisories in two hours, and a page has 25.

Apache, MariaDB, nginx, PHP, PostgreSQL and Solr no longer use Bitnami. What only it had for them was in MariaDB's connector for Node.js, apart from one PostgreSQL CVE from February and one that nginx names in its release news. It stays for Elasticsearch, Grafana, MongoDB, Node.js and Redis, where it had a few others.

Not changed: Apache and OpenSSH have no feed, and Ubuntu lists their CVEs within days. ClamAV, MongoDB and PostgreSQL have one, but their CVEs already arrive within about a day. Jenkins and GitLab have one too, and were not compared.
<!-- SECTION:FINAL_SUMMARY:END -->
