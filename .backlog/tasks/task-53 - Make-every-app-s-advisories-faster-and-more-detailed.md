---
id: TASK-53
title: Make every app's advisories faster and more detailed
status: Done
assignee: []
created_date: '2027-01-01T14:00:00Z'
updated_date: '2027-01-01T14:00:00Z'
labels:
  - feature
  - feed
  - notifications
milestone: m-1
dependencies:
  - TASK-52
priority: high
ordinal: 53000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Go through the sources of every app. Each should report an advisory as soon as it is published, and with enough detail to decide whether it matters.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 CVEs are read from the CVE Program's own list, instead of waiting for copies of it
- [x] #2 Items and alerts give the score, affected versions and which releases of Ubuntu have a fix, if any source does
- [x] #3 What an item was published with does not disappear when a source stops listing it
- [x] #4 A change of sources does not announce anything that was already published
- [x] #5 The workflow is scheduled every hour, and the README says how to start it on time from elsewhere
- [x] #6 The sources are checked against the live services, and alerts in a real Rocket.Chat
- [x] #7 Every app that publishes advisories has a source for them, and for notice of critical releases if it gives any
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
**Speed.** The new `cve` source reads the CVE Program's list from its daily files on GitHub, which are replaced every hour. Over November and December 2026 it matched 559 CVEs, all with versions and a rating. Compared with the sources before it, GitLab gains 10 to 15 days, Moodle about 36, and Apache, MySQL, OpenSSH and PostgreSQL one or two. Bitnami, 15 days late, is no longer used. The developers' own feeds stay, because most are hours ahead of the list: 39 for Grafana and 19 for Node.js and nginx. ClamAV, Jenkins, MongoDB, PostgreSQL and WordPress now have theirs as well.

Only the last five days of the list are read, and older items are kept from the published feed. An item that came from elsewhere would have lost the versions it got from the list after those five days, so what was published fills in what no source says any more.

GitHub started 3 of the 14 runs that were due in the first day of the two-hourly schedule. It is now hourly, at 47 minutes past, when the list's file for the hour is there. The README says how to start the workflow from a server instead, which is the only way to be sure.

**Detail.** Items list the affected versions, and each release of Ubuntu or Debian with the version of the package that has the fix. CISA's entries take these from the advisory for the same CVE. For the Linux kernel, where there is none, they come from Ubuntu's record. Alerts have the score, date, versions, fixes and first lines of the advisory. An item's severity is the worst that the CVE's author gave, in words or as a score. Apache rated CVE-2026-119618 critical, and it was published as high.

**Coverage.** CiviCRM was only checked against CISA's list, so none of its advisories were in the feed. Those of 2026 are numbered up to 99, without the ones for extensions. It now has two sources: its advisories, and its release posts, because the first only lists ten and it has published 29 in a day. GitLab's own release feed is new as well. Its release notes were public 3 to 18 hours before the CVE list had the same CVEs, in the three releases measured. It also has the flaws in software that comes with GitLab, whose CVEs never mention it: three critical patch releases since November, for Git, Ruby and ExifTool, were in no other source. Postfix's announcements come from the archive of its mailing list. Its releases since June fix flaws that have no CVE, and that Ubuntu had not fixed by the end of the year. Jenkins gives notice of its advisories on a mailing list as well, and Icinga on its blog. Notice of a critical release is now rated critical instead of unknown.

Also added: Docker Compose, BuildKit, runc, Icinga Web 2 and Icinga DB Web, and Ubuntu's Docker, MariaDB, PHP, Redis and runc.

Leaving the feed: 16 items that only Bitnami had, none of them critical. The CVE list has every one of those published since November.

Not changed: Rocket.Chat publishes its advisories 30 days after a fix. Drupal is not read from the CVE list because its own feeds are faster.
<!-- SECTION:FINAL_SUMMARY:END -->
