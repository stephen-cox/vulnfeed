---
id: TASK-55
title: Start the feed workflow from a Cloudflare Worker
status: Done
assignee: []
created_date: '2027-01-02T09:29:18Z'
updated_date: '2027-01-02T09:29:18Z'
labels:
  - feature
  - ci
milestone: m-1
dependencies:
  - TASK-53
priority: medium
ordinal: 55000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
GitHub starts very few of the scheduled runs: 3 of 16 on the two-hour schedule, none of 6 on the hourly one, and 1 of the first 46 at four an hour. Runs that are asked for start within seconds. The README explains how to ask from your own server, which not everyone has.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A Cloudflare Worker asks for a run every hour, after the CVE list's hourly file appears
- [x] #2 A request that GitHub refuses shows as a failed run, with GitHub's reason
- [x] #3 The Worker cannot be deployed without a token, and the token is not in the repository
- [x] #4 The README explains the setup, including for forks, and how to replace the token
- [x] #5 GitHub's own schedule stays as a fallback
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
The Worker is in `worker/`, and its schedule is 47 minutes past the hour. It has no dependencies and no public address. Its tests use Node's own test runner, in the checks job. A Python test ties its schedule and the workflow's file name to the real ones.

Checked by running it in Cloudflare's runtime with a stand-in for GitHub that answered 204, 200 and 401, and with a dry run of the deployment.

Not done: deploying it, which needs a Cloudflare account and a GitHub token. So the refusal to deploy without a token is known from Wrangler's code and has not been seen.
<!-- SECTION:FINAL_SUMMARY:END -->
