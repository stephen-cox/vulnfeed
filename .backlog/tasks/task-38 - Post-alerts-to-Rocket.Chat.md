---
id: TASK-38
title: Post alerts to Rocket.Chat
status: Done
assignee: []
created_date: '2026-12-31T08:57:48Z'
updated_date: '2026-12-31T08:57:48Z'
labels:
  - feature
  - feed
milestone: m-1
dependencies:
  - TASK-37
priority: medium
ordinal: 38000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The team uses Rocket.Chat. Its webhooks accept the Slack format, but show Slack's escapes as they are, and a title containing @all either pings everyone or gets the message refused. The json format posts a blank message.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 format: rocketchat posts a headline with the severity and project, and the advisory's summary and link
- [x] #2 Text from an advisory cannot ping anyone, add links or be formatted
- [x] #3 A desktop notification says what the message is about
- [x] #4 A webhook URL that redirects is reported as a failure
- [x] #5 Alerts are on in config.yaml for critical and exploited advisories, and a missing secret does not fail the run
- [x] #6 README has the Rocket.Chat steps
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
Added the `rocketchat` format, and turned alerts on in `config.yaml`.

Decisions:

- The summary goes in an attachment with `mrkdwn_in: []`. Rocket.Chat never treats attachment text as a mention, and the empty list turns off markup.
- There is still a headline, because an attachment on its own gives an empty desktop notification.
- The link text is the advisory number. Rocket.Chat cuts long attachment titles short.
- Redirects are refused for every webhook. Following one turns the POST into a GET, which Rocket.Chat answers with a success while posting nothing.

Checked with the real script against Rocket.Chat 9.1 and 7.10 servers: critical, exploited and unrated advisories were posted once each, a high one was not, and a second run sent nothing. Ten deliberate faults were tried and the tests catch all of them. The mobile app was not tested.
<!-- SECTION:FINAL_SUMMARY:END -->
