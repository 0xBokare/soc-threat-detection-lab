[Lab guide](../README.md#lab-guide) · [Previous](12-detection-engineering.md) · [Next](14-troubleshooting.md)

# 13 · Dashboard configuration

## Reproduce a search

1. Sign in to the trusted dashboard and open Threat Hunting → Events. Use Discover with `wazuh-alerts-*` when you need the full indexed document. Check for pinned filters before selecting a host.
2. Use an absolute date. For December 12 the ICMP sample occurs at 09:15:17 IST, PowerShell at 09:28:54 IST and SSH at 10:01:55 IST. For a fresh test, record the new event time and time zone.
3. Start with all agents. Select 004 for Windows EventChannel and 000 for locally collected network, authentication and file events. A Windows sender does not imply a Windows reporter.
4. Show timestamp, agent.name, rule.id, rule.level, rule.description and location. Expand one row and compare its document ID with the archived JSON. Add source-specific columns from the [query guide](../threat-hunting/wazuh-dashboard-queries.md).
5. Save reusable filters separately from the time window and verify the saved view after reopening. Record the display time zone, scope and data view beside each export.

## Suggested dashboard layout

These panels describe a reproducible design. The archive contains Threat Hunting and Discover captures, with no saved dashboard export.

| View | Metric | Breakdown | Interpretation |
|---|---|---|---|
| Sensor | Documents per minute | Signature ID and sender | Restrict to SID 1000001 for the ping |
| Identity | Failure rows per source | Account and location | Review duplicates before reporting attempts |
| Processes | Count of Event 1 matches | Parent image and agent | Expand individual command lines privately |
| Integrity | File events | Action, mode and path | Keep sudo messages outside the FIM total |

![Successful SSH query after removing the Windows scope](../investigations/02-ssh-authentication-failures/evidence/06-six-results.png)

If the local manager contains a matching alert but this search is empty, use the [index cross-check](14-troubleshooting.md#read-only-index-cross-check).

---

[Lab guide](../README.md#lab-guide) · [Previous](12-detection-engineering.md) · [Next](14-troubleshooting.md)
