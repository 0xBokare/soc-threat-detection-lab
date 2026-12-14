[Project index](../README.md#analyst-resources)

# Wazuh dashboard queries

Use Dashboard Query Language (DQL) in the `wazuh-alerts-*` data view. The first query in each case establishes the search scope. The second narrows it using fields from the saved alert. If a field is unavailable in DQL, use the data view’s field filters. The timestamps below are in UTC. All queries here are **proposed · NOT RUN** for this review. Historical screenshots show earlier searches. Field names were checked against each case’s `_source`. Index mappings, permissions and retention can affect results. Remove inherited filters before starting.

## 1. ICMP network detection

**Objective** — Separate expected echo checks from unusual traffic. [Investigation 001](../investigations/01-network-icmp-detection/README.md)

**Hypothesis** — A sender reaching many unexpected destinations would merit review even if the same Wazuh rule also covers unrelated signatures.

| Review item | Analyst guidance |
|---|---|
| Telemetry | Suricata EVE alerts |
| Expected fields | `data.alert.signature_id`, `data.src_ip`, `data.dest_ip`, `data.in_iface`, `data.icmp_type`, `data.flow_id` |
| Pivots | Group by sender and distinct destination over equal intervals. Compare the interface and flow start against monitoring schedules. |
| Routine | Known pair and a scheduled check |
| Suspicious | New destinations or sustained volume with service impact |
| Limits and escalation | No continuous PCAP or proof of visibility across the subnet. Escalate unexplained breadth or disruption. |

Anchor at **2026-12-12T03:45:17.696Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
rule.id:100005
```

```text
rule.id:"100005" AND data.alert.signature_id:"1000001" AND data.src_ip:"10.39.148.140"
```

Remove the Windows agent filter. The [original 24-hour search](../investigations/01-network-icmp-detection/evidence/04-icmp-results.png) returned 42 documents, including stream alerts. Use the signature ID and sender to isolate Windows echo requests. A ten-minute search may return fewer records.

[Reference record](../investigations/01-network-icmp-detection/logs/alert.json)

## 2. SSH authentication failures

**Objective** — Check for access after rejection. [Investigation 002](../investigations/02-ssh-authentication-failures/README.md)

**Hypothesis** — An accepted session for the same account after repeated distinct failures may signal unexpected access.

| Review item | Analyst guidance |
|---|---|
| Telemetry | SSH daemon messages, journal, Wazuh and session records |
| Expected fields | `agent.id`, `data.srcip`, `data.srcport`, `data.dstuser`, `full_log`, `location` |
| Pivots | Remove the failure ID filter for the third query. Sort by source time. Review accepted sessions, account ownership and client leases. |
| Routine | An approved user corrects a typing error |
| Suspicious | Unexplained accepted session or distinct attempts across multiple accounts |
| Limits and escalation | Only one failure document is saved here. Successful sessions may be absent from the index. Escalate unexpected access to the identity owner. |

Anchor at **2026-12-12T04:31:55.650Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
rule.id:"5760"
```

```text
agent.id:"000" AND rule.id:"5760" AND data.srcip:"10.39.148.10"
```

Clear the Windows agent filter. The [original six-result view](../investigations/02-ssh-authentication-failures/evidence/06-six-results.png) used `manager.name:"ubantu"`, rule `5760` and a seven-day window. The second query narrows the search to the local agent and client address. Compare the message, account, original time, PID and port before counting distinct attempts.

```text
agent.id:"000" AND data.srcip:"10.39.148.10" AND data.dstuser:"ubantu"
```

[Reference record](../investigations/02-ssh-authentication-failures/logs/alert.json)

## 3. PowerShell execution

**Objective** — Explain an elevated process chain. [Investigation 003](../investigations/03-powershell-execution/README.md)

**Hypothesis** — An unexpected parent for a PowerShell child may reveal execution outside approved administration.

| Review item | Analyst guidance |
|---|---|
| Telemetry | Sysmon process creation through EventChannel |
| Expected fields | `data.win.system.eventID`, `data.win.eventdata.image`, `data.win.eventdata.parentImage`, `data.win.eventdata.processGuid`, `data.win.eventdata.parentProcessGuid`, `data.win.eventdata.commandLine` |
| Pivots | Use the third query to seek children of the recorded process. Match parent GUID, account, command and endpoint before considering a relationship. |
| Routine | Known operator and Write-Output marker |
| Suspicious | Unapproved Office parent or unexplained elevated descendants |
| Limits and escalation | A command line cannot establish later effects. Additional event types may be filtered. Escalate unexplained lineage with corroborating activity. |

Anchor at **2026-12-12T03:58:54.428Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
data.win.system.eventID:1
```

```text
agent.id:"004" AND data.win.system.eventID:"1" AND rule.id:"92027"
```

Search `data.win.system.eventID:1` under 004. Select rule 92027 by its marker and event time. The earlier higher-level event has a different timestamp. Distinguish the Sysmon provider PID from the child PID. Prefer GUIDs for joins across process and network records.

```text
agent.id:"004" AND data.win.eventdata.parentProcessGuid:"{05dc264b-c67b-6b1c-1202-000000001300}"
```

[Reference record](../investigations/03-powershell-execution/logs/alert.json)

## 4. File integrity monitoring

**Objective** — Check the lifecycle of a monitored file. [Investigation 004](../investigations/04-file-integrity-monitoring/README.md)

**Hypothesis** — An addition followed by an unapproved change could indicate drift from a known baseline.

| Review item | Analyst guidance |
|---|---|
| Telemetry | Syscheck events and independent change records |
| Expected fields | `syscheck.path`, `syscheck.event`, `syscheck.mode`, `syscheck.sha256_after`, `syscheck.uname_after` |
| Pivots | Search without the addition rule. Order actions by time and compare hashes, package logs and change approvals. A deletion may lack after-fields. |
| Routine | An authorized marker or expected package change |
| Suspicious | A policy file changes outside its approved window |
| Limits and escalation | The retained marker cannot identify a writer. Escalate unexplained changes to policy files or conflicting digests. |

Anchor at **2026-12-13T04:50:32.285Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
rule.id:554
```

```text
agent.id:"000" AND rule.id:"554" AND syscheck.path:"/etc/soc-fim-new-test.txt"
```

Search for the full path under 000 and locate rule 554 among neighboring sudo records. Open the document to confirm the action. Preserve the exact path, mode and digest. Recalculate the expected bytes before attributing a changed hash to an attacker.

```text
agent.id:"000" AND syscheck.path:"/etc/soc-fim-new-test.txt"
```

[Reference record](../investigations/04-file-integrity-monitoring/logs/alert.json)

## 5. Custom SSH detection

**Objective** — Reconcile the paired policy alerts. [Investigation 005](../investigations/05-custom-detection/README.md)

**Hypothesis** — Two input routes might report one denial, or separate messages might have reached the same rule.

| Review item | Analyst guidance |
|---|---|
| Telemetry | SSH journal, auth.log and both indexed messages |
| Expected fields | `data.srcip`, `data.srcport`, `data.dstuser`, `predecoder.timestamp`, `full_log`, `location`, `rule.id` |
| Pivots | Export the pair before applying the narrow port pivot. Compare the normalized host, PID, outcome and original message from both collection routes. |
| Routine | One approved denial with matching source evidence |
| Suspicious | Distinct unauthorized sessions or conflicting outcomes |
| Limits and escalation | The second full record is missing. Route unresolved overlap to the collection owner. Escalate independently suspicious access to L2. |

Anchor at **2026-12-14T03:27:24.776Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
rule.id:"100200"
```

```text
rule.id:"100200" AND data.srcip:"10.39.148.10"
```

Select manager 000, search for rule 100200 and compare the two hits to the terminal timestamps. Expand the earlier result. Validate a parent rule against the live decoder path. Never infer a threshold simply from level 10 or two nearby timestamps.

```text
agent.id:"000" AND data.srcip:"10.39.148.10" AND data.srcport:"57034"
```

[Reference record](../investigations/05-custom-detection/logs/alert.json)
