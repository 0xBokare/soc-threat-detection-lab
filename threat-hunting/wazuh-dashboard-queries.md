[Project index](../README.md#analyst-resources)

# Wazuh dashboard queries

Use Dashboard Query Language (DQL) in the `wazuh-alerts-*` data view. The first query in each case establishes the search scope. The second narrows it using fields from the saved alert. If a field is unavailable in DQL, use the data view’s field filters. The timestamps below are in UTC.

## 1. ICMP network detection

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

Anchor at **2026-12-12T04:31:55.650Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
rule.id:"5760"
```

```text
agent.id:"000" AND rule.id:"5760" AND data.srcip:"10.39.148.10"
```

Clear the Windows agent filter. The [original six-result view](../investigations/02-ssh-authentication-failures/evidence/06-six-results.png) used `manager.name:"ubantu"`, rule `5760` and a seven-day window. The second query narrows the search to the local agent and client address. Compare the message, account, original time, PID and port before counting distinct attempts.

[Reference record](../investigations/02-ssh-authentication-failures/logs/alert.json)

## 3. PowerShell execution

Anchor at **2026-12-12T03:58:54.428Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
data.win.system.eventID:1
```

```text
agent.id:"004" AND data.win.system.eventID:"1" AND rule.id:"92027"
```

Search `data.win.system.eventID:1` under 004. Select rule 92027 by its marker and event time. The earlier higher-level event has a different timestamp. Distinguish the Sysmon provider PID from the child PID. Prefer GUIDs for joins across process and network records.

[Reference record](../investigations/03-powershell-execution/logs/alert.json)

## 4. File integrity monitoring

Anchor at **2026-12-13T04:50:32.285Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
rule.id:554
```

```text
agent.id:"000" AND rule.id:"554" AND syscheck.path:"/etc/soc-fim-new-test.txt"
```

Search for the full path under 000 and locate rule 554 among neighboring sudo records. Open the document to confirm the action. Preserve the exact path, mode and digest. Recalculate the expected bytes before attributing a changed hash to an attacker.

[Reference record](../investigations/04-file-integrity-monitoring/logs/alert.json)

## 5. Custom SSH detection

Anchor at **2026-12-14T03:27:24.776Z**. Begin with a five-minute window either side. Expand to the captured range when comparing totals.

```text
rule.id:"100200"
```

```text
rule.id:"100200" AND data.srcip:"10.39.148.10"
```

Select manager 000, search for rule 100200 and compare the two hits to the terminal timestamps. Expand the earlier result. Validate a parent rule against the live decoder path. Never infer a threshold simply from level 10 or two nearby timestamps.

[Reference record](../investigations/05-custom-detection/logs/alert.json)
