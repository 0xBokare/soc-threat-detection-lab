[Project index](../README.md#analyst-resources)

# Detection catalog

| ID | Stage | What the record supports | Tuning consideration |
|---|---|---|---|
| 1000001 | Suricata | Type 8 request toward HOME_NET | Separate monitoring systems from unusual fan-out. |
| 100005 · L5 | Wazuh JSON | Echo and stream signatures shared this ID. Exact conditions unavailable. | Filter on data.alert.signature_id. |
| 5760 · L5 | SSH | Password rejection from journald | Compare possible overlaps by session and message. |
| 92027 · L4 | Sysmon | PowerShell child of PowerShell | Examine parent GUID, user and command. |
| 100503 · L10 | Secondary observation | Earlier PowerShell row only. Original logic unknown. | Do not attribute this event to the later marker. |
| 554 · L5 | Syscheck | New file after real-time change | Review intended changes and object sensitivity. |
| 100200 · L10 | Local SSH child | Parent 5716 and decoded source 10.39.148.10 | Confirm lease ownership and avoid counting duplicate paths. |

[Evidence by case](../investigations/README.md) · [Deployment notes](README.md)

A level describes rule priority. An alert with level 10 on the designated test source can still be closed as authorized activity. Parent 5716 was specified in XML. The separate 5760 document does not prove the parent chain for every failure.

## Historical source rules

- [SID 1000001 rev 1](suricata/local.rules) alerts on ICMP type 8 from any source toward configured HOME_NET, including internal traffic. It has no code, repetition or distinct-destination check. The saved packet had code 0. Replies use type 0. A keepalive or diagnostic ping can match. Narrow by verified sender, destination and time. Sensor severity 3 is observed in the export. The signature specifies no explicit priority. No ATT&CK finding. Offline controls I1–I4 cover direction scope, type and code.
- [Wazuh 100200](wazuh/local_rules.xml) requires parent 5716 on the same event and decoded `srcip` equal to `10.39.148.10`. L10 highlights a designated test address. A typo, shared gateway or lease change can make the label misleading. It has no account, frequency or success condition. Treat T1110 as a review prompt. S1–S3 cover source and parent selection.

Both have historical positive evidence. Fresh native tests and independent end-to-end controls are **NOT RUN**. See [manual replay](../validation/manual-lab.md) and [merge and rollback](../configurations/examples/README.md).

## Experimental additions

[Seven candidates and their controls](experimental/README.md) cover SSH repetition and later success (100210–100211), an Office parent with a PowerShell child (100212), file addition, modification and deletion (100213–100215) and ICMP volume (1000002). Keep these outside the archived ruleset. The original XML for 100005 and 100503 remains **EVIDENCE UNAVAILABLE**.
