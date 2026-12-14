[Project index](../README.md#analyst-resources)

# Detection catalog

| ID | Stage | What the record supports | Tuning consideration |
|---|---|---|---|
| 1000001 | Suricata | Type 8 request toward HOME_NET | Separate monitoring systems from unusual fan-out. |
| 100005 · L5 | Wazuh JSON | Echo and stream signatures shared this ID. Exact conditions unavailable. | Filter on data.alert.signature_id. |
| 5760 · L5 | SSH | Password rejection from journald | Group duplicated inputs by session and message. |
| 92027 · L4 | Sysmon | PowerShell child of PowerShell | Examine parent GUID, user and command. |
| 100503 · L10 | Secondary observation | Earlier PowerShell row only. Original logic unknown. | Do not attribute this event to the later marker. |
| 554 · L5 | Syscheck | New file after real-time change | Review intended changes and object sensitivity. |
| 100200 · L10 | Local SSH child | Parent 5716 and decoded source 10.39.148.10 | Confirm lease ownership and avoid counting duplicate paths. |

[Evidence by case](../investigations/README.md) · [Deployment notes](README.md)

A level describes rule priority. An alert with level 10 on the designated test source can still be closed as authorized activity. Parent 5716 was specified in XML. The separate 5760 document does not prove the parent chain for every failure.
