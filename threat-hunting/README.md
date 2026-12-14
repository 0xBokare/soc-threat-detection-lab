[Project index](../README.md#analyst-resources)

# Threat hunting

The [five proposed hunts](wazuh-dashboard-queries.md) link each hypothesis to a saved record and a decision. Query execution is **NOT RUN**. Begin with a hypothesis and an absolute time range. Compare the source, manager alert and search result before expanding scope. Keep working notes on the query, host, time zone, input location, unique identities and remaining uncertainty.

| Question | First pivot | Next evidence |
|---|---|---|
| Did the Windows guest generate the packet? | EVE sender and sensor interface | Console time and destination |
| Did someone log in after the failures? | SSH process, account and client address | Accepted messages and session records |
| Was the high-integrity child expected? | Parent GUID and command | Operator confirmation and child activity |
| Was the new file approved? | Exact path and digest | Ticket, package transaction and audit record |
| Could both alerts describe the same denial? | Source port, PID and event time | Original messages from both inputs |

[Query library](wazuh-dashboard-queries.md) · [Case studies](../investigations/README.md)
