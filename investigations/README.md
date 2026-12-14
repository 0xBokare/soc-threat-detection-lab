[Project index](../README.md#investigations) · [SSH walkthrough](../demo/README.md) · [Dashboard queries](../threat-hunting/wazuh-dashboard-queries.md) · [Test results](../validation/detection-test-matrix.md)

# Investigation register

Open a case to review the investigation. Each JSON link opens one saved Wazuh alert. The level records the rule priority. All five cases were authorized lab exercises.

| Investigation | Source | Wazuh rule | Level | Evidence |
|---|---|---|---|---|
| [001 · ICMP traffic](01-network-icmp-detection/README.md) | Suricata EVE | 100005 | 5 | [JSON](01-network-icmp-detection/logs/alert.json) · [Screenshots](01-network-icmp-detection/evidence/) |
| [002 · SSH failures](02-ssh-authentication-failures/README.md) | SSH journal | 5760 | 5 | [JSON](02-ssh-authentication-failures/logs/alert.json) · [Screenshots](02-ssh-authentication-failures/evidence/) |
| [003 · PowerShell execution](03-powershell-execution/README.md) | Sysmon Event 1 | 92027 | 4 | [JSON](03-powershell-execution/logs/alert.json) · [Screenshots](03-powershell-execution/evidence/) |
| [004 · File integrity](04-file-integrity-monitoring/README.md) | Syscheck | 554 | 5 | [JSON](04-file-integrity-monitoring/logs/alert.json) · [Screenshots](04-file-integrity-monitoring/evidence/) |
| [005 · Custom SSH rule](05-custom-detection/README.md) | SSH auth.log | 100200 | 10 | [JSON](05-custom-detection/logs/alert.json) · [Screenshots](05-custom-detection/evidence/) |

## L1 tickets

[SOC-001](../incident-tickets/SOC-001.md) · [SOC-002](../incident-tickets/SOC-002.md) · [SOC-003](../incident-tickets/SOC-003.md) · [SOC-004](../incident-tickets/SOC-004.md) · [SOC-005](../incident-tickets/SOC-005.md)

The tickets record retrospective triage decisions. P3 means review the context and P4 means routine verification. These local priorities describe review order, with no implied service-level agreement. Detection time comes from the alert timestamp. No analyst assignment, handling duration or completed containment is inferred.

## Reading the evidence

- **Time zones.** The captured dashboard used India Standard Time (UTC+05:30). Case timelines use UTC unless marked otherwise.
- **Case numbers.** The SSH and PowerShell cases changed order after testing. The PowerShell marker retains the original scenario number 2.
- **Alert counts.** Each JSON file contains a single reformatted document from the lab notes. The full set of source records is unavailable. In case 005 the source of the second alert remains unverified.

[MITRE ATT&CK mapping](../reports/mitre-attack-mapping.md) · [Evidence manifest](../validation/evidence-manifest.csv) · [Technical report](../reports/technical-report.md)
