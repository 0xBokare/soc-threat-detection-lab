# Investigation register

Each case follows the same 20-section review. The case number follows the portfolio order. The original scenarios were numbered 1, 3, 2, 4 and 5 respectively. The PowerShell test marker retains its original number.

| Case | Telemetry | Rule | Level | ATT&CK context |
|---|---|---|---|---|
| [001 · ICMP network detection](../investigations/01-network-icmp-detection/README.md) | Suricata EVE | 100005 | 5 | Unmapped · T1018 conditional |
| [002 · SSH authentication failures](../investigations/02-ssh-authentication-failures/README.md) | SSH journal | 5760 | 5 | T1110.001 · context |
| [003 · PowerShell execution](../investigations/03-powershell-execution/README.md) | Sysmon Event 1 | 92027 | 4 | T1059.001 · execution |
| [004 · File integrity monitoring](../investigations/04-file-integrity-monitoring/README.md) | Syscheck | 554 | 5 | Unmapped · file addition |
| [005 · Custom SSH detection](../investigations/05-custom-detection/README.md) | SSH auth.log | 100200 | 10 | T1110 · rule tag |

Read the alert in each logs directory alongside the case screenshots. Each JSON file is one reformatted indexed document from the lab notes. It is not a complete historical export. All browser times labeled IST are UTC+05:30. [Evidence manifest](../validation/evidence-manifest.csv) · [Technical report](../reports/technical-report.md)
