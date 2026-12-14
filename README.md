# SOC Threat Detection Lab

[![Validate portfolio](https://github.com/0xBokare/soc-threat-detection-lab/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/0xBokare/soc-threat-detection-lab/actions/workflows/validate.yml)
![Wazuh 4.14.11](https://img.shields.io/badge/Wazuh-4.14.11-1769AA) ![Suricata 8.0.6](https://img.shields.io/badge/Suricata-8.0.6-B84A16) ![Sysmon Event 1](https://img.shields.io/badge/Sysmon-Event%201-31546A)

I built a SOC lab to trace alerts from the original event to an L1 triage decision. In five authorized exercises, I correlated network, authentication, process and file activity, checked the evidence and documented when to escalate.

**[Start with the SSH walkthrough](demo/README.md)** · [Five cases](#investigations) · [L1 tickets](investigations/README.md#l1-tickets) · [Executive summary](reports/executive-summary.md) · [Technical report](reports/technical-report.md) · [Printable report](reports/technical-report.md#build-the-current-report)

**5 saved alerts** · **52 screenshots** · **2 preserved custom rules** · **1 enrolled endpoint** · December 6–14, 2026

## Architecture

![Sysmon, Suricata, SSH and file events flow through Wazuh on Ubuntu to the analyst on Kali.](architecture/soc-architecture.png)

| Recorded system | Lab address | Role |
|---|---|---|
| Kali Linux | `10.39.148.10` | Physical VirtualBox host, analyst workstation and SSH client |
| Ubuntu Server 26.10 | `10.39.148.1` | Manager `000`, indexer, dashboard, Filebeat and Suricata |
| Windows 10 Home | `10.39.148.140` | Enrolled agent `004` and Sysmon |

The original guests used bridged networking. For a new build, use [isolated, maintained guests](configurations/examples/README.md). [Inventory and versions](docs/01-project-overview.md#lab-inventory) · [Topology](architecture/network-topology.png) · [Triage workflow](architecture/detection-workflow.png)

## Investigations

| Investigation | Finding | Evidence |
|---|---|---|
| [001 · ICMP traffic](investigations/01-network-icmp-detection/README.md) | SID 1000001 identified an echo request. The wider search also returned unrelated stream alerts. | [Ticket](incident-tickets/SOC-001.md) · [JSON](investigations/01-network-icmp-detection/logs/alert.json) · [Screen](investigations/01-network-icmp-detection/evidence/05-sid-1000001.png) |
| [002 · SSH failures](investigations/02-ssh-authentication-failures/README.md) | Clearing a Windows filter revealed six Ubuntu documents. One export matches a journal entry. | [Ticket](incident-tickets/SOC-002.md) · [JSON](investigations/02-ssh-authentication-failures/logs/alert.json) · [Screen](investigations/02-ssh-authentication-failures/evidence/06-six-results.png) |
| [003 · PowerShell](investigations/03-powershell-execution/README.md) | Sysmon linked parent PID 7380 to child 7396 and a benign test marker. | [Ticket](incident-tickets/SOC-003.md) · [JSON](investigations/03-powershell-execution/logs/alert.json) · [Screen](investigations/03-powershell-execution/evidence/03-event-1.png) |
| [004 · File integrity](investigations/04-file-integrity-monitoring/README.md) | The SHA-256 of a 47-byte marker matched the recorded addition under `/etc`. | [Ticket](incident-tickets/SOC-004.md) · [JSON](investigations/04-file-integrity-monitoring/logs/alert.json) · [Screen](investigations/04-file-integrity-monitoring/evidence/09-file-details.png) |
| [005 · Custom SSH rule](investigations/05-custom-detection/README.md) | Two level-10 alerts appeared 80 ms apart. The second source remains unverified. | [Ticket](incident-tickets/SOC-005.md) · [JSON](investigations/05-custom-detection/logs/alert.json) · [Screen](investigations/05-custom-detection/evidence/02-paired-alerts.png) |

**Analyst skills** · DQL filtering, UTC timeline reconstruction, process lineage, SHA-256 verification, rule review and escalation decisions.

[<img src="investigations/01-network-icmp-detection/evidence/03-hunting-baseline.png" alt="Wazuh Threat Hunting overview with the Ubuntu manager filter" width="560">](investigations/01-network-icmp-detection/evidence/03-hunting-baseline.png)

*Wazuh Threat Hunting before the ICMP review. The dashboard totals cover the selected time window across the lab.*

## Detection engineering

One reporting-host filter hid Ubuntu SSH events. Clearing it restored visibility. Counting distinct attempts still requires the original messages. For the network case, filtering on the Suricata SID separated echo requests from other alerts under Wazuh 100005.

- [Historical rules](rules/README.md) — Wazuh 100200 checks a specific source on one failure. Suricata 1000001 checks ICMP type 8 toward HOME_NET.
- [Seven experimental rules](rules/experimental/README.md) — SSH correlation, Office-to-PowerShell execution, sensitive file changes and ICMP volume. Native testing remains open.
- [MITRE ATT&CK](reports/mitre-attack-mapping.md) — T1059.001 describes the interpreter. T1110 and T1110.001 provide SSH context. The ping and marker file remain unmapped.

## Validation

| Check | Result |
|---|---|
| Five historical positive cases and 57 published evidence hashes | PASS |
| 43 synthetic expectations, 18 regression checks and 26 detected mutations | PASS |
| Fresh native engine and live delivery tests | NOT RUN |
| Original 100005 and 100503 XML, Sysmon policy and complete SSH exports | EVIDENCE UNAVAILABLE |

```sh
python3 -IB validation/check_evidence.py
node validation/run-fixtures.mjs
```

[Test matrix](validation/detection-test-matrix.md) · [Open gaps](validation/detection-gaps.md) · [Manual lab checks](validation/manual-lab.md) · [Setup screenshots](screenshots/README.md) · [Manifest](validation/evidence-manifest.csv) · [CI runs](https://github.com/0xBokare/soc-threat-detection-lab/actions/workflows/validate.yml)

## Lab guide

| Stage | Chapters |
|---|---|
| Plan | [01 Overview](docs/01-project-overview.md) · [02 Requirements](docs/02-lab-requirements.md) |
| Build the lab | [03 Virtual machines](docs/03-virtual-machine-setup.md) · [04 Networking](docs/04-network-configuration.md) · [05 Ubuntu](docs/05-ubuntu-installation.md) · [06 Windows](docs/06-windows-installation.md) |
| Install monitoring | [07 Wazuh](docs/07-wazuh-installation.md) · [08 Agent enrollment](docs/08-wazuh-agent-configuration.md) · [09 Suricata](docs/09-suricata-installation.md) · [10 Sysmon](docs/10-sysmon-installation.md) |
| Verify detections | [11 Log sources](docs/11-log-source-integration.md) · [12 Detection rules](docs/12-detection-engineering.md) · [13 Dashboard](docs/13-dashboard-configuration.md) |
| Review the build | [14 Troubleshooting](docs/14-troubleshooting.md) · [15 Limitations and improvements](docs/15-limitations-and-improvements.md) |

## Analyst resources

| Task | Resources |
|---|---|
| Detection rules | [Rule catalog](rules/detection-catalog.md) · [Wazuh XML](rules/wazuh/local_rules.xml) · [Suricata rule](rules/suricata/local.rules) · [Rule notes](rules/README.md) |
| Threat hunting | [Hunting questions](threat-hunting/README.md) · [Dashboard queries by case](threat-hunting/wazuh-dashboard-queries.md) |
| Response playbooks | [SSH](playbooks/ssh-brute-force-response.md) · [Network activity](playbooks/suspicious-network-activity.md) · [PowerShell](playbooks/suspicious-powershell-response.md) · [File changes](playbooks/unauthorized-file-modification.md) |
| Configuration | [Manager excerpt](configurations/wazuh/manager-ossec.conf) · [Suricata excerpt](configurations/suricata/suricata.yaml) · [Agent notes](configurations/wazuh/windows-agent-ossec.conf) · [Sysmon notes](configurations/sysmon/sysmon-config.xml) |

[Case register](investigations/README.md) · [Audit](reports/repository-audit.md) · [Security and redaction](SECURITY.md) · [Changelog](CHANGELOG.md) · [Archived PDF · manual update required](reports/final-project-report.pdf)

## Demo video

No video is published. The [illustrated walkthrough](demo/README.md) follows the missing SSH results from the dashboard to a verified journal record.

## Author and references

**Balaji Subhash Bokare** · [GitHub](https://github.com/0xBokare) · [LinkedIn](https://www.linkedin.com/in/0xBokare/) · [MIT License](LICENSE)

[Versioned detection references](rules/experimental/README.md#versioned-references) · [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [MITRE ATT&CK](https://attack.mitre.org/) · [Back to top](#soc-threat-detection-lab)
