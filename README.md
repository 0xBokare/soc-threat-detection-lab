# SOC Threat Detection Lab

I built this security operations center (SOC) lab to investigate Windows and Linux activity. **Wazuh** brings together **Suricata** network alerts, **Sysmon** process events, SSH logs and file changes.

**Reports** · [Executive summary](reports/executive-summary.md) · [Technical report](reports/technical-report.md) · [Full report (PDF, 15 pages)](reports/final-project-report.pdf)

**Project index** · [Investigations](#investigations) · [Lab guide](#lab-guide) · [Analyst resources](#analyst-resources) · [Validation](#validation) · [Architecture](#architecture)

## Investigations

> **Start with SSH.** My [first search](investigations/02-ssh-authentication-failures/README.md) returned no results. A [later test](investigations/05-custom-detection/README.md) produced two alerts for one documented denial. Both cases show why I check the source logs before counting login attempts.

| Investigation | Finding and screenshot |
|---|---|
| [001 · ICMP traffic](investigations/01-network-icmp-detection/README.md) | [Suricata signature 1000001](investigations/01-network-icmp-detection/evidence/05-sid-1000001.png) matched a Windows ping to Ubuntu. |
| [002 · SSH failures](investigations/02-ssh-authentication-failures/README.md) | Removing a Windows agent filter revealed [six Ubuntu alerts](investigations/02-ssh-authentication-failures/evidence/06-six-results.png). |
| [003 · PowerShell](investigations/03-powershell-execution/README.md) | [Sysmon Event ID 1](investigations/03-powershell-execution/evidence/03-event-1.png) linked a PowerShell child process to the test marker. |
| [004 · File integrity](investigations/04-file-integrity-monitoring/README.md) | Wazuh detected a [new file in `/etc`](investigations/04-file-integrity-monitoring/evidence/09-file-details.png). Its SHA-256 hash matched the test content. |
| [005 · Custom SSH rule](investigations/05-custom-detection/README.md) | Rule 100200 raised [two level-10 alerts](investigations/05-custom-detection/evidence/02-paired-alerts.png) 80 ms apart for the designated source. |

[Rule IDs and JSON alerts](investigations/README.md) · [MITRE ATT&CK mapping](reports/mitre-attack-mapping.md)

## Lab guide

Kali Linux hosted two VirtualBox guests. Ubuntu ran Wazuh and Suricata. Windows ran Sysmon and the Wazuh agent. For a rebuild, start with chapter 02.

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

## Validation

**All five controlled tests produced the expected alerts.** The lab had one enrolled endpoint. I did not measure false positives or test the response playbooks.

- [Test results and supporting evidence](validation/detection-test-matrix.md) · [Open detection gaps](validation/detection-gaps.md)
- [Setup screenshots](screenshots/README.md) · [Evidence manifest (CSV)](validation/evidence-manifest.csv) · [Walkthrough outline](demo/README.md)

Run the [offline checker](validation/check_evidence.py) from the repository root with Python 3.9 or later to verify 57 evidence hashes, five saved alerts and the documentation links.

```sh
python3 validation/check_evidence.py
```

## Architecture

[Network topology](architecture/network-topology.png) · [Detection workflow](architecture/detection-workflow.png) · [Software versions and host details](docs/01-project-overview.md#lab-inventory)

![Windows Sysmon, Suricata, SSH and file events flow through Wazuh on Ubuntu to the analyst on Kali.](architecture/soc-architecture.png)

---

**Balaji Subhash Bokare** · [GitHub](https://github.com/0xBokare) · [LinkedIn](https://www.linkedin.com/in/0xBokare/) · [MIT license](LICENSE) · [Back to top](#soc-threat-detection-lab)
