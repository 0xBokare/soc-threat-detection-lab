# SOC Home Lab — Threat Detection & Incident Investigation

**Wazuh SIEM · Suricata IDS · Sysmon · Windows · Linux · MITRE ATT&CK**

[Executive summary](reports/executive-summary.md) · [PDF report](reports/final-project-report.pdf) · [Investigation register](investigations/README.md) · [Validation matrix](validation/detection-test-matrix.md)

## Project overview

I built a SOC home lab to follow an event from its source to a decision an analyst can defend. The most useful case started with an empty dashboard. Removing a Windows filter revealed six Ubuntu SSH alerts. A later test produced two alerts from one documented denial.

**Start here** · [Investigate the missing SSH results](investigations/02-ssh-authentication-failures/README.md) → [Review the custom rule](investigations/05-custom-detection/README.md)

## Project objectives

- Correlate endpoint, network, authentication and file evidence with Wazuh alerts.
- Verify rule selection, identify duplicate collection and separate authorized tests from activity requiring escalation.
- Document the investigation, evidence limits and a response plan for each activity type.

## SOC architecture

![From four telemetry sources to the analyst](architecture/soc-architecture.png)

[Network layout](architecture/network-topology.png) · [Detection workflow](architecture/detection-workflow.png)

## Technology stack

| Component | Recorded version or role |
|---|---|
| Wazuh | 4.14.11 · manager, indexer, dashboard and Windows agent |
| Suricata | 8.0.6 in lab notes · EVE JSON on enp0s3 |
| Sysmon | Event ID 1 · the installer reports supported schema 4.91, binary version unrecorded |
| VirtualBox and Kali Linux | Virtualization, administration and analysis · versions unrecorded |

## Lab environment

| Host | Address | Recorded resources |
|---|---|---|
| Kali physical host | 10.39.148.10 | CPU and RAM unrecorded |
| Ubuntu 26.10 · agent 000 | 10.39.148.1 | Initial profile 2 GB RAM, 25 GB VDI, CPU unrecorded |
| Windows 10 Home · agent 004 | 10.39.148.140 | 1 core, 2 GB RAM, Lab-1 |

Both guests used bridged networking on 10.39.148.0/24. See [rebuild requirements](docs/02-lab-requirements.md) before reusing the lab settings.

## Implementation phases

| Date in December 2026 | Milestone |
|---|---|
| 6 | [Virtual machines](docs/03-virtual-machine-setup.md) and [connectivity](docs/04-network-configuration.md) |
| 9 | [Wazuh deployment](docs/07-wazuh-installation.md), [agent enrollment](docs/08-wazuh-agent-configuration.md) and [network sensor](docs/09-suricata-installation.md) |
| 10–11 | [Sysmon deployment](docs/10-sysmon-installation.md) and [collection checks](docs/11-log-source-integration.md) |
| 12–14 | Five investigations and a source-specific detection |

## Detection scenarios

| Case | Telemetry | Rule | Level | ATT&CK context |
|---|---|---|---|---|
| [001 · ICMP network detection](investigations/01-network-icmp-detection/README.md) | Suricata EVE | 100005 | 5 | Unmapped · T1018 conditional |
| [002 · SSH authentication failures](investigations/02-ssh-authentication-failures/README.md) | SSH journal | 5760 | 5 | T1110.001 · context |
| [003 · PowerShell execution](investigations/03-powershell-execution/README.md) | Sysmon Event 1 | 92027 | 4 | T1059.001 · execution |
| [004 · File integrity monitoring](investigations/04-file-integrity-monitoring/README.md) | Syscheck | 554 | 5 | Unmapped · file addition |
| [005 · Custom SSH detection](investigations/05-custom-detection/README.md) | SSH auth.log | 100200 | 10 | T1110 · rule tag |

## Detection engineering

I used [Suricata SID 1000001](rules/suricata/local.rules) for echo requests and [Wazuh rule 100200](rules/wazuh/local_rules.xml) to raise the priority of SSH failures from the designated Kali address. The built-in detections provided baseline SSH, process and file alerts. [Rule catalog](rules/detection-catalog.md) · [Test and rollback procedure](docs/12-detection-engineering.md)

## MITRE ATT&CK mapping

The PowerShell event demonstrates an execution mechanism. The SSH tags provide investigation context. The single-host ping and inert marker file do not establish discovery or persistence. [Mapping rationale](reports/mitre-attack-mapping.md)

## Project results

**Five recorded positive checks produced the expected behavior.** Each case includes a searchable alert, a timeline and a disposition. All five were authorized exercises. The tests do not measure a production detection rate.

## Challenges and solutions

The manager-local SSH events were hidden by an endpoint filter. The file search required the exact marker path and a real-time watch. The ICMP search required a signature filter because 100005 also returned stream events. [Nine troubleshooting records](docs/14-troubleshooting.md)

## Repository structure

[Build chapters](docs/01-project-overview.md) · [Configuration excerpts](configurations/) · [Rules](rules/README.md) · [Investigations](investigations/README.md) · [Queries](threat-hunting/wazuh-dashboard-queries.md) · [Response playbooks](playbooks/) · [Evidence](screenshots/README.md) · [Technical report](reports/technical-report.md)

## Demo video

[Walkthrough outline](demo/README.md) · Video pending.

## Limitations

One enrolled endpoint, limited source exports and no recorded negative controls. Some original configurations were unavailable. Response actions are recommendations. [Detection gaps](validation/detection-gaps.md)

## Author

**Balaji Subhash Bokare** · [GitHub](https://github.com/0xBokare) · [LinkedIn](https://www.linkedin.com/in/0xBokare/)

## License

[MIT](LICENSE) covers original project material. Third-party interfaces and marks belong to their respective owners.
