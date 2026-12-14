[Lab guide](../README.md#lab-guide) · [Next](02-lab-requirements.md)

# 01 · Project overview

I built the lab on a physical Kali Linux workstation between December 6 and 14, 2026. I installed Windows first, then Ubuntu Server. The Windows agent connected to Wazuh on December 9. After verifying Sysmon and log collection on December 10–11, I investigated five controlled tests on December 12–14.

The chapters group the build by task. Screenshots and saved alerts document what ran in the lab. The rebuild instructions also cover choices that the original notes did not capture, including installation media, storage allocation and partitioning.

## Reading paths

[Follow an investigation](../demo/README.md) · [Review all five cases](../investigations/README.md) · [Read the executive summary](../reports/executive-summary.md)

| Chapter | Topic |
|---|---|
| 02 | [Lab requirements](02-lab-requirements.md) |
| 03 | [Virtual machine setup](03-virtual-machine-setup.md) |
| 04 | [Network configuration](04-network-configuration.md) |
| 05 | [Ubuntu installation](05-ubuntu-installation.md) |
| 06 | [Windows installation](06-windows-installation.md) |
| 07 | [Wazuh installation](07-wazuh-installation.md) |
| 08 | [Wazuh agent configuration](08-wazuh-agent-configuration.md) |
| 09 | [Suricata installation](09-suricata-installation.md) |
| 10 | [Sysmon installation](10-sysmon-installation.md) |
| 11 | [Log source integration](11-log-source-integration.md) |
| 12 | [Detection engineering](12-detection-engineering.md) |
| 13 | [Dashboard configuration](13-dashboard-configuration.md) |
| 14 | [Troubleshooting](14-troubleshooting.md) |
| 15 | [Limitations and improvements](15-limitations-and-improvements.md) |

## Lab inventory

Kali Linux ran on the physical workstation and connected to a mobile hotspot. VirtualBox bridged both guests to the host's Wi-Fi adapter. The addresses below describe the recorded lab. See the [network topology](../architecture/network-topology.png) and [resource recommendations](02-lab-requirements.md#resource-choices) before rebuilding.

| System | Lab address | Role and recorded resources |
|---|---|---|
| Kali Linux | 10.39.148.10 | VirtualBox host, analyst workstation and SSH client. CPU and memory were unrecorded. |
| Ubuntu 26.10 | 10.39.148.1 | Wazuh manager, indexer, dashboard and Suricata. Agent `000` reported local activity. The initial VM profile used 2 GB RAM and a 25 GB virtual disk. |
| Windows 10 Home | 10.39.148.140 | Sysmon and Wazuh agent `004` in group `Lab-1`. The inventory recorded one core and 2 GB RAM. |

The Wazuh stack and Windows agent ran **4.14.11**. The lab notes list **Suricata 8.0.6** on `enp0s3`. Sysmon reported support for schema **4.91**. The Sysmon, VirtualBox and Kali release numbers were unrecorded.

## Detection workflow

![Nine stages from test to reporting](../architecture/detection-workflow.png)

The five investigations document the first seven stages. Stage eight describes proposed response actions. Stage nine records the findings and open questions. The lab did not exercise containment.

## Design references

These portfolios informed presentation and organization. The events and configurations come from this lab.

- [SinishtajM/wazuh-soc-lab](https://github.com/SinishtajM/wazuh-soc-lab) · evidence management
- [ZouCherif/SOC-Threat-Detection-Lab](https://github.com/ZouCherif/SOC-Threat-Detection-Lab) · cross-source analysis
- [HarryKlrr/soc-detection-lab](https://github.com/HarryKlrr/soc-detection-lab) · case reports and playbooks
- [iamahmedsalam/home-soc-lab](https://github.com/iamahmedsalam/home-soc-lab) · coverage reporting
- [haden-pereira/Wazuh-SOC-Analyst-Home-Lab](https://github.com/haden-pereira/Wazuh-SOC-Analyst-Home-Lab) · numbered setup chapters
- [MetaMaaz/siem-detection-lab](https://github.com/MetaMaaz/siem-detection-lab) · rule organization

[GitHub Markdown guidance](https://docs.github.com/en/get-started/writing-on-github)

---

[Lab guide](../README.md#lab-guide) · [Next](02-lab-requirements.md)
