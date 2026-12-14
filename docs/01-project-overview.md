[Lab guide](../README.md#lab-guide) · [Next](02-lab-requirements.md)

# 01 · Project overview

The build began on December 6 with Kali Linux already installed on the physical workstation. Windows was installed first, followed by Ubuntu Server. By December 9 the dashboard showed an active Windows agent. December 10–11 covered Sysmon and collection checks. The five formal cases followed on December 12–14.

**How to read this guide.** Captured values describe this lab. The instructions for choosing media, allocating disks and stepping through installer screens are a reproducible procedure. The archive starts with configured VMs and contains no ISO checksums or screenshots of every installer choice. The original Windows disk size, product key, partition layout and ISO filenames are unknown.

## Reading paths

For an interview, start with the [executive summary](../reports/executive-summary.md) and [case register](../investigations/README.md). For a rebuild, read requirements first. Chapter numbers organize by subject. The original Windows guest preceded Ubuntu.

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

The first seven stages are supported by the five investigations. The eighth records response recommendations. No containment exercise was run. The last stage packages the findings and open questions.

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
