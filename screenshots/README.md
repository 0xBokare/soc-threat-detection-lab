[Project index](../README.md#validation)

# Setup evidence

The table records all 28 setup images reviewed. Five network captures are summarized to keep global addresses and hardware identifiers private. The planned topology was superseded. The [case register](../investigations/README.md) links to 30 additional screenshots. The public copy of [case 002, figure 4](../investigations/02-ssh-authentication-failures/evidence/04-client-session.png) masks a global IPv6 address. The manifest covers the redacted image.

| Source | Finding | Capture |
|---|---|---|
| Screenshot_2026-12-06_14_08_10.png | VirtualBox shows both guests powered off. The selected Ubuntu profile has 2048 MB RAM, 25 GB VDI and an empty optical drive. | [Evidence](../screenshots/01-infrastructure/01-virtualbox-lab.png) |
| Screenshot_2026-12-06_14_11_52.png | Windows desktop is running inside VirtualBox on Kali. No installer partition screen is visible. | [Evidence](../screenshots/01-infrastructure/02-windows-first-desktop.png) |
| Screenshot_2026-12-06_14_20_17.png | First login prompt identifies the Ubuntu console and hostname. | [Evidence](../screenshots/01-infrastructure/03-ubuntu-tty.png) |
| Screenshot_2026-12-06_14_23_34.png | The operator saved /etc/issue.backup and checked the original banner. IPv6 details omitted. | Summary only |
| Screenshot_2026-12-06_14_33_27.png | Two console states show loopback first and the guest IPv4 address later. | [Evidence](../screenshots/01-infrastructure/04-ubuntu-issue-banner.png) |
| Screenshot_2026-12-06_14_41_17.png | Kali successfully opened an Ubuntu shell over SSH. Global IPv6 omitted. | Summary only |
| Screenshot_2026-12-06_14_43_42.png | whoami and hostname both returned ubantu. enp0s3 was up with the recorded /24. Global IPv6 omitted. | Summary only |
| Screenshot_2026-12-06_15_44_30.png | Kali wlan0 reached both guests with two replies each. MAC and global IPv6 omitted. | Summary only |
| Screenshot_2026-12-09_06_22_02.png | The operator consulted the 4.14 all-in-one quickstart. | [Evidence](../screenshots/02-wazuh/01-quickstart-414.png) |
| Screenshot_2026-12-09_07_06_40.png | Installer 4.14.11 logged hardware and OS warnings and initialized indexer security. | [Evidence](../screenshots/05-troubleshooting/01-installer-warnings.png) |
| Screenshot_2026-12-09_07_23_03.png | Login page with masked credential. No password is included in the repository. | [Evidence](../screenshots/02-wazuh/02-dashboard-login.png) |
| Screenshot_2026-12-09_07_42_18.png | Dashboard overview opened before Windows enrollment. | [Evidence](../screenshots/02-wazuh/03-first-overview.png) |
| Screenshot_2026-12-09_07_43_34.png | The initial deployment control gives access to the agent wizard. | [Evidence](../screenshots/02-wazuh/04-deploy-first-agent.png) |
| Screenshot_2026-12-09_07_43_53.png | The Windows package was selected for deployment. | [Evidence](../screenshots/02-wazuh/05-windows-agent-deployment.png) |
| Screenshot_2026-12-09_07_50_41.png | Agents management exposes Summary and Groups. | [Evidence](../screenshots/02-wazuh/06-agent-management.png) |
| Screenshot_2026-12-09_08_27_22.png | Generated MSI arguments specify the manager, group and unique agent name. | [Evidence](../screenshots/02-wazuh/07-lab-1-agent-properties.png) |
| Screenshot_2026-12-09_08_28_15.png | Lab-1 has one member. The text Lab in the open form is an unfinished entry. | [Evidence](../screenshots/02-wazuh/08-lab-1-group.png) |
| Screenshot_2026-12-09_08_37_13.png | Agent 004 is active at the Windows address. | [Evidence](../screenshots/02-wazuh/09-endpoint-active.png) |
| Screenshot_2026-12-09_08_43_33.png | Inventory identifies Windows 10 Home, one core, 2 GB and the first assessment score. | [Evidence](../screenshots/02-wazuh/10-windows-inventory.png) |
| Screenshot_2026-12-09_11_01_28.png | Kali requested 20 echoes. The frame ends before the final count. MAC and global IPv6 omitted. | Summary only |
| Screenshot_2026-12-09_11_18_29.png | Discover shows 11 Suricata hits in the hour, including packets from Kali. | [Evidence](../screenshots/03-suricata/01-suricata-discover-preflight.png) |
| Screenshot_2026-12-10_09_59_36.png | Sysmon archive includes x86, x64 and ARM64 executables. | [Evidence](../screenshots/04-sysmon/01-sysmon-package.png) |
| Screenshot_2026-12-10_10_12_10.png | Schema 3.30 warning precedes successful Sysmon64 and SysmonDrv startup. | [Evidence](../screenshots/05-troubleshooting/02-sysmon-schema-warning.png) |
| Screenshot_2026-12-10_10_24_20.png | Event Viewer displays Sysmon Event 1 in the Operational channel. | [Evidence](../screenshots/04-sysmon/02-sysmon-operational-channel.png) |
| Screenshot_2026-12-11_08_08_26.png | After restarting WazuhSvc the operator checked the first PowerShell marker locally. | [Evidence](../screenshots/04-sysmon/03-sysmon-local-marker.png) |
| Screenshot_2026-12-11_08_15_13.png | Expanded Windows event preserves the command line. | [Evidence](../screenshots/04-sysmon/04-preflight-sysmon-document.png) |
| Screenshot_2026-12-11_08_35_42.png | Discover confirms the earlier marker is indexed. | [Evidence](../screenshots/04-sysmon/05-sysmon-indexed-marker.png) |
| Screenshot_2026-12-11_09_12_39.png | Concept drawing includes an additional Linux endpoint. Inventory verifies only one remote endpoint, so the drawing is superseded. | Summary only |

[Integrity manifest](../validation/evidence-manifest.csv)
