[Project index](../../README.md) · [Historical setup](../../docs/01-project-overview.md#lab-inventory) · [Lab test procedure](../../validation/manual-lab.md)

# Deployment examples for a disposable lab

These are new merge examples. They have no native acceptance record. Original excerpts and evidence notes remain in the sibling [Wazuh](../wazuh/manager-ossec.conf), [Suricata](../suricata/suricata.yaml) and [Sysmon](../sysmon/sysmon-config.xml) paths. No automation here installs or restarts a service.

## Platform and access

- Target the documented syntax for Wazuh manager and agent 4.14.11, Suricata 8.0.6 and Sysmon schema 4.91. The original Sysmon executable version is unknown. Check supported releases and current security updates before installation. Retest changed versions. Use a supported Ubuntu LTS such as 24.04 and a maintained, licensed Windows release.
- Plan at least 4 vCPU, 8 GiB RAM and 50 GB for the central [Wazuh quickstart](https://github.com/wazuh/wazuh-documentation/blob/v4.14.11/source/quickstart.rst) plus room for Ubuntu, EVE, captures and snapshots. Reserve at least 2 vCPU, 4 GiB and 64 GB for Windows, subject to the selected release. Leave memory and disk for the physical host.
- Put both guests on an isolated VirtualBox host-only network with forwarding disabled. Disconnect temporary download adapters before testing. Use a dedicated private subnet without overlapping routes. Replace the documentation subnet and sample interface in the YAML. Record the guest addresses, UTC clock offsets and gateway policy. The bridge in the diagram describes the old build.
- Allow Windows to the manager on TCP 1514 and TCP 1515 during enrollment. Restrict dashboard TCP 443 and optional management SSH to the analyst host. Permit only agreed guest-to-guest echo traffic for the check. Keep API and indexer access local to the central stack. Validate server certificates. Do not expose the lab to the Internet.

## Install and merge in order

1. Provision and snapshot clean guests. Use administrative rights on the clones. Record package versions and verify installers. Follow [central installation](../../docs/07-wazuh-installation.md) and [enrollment](../../docs/08-wazuh-agent-configuration.md). Keep one Windows endpoint. A new ID may differ from 004. Store enrollment material outside Git.
2. Before editing, copy the effective configurations, rules and permissions to a protected directory **outside** all load paths. Record SHA-256 with `sha256sum` or `Get-FileHash`. Back up the actual applied Sysmon XML separately. A configuration display alone is insufficient for rollback. If the policy cannot be recovered, use a clean snapshot.
3. Install the [sensor](../../docs/09-suricata-installation.md). Merge [sensor fragments](suricata.yaml) into `/etc/suricata/suricata.yaml`. Update the existing AF_PACKET entry, HOME_NET and EVE alert type, preserving other types, interfaces and rule files. Set the log directory to `/var/log/suricata`. Stage [SID 1000001](../../rules/suricata/local.rules) once at the stated absolute path. Verify the capture interface with `ip -br address`. Ensure service accounts can read rules and Wazuh can read rotated EVE files.
4. On the clone, create an empty root-owned `/var/lib/soc-lab/critical` (mode 0750) before FIM starts. Merge [manager elements](wazuh-manager.xml) into `/var/ossec/etc/ossec.conf`. Update the existing Syscheck block and retain exclusions. Keep a single intended SSH route for the baseline and avoid duplicate EVE inputs. Check journal visibility first. Preserve unrelated file collection. This example adds only the disposable path. Monitoring a real protected path requires separate policy review.
5. Install [Sysmon](../../docs/10-sysmon-installation.md) on the Windows clone. The [new policy](sysmon.xml) selects PowerShell process creation and network connections, plus file creation under `C:\SOC-Lab\`. It can omit other parent creation records. Events 3 and 11 are [proposed extensions](../../docs/10-sysmon-installation.md#proposed-windows-pivots) with no delivery evidence. Verify schema support before applying it. Do not replace an existing production policy. Merge [the EventChannel subscription](windows-agent.xml) once into `C:\Program Files (x86)\ossec-agent\ossec.conf` or the actual installation path. Check group policy for an inherited subscription.
6. Compare each local rule ID and sensor SID with the installed rules. Test the historical [100200 merge](../../docs/12-detection-engineering.md#review-replay-and-release) first. In a separate snapshot, stage selected [experimental Wazuh rules](../../rules/experimental/wazuh.xml) in `/var/ossec/etc/rules/soc_experimental.xml` or add the [experimental sensor file](../../rules/experimental/icmp.rules) to the sensor rule list. Preserve the stock ruleset and original extracts.

## Native checks and health

On Ubuntu use a privileged lab console. Require zero exit status from each native test. Review warnings, loaded rule counts and file paths. Syntax acceptance cannot establish a match.

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-logcollector -t
sudo /var/ossec/bin/wazuh-syscheckd -t
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo /var/ossec/bin/agent_control -l
sudo bash scripts/health-linux.sh
```

In an elevated PowerShell console use the trusted Sysmon binary and the intended lab policy path. Inspect `-s` for the supported schema and `-c` without a file for current settings. XML parsing checks structure only. Applying a policy changes the running service. On the disposable clone only, after backup, use `.\Sysmon64.exe -c C:\Lab\sysmon.xml` and inspect acceptance and the effective policy. Stop for schema warnings. Check the Windows agent log after a controlled manual reload and verify actual Event 1 delivery.

```powershell
.\Sysmon64.exe -s
.\Sysmon64.exe -c
[xml](Get-Content -Raw 'C:\Lab\sysmon.xml') | Out-Null
[xml](Get-Content -Raw 'C:\Lab\windows-agent.xml') | Out-Null
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 30
```

Run [the Windows health script](../../scripts/health-windows.ps1) from the repository with `.\scripts\health-windows.ps1`. The [Linux script](../../scripts/health-linux.sh) checks five units, log metadata and configuration digests. Expect running services, a connected Windows agent, enabled channel and recent records. File presence alone cannot prove fresh ingestion. Keep output private until reviewed.

## Release and recovery

Use [the manual guide](../../validation/manual-lab.md) to compare baseline, candidate and negative controls. If a service requires reloading, do it manually on the isolated snapshot after its configuration passes native checks. Record UTC times, version, config hashes, exit status, local event, manager alert and indexed document. Stop for any lost baseline, unexpected matches, missing fields or permission error.

Restore backed-up files with original ownership and permissions. Remove only newly staged files from the load list. Restore the prior Sysmon policy with the native configuration switch or revert the clean VM snapshot. Repeat native checks, a manual lab reload where necessary, health checks and the same baseline. Retain failed outputs as well as recovery evidence.

[Wazuh localfile](https://github.com/wazuh/wazuh-documentation/blob/v4.14.11/source/user-manual/reference/ossec-conf/localfile.rst) · [Syscheck](https://github.com/wazuh/wazuh-documentation/blob/v4.14.11/source/user-manual/reference/ossec-conf/syscheck.rst) · [Suricata production template](https://github.com/OISF/suricata/blob/suricata-8.0.6/suricata.yaml.in) · [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
