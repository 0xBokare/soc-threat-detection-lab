[Lab guide](../README.md#lab-guide) · [Previous](07-wazuh-installation.md) · [Next](09-suricata-installation.md)

# 08 · Wazuh agent configuration

## First sign-in and registration

From the Kali browser open the dashboard using its trusted HTTPS name. The lab used `https://10.39.148.1`. Screenshots show a browser trust warning. Verify the CA and hostname before entering credentials on a rebuild. Use the generated login, store it in a password manager and change the initial password through the supported administration workflow. The initial overview has no Windows agent. Local manager events can already populate that view.

[Login screen](../screenshots/02-wazuh/02-dashboard-login.png)

![First dashboard overview](../screenshots/02-wazuh/03-first-overview.png)

[Deploy the first agent](../screenshots/02-wazuh/04-deploy-first-agent.png)

[Agents management navigation](../screenshots/02-wazuh/06-agent-management.png)

1. Open **Agents management → Groups**. Create `Lab-1` if missing. The screenshot shows one member already under Lab-1. The word Lab in the open input is an unfinished entry.
2. Open **Summary → Deploy new agent**, select Windows, enter `10.39.148.1` as the reachable manager, set `Windows-10-SOC-Endpoint` and select `Lab-1`. Confirm these values in the generated command.
3. On Windows check connectivity before enrollment. For an offline lab, transfer a verified MSI through controlled media. The example below separates the captured wizard command into reviewable steps. Use the wizard’s compatible package for your manager version.

```powershell
Test-NetConnection 10.39.148.1 -Port 1515
Test-NetConnection 10.39.148.1 -Port 1514
$msi = Join-Path $env:TEMP 'wazuh-agent-4.14.11-1.msi'
Invoke-WebRequest -Uri 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi' -OutFile $msi
Get-AuthenticodeSignature $msi | Format-List Status,SignerCertificate
Get-FileHash $msi -Algorithm SHA256
```

Inspect the signer and digest against the expected package before proceeding. Run the install once as administrator on an unenrolled guest.

```powershell
$argsMsi = "/i `"$msi`" /qn WAZUH_MANAGER=10.39.148.1 WAZUH_AGENT_GROUP=Lab-1 WAZUH_AGENT_NAME=Windows-10-SOC-Endpoint"
$job = Start-Process msiexec.exe -ArgumentList $argsMsi -Wait -PassThru
$job.ExitCode
if ($job.ExitCode -eq 0) { Start-Service WazuhSvc }
Get-Service WazuhSvc
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 30
```

4. On Ubuntu run `sudo /var/ossec/bin/agent_control -lc`. Match the actual ID to the dashboard. Inspect the correct entry with `sudo /var/ossec/bin/agent_control -i 004` only when the assigned ID is 004. An earlier lookup of 001 failed. An available ID must come from the live list.
5. Refresh the endpoint detail and check the keepalive. The first inventory showed Windows 10 Home 10.0.19045.2965, agent v4.14.11 and node01. The assessment showed 115 passed, 298 failed, 11 inapplicable and a displayed score of 27%. This is a benchmark result for that scan. It cannot establish compromise or prove later remediation.

[Group membership](../screenshots/02-wazuh/08-lab-1-group.png)

![Windows MSI deployment properties](../screenshots/02-wazuh/07-lab-1-agent-properties.png)

[Active endpoint list](../screenshots/02-wazuh/09-endpoint-active.png)

![Windows inventory and initial assessment](../screenshots/02-wazuh/10-windows-inventory.png)

## Windows event channel

Complete this step after [installing Sysmon](10-sysmon-installation.md#install-the-windows-sensor) and confirming that its Operational channel exists. On Windows, save a private copy of `C:\Program Files (x86)\ossec-agent\ossec.conf`. Check central agent policies for an existing subscription. Add the following once inside `ossec_config` if missing.

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
  <query>Event/System[EventID=1]</query>
</localfile>
```

Run `Restart-Service WazuhSvc` as administrator. Check the agent log for channel errors, then [verify event forwarding](10-sysmon-installation.md#verify-windows-forwarding-separately-from-process-creation) before reviewing [case 003](../investigations/03-powershell-execution/README.md). Process command lines may contain confidential arguments. Restrict access to the channel and index.

The subscription above is guidance for reproducing the observed EventChannel output. The original Windows XML was unavailable. [Captured agent settings](../configurations/wazuh/windows-agent-ossec.conf) are recorded separately.

---

[Lab guide](../README.md#lab-guide) · [Previous](07-wazuh-installation.md) · [Next](09-suricata-installation.md)
