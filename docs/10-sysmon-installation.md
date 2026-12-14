[Lab guide](../README.md#lab-guide) · [Previous](09-suricata-installation.md) · [Next](11-log-source-integration.md)

# 10 · Sysmon installation

## Install the Windows sensor

The archive view shows Sysmon, Sysmon64 and Sysmon64a. The service output confirms the x64 binary and driver. The observed configuration was `C:\Users\User\Downloads\Sysmon\sysconfig.xml`. The installer reported schema 3.30 versus current 4.91 and still started the driver and service. Its log reports a 904-byte configuration. The original XML contents were absent.

[Downloaded Sysmon archive](../screenshots/04-sysmon/01-sysmon-package.png)

![Schema warning and successful driver startup](../screenshots/05-troubleshooting/02-sysmon-schema-warning.png)

Download the signed [Microsoft Sysmon package](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and extract it in a private folder. For a fresh lab installation on x64, run the following in an elevated PowerShell window after verifying the signature and reviewing the license.

```powershell
Get-AuthenticodeSignature .\Sysmon64.exe | Format-List Status,SignerCertificate
# Proceed only after confirming the expected Microsoft signer
.\Sysmon64.exe -i
Get-Service Sysmon64,WazuhSvc
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 3
```

Run `.\Sysmon64.exe -s` to inspect the supported schema and `.\Sysmon64.exe -c` to review active settings. Preserve any managed policy before making changes. The default installation above is one rebuild option. The lab used an external policy. The archive includes its [schema and file size](../configurations/sysmon/sysmon-config.xml). The original filter definitions are unavailable.

## Verify Windows forwarding separately from process creation

Configure the [Wazuh event channel subscription](08-wazuh-agent-configuration.md#windows-event-channel) if it is missing. In Event Viewer, open Applications and Services Logs → Microsoft → Windows → Sysmon → Operational. Filter Event ID 1. On December 11 the operator restarted WazuhSvc and generated `WAZUH_SYSMON_TEST_001`. The local event identified PID 6828 at 02:34:46.645 UTC. The following command reproduces the preflight on the Windows guest after enrollment.

```powershell
powershell.exe -NoProfile -Command "Write-Output 'WAZUH_SYSMON_TEST_001'"
Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-Sysmon/Operational'
  Id=1
  StartTime=(Get-Date).AddMinutes(-5)
} | Where-Object { $_.Message -like '*WAZUH_SYSMON_TEST_001*' } |
  Format-List RecordId,TimeCreated,Message
```

In Discover choose `wazuh-alerts-*`, the correct date and agent 004. Search the event ID and inspect the command line for the marker. The December 12 investigation used a different marker and process. Preserve the GUID and time from each run individually.

[Event Viewer channel](../screenshots/04-sysmon/02-sysmon-operational-channel.png)

![Local marker and Event ID 1](../screenshots/04-sysmon/03-sysmon-local-marker.png)

[Expanded event fields](../screenshots/04-sysmon/04-preflight-sysmon-document.png)

![Indexed preflight marker in Discover](../screenshots/04-sysmon/05-sysmon-indexed-marker.png)

## Proposed Windows pivots

**NOT RUN** · The saved [PowerShell case](../investigations/03-powershell-execution/README.md) ends at process creation. Two new pivots would let an analyst ask what the same process contacted and wrote. They require no additional endpoint. Use the [example Sysmon filters](../configurations/examples/sysmon.xml) and [one combined EventChannel query](../configurations/examples/windows-agent.xml) on an isolated clone. Replace the narrower Event 1 query in the example deployment when testing these pivots. Avoid parallel subscriptions.

| Candidate telemetry | Feasibility and decision |
|---|---|
| Sysmon 3 and 11 | Selected. Event 3 requires explicit network logging. Event 11 covers file creation or overwrite. Both can join to Event 1 by process GUID. |
| Security 4624 and 4625 | Defer successful and failed logon analysis until Audit Logon coverage, logon types and service-account noise are known. |
| Security 4720 and 4732 | Defer user creation and local group membership changes until account and security group auditing and stable target SID baselines are available. |
| PowerShell 4104 | Defer script block logging until retention and access controls cover sensitive script text. Check the relevant PowerShell channel and policy first. |

### Proposed hunts and controls

Use the actual enrolled agent ID and absolute UTC window. These DQL searches are proposed. Confirm mappings in fresh exports. Wazuh 4.14.11 parents 61605 and 61613 are level 0. A forwarded event may have no alert-level child. Check the local channel and any authorized existing archive before interpreting an empty alert search.

```text
agent.id:"004" AND data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:"3"
agent.id:"004" AND data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:"11"
```

1. Follow the [backup and acceptance procedure](../configurations/examples/README.md#native-checks-and-health). Start a new Windows PowerShell session after the approved policy is active. Note its Event 1 GUID. Confirm `C:\SOC-Lab` is an empty, disposable lab directory. Use a verified internal dashboard hostname with a trusted certificate.
2. **Connection** · In that session run `Invoke-WebRequest -UseBasicParsing -Method Head -Uri 'https://soc.lab.internal/'` only after replacing the hostname with the approved guest and confirming direct routing. Expect Event 3 with `data.win.eventdata.processGuid`, `image`, `destinationIp`, `destinationPort` and `initiated` under the same eventdata prefix. Check the actual image and destination. Administrative checks and update jobs are common exceptions. A fresh shell running only `Write-Output 'local-control'` should produce no connection to that destination.
3. **File creation** · In the first session run `New-Item -ItemType File -Path 'C:\SOC-Lab\review-marker.txt' -Value 'authorized test'` once on an unused path. Expect Event 11 with `processGuid`, `image` and `targetFilename`. Compare with a fresh marker in a separate approved disposable directory outside the filter. Verify its creation independently. Automation and installers also write files. The event alone establishes no persistence.
4. Export local XML with record IDs, matching Wazuh JSON where available, the scoped searches and the original GUID. Verify the writer and connection actually share that GUID before joining. Preserve the evidence and revert the snapshot. If delivery cannot be observed, mark it **BLOCKED**.

[Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Windows auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing-faq) · [PowerShell logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows) · [Wazuh 4.14.11 channel syntax](https://github.com/wazuh/wazuh-documentation/blob/v4.14.11/source/user-manual/reference/ossec-conf/localfile.rst) · [Sysmon parents](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0595-win-sysmon_rules.xml)

---

[Lab guide](../README.md#lab-guide) · [Previous](09-suricata-installation.md) · [Next](11-log-source-integration.md)
