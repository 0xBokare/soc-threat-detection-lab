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

---

[Lab guide](../README.md#lab-guide) · [Previous](09-suricata-installation.md) · [Next](11-log-source-integration.md)
