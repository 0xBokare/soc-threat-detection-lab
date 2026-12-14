[Project index](../../README.md#investigations) · [All cases](../README.md) · [Indexed alert](logs/alert.json) · [Response guide](../../playbooks/suspicious-powershell-response.md)

# Investigation 003 — PowerShell execution

[Triage](#8-alert-triage) · [Timeline](#10-incident-timeline) · [Rule analysis](#12-detection-rule-analysis) · [Response](#16-recommended-incident-response) · [Conclusion](#19-final-investigation-conclusion)

## 1. Executive Summary

An elevated PowerShell session started a second instance to print a known marker. The matching command line and process identifiers tie the alert to the Windows test.

## 2. Incident Information

| Field | Value |
|---|---|
| Incident ID | SOC-003 |
| Alert time, UTC | 2026-12-12T03:58:54.428Z |
| Severity | Wazuh level 4 |
| Classification | Windows process |
| Status | Closed · lab exercise |
| Disposition | Expected detection of authorized activity |
| Rule | 92027 · Powershell process spawned powershell instance |
| Index | wazuh-alerts-4.x-2026.12.12 |
| Document ID | CGpnaKIBkhUL4xIigbXr |

## 3. Investigation Objective

Can the analyst identify the specific child process when several Windows PowerShell alerts appear together?

## 4. Lab Environment

Windows-10-SOC-Endpoint was active in Lab-1 as agent 004. An existing elevated PowerShell window was the parent.

![Agent 004 is active on the Windows endpoint.](evidence/01-agent-summary.png)

*Figure 1. Agent 004 is active on the Windows endpoint.*

## 5. Relevant Log Sources

Sysmon Operational records process creation. Windows EventChannel preserves command line, GUIDs and parent process information for Wazuh.

Reporter **Windows-10-SOC-Endpoint (004)** · location `EventChannel` · decoder `windows_eventchannel`.

## 6. Controlled Attack Simulation

The analyst printed a unique string in a child PowerShell process. The output `SOC_SCENARIO_2_TEST_001` retains the original lab numbering.

![The child prints the controlled test marker.](evidence/02-marker-command.png)

*Figure 2. The child prints the controlled test marker.*

![Local Event ID 1 includes the child and parent identifiers.](evidence/03-event-1.png)

*Figure 3. Local Event ID 1 includes the child and parent identifiers.*

## 7. Initial Alert Detection

Search `data.win.system.eventID:1` under 004. Select rule 92027 by its marker and event time. The earlier higher-level event has a different timestamp.

![The result list distinguishes rules 92027 and 100503.](evidence/04-process-results.png)

*Figure 4. The result list distinguishes rules 92027 and 100503.*

## 8. Alert Triage

Focused search for the captured window in `wazuh-alerts-*`

```text
agent.id:"004" AND data.win.system.eventID:"1" AND rule.id:"92027"
```

The December 9 inventory showed build 19045.2965. On December 12 the dashboard showed 19045.6456 with 82 critical and 2,118 high vulnerability entries. Those figures deserve a separate patch review. Updating the displayed inventory does not establish that a specific patch was deployed, and the counts have no demonstrated causal link to this PowerShell run.

Start with `data.win.system.eventID:1` under 004 and confirm the two rows. Expand the newer row. Compare `data.win.eventdata.processGuid`, `parentProcessGuid` and `commandLine` to Event Viewer. The event’s system process ID 2036 describes the provider context. Use the eventdata process ID 7396 for the child. The captured MD5 describes the executable, so identical binaries can have different command lines.

![The command line matches the controlled marker.](evidence/05-process-details.png)

*Figure 5. The command line matches the controlled marker.*

## 9. Technical Investigation

### 9.1 Endpoint identity

Agent 004 and the computer label identify the Windows guest.

### 9.2 Parent and child

Parent and child images both resolve to powershell.exe.

### 9.3 Command-line context

The elevated command prints only the marker.

### 9.4 Sysmon inspection

1. Check that Windows-10-SOC-Endpoint is active. Record agent ID 004 separately from the Windows computer name.
2. In an existing PowerShell window, launch the marker process. Running the command from a different shell changes the parent and can change the final rule.
3. Retrieve the local record and compare it to the indexed command line.

```powershell
powershell.exe -NoProfile -Command "Write-Output 'SOC_SCENARIO_2_TEST_001'"
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 1
} -MaxEvents 50 | Where-Object {
  $_.Message -match 'SOC_SCENARIO_2_TEST_001'
} | Format-List TimeCreated, Id, RecordId, Message
```

The marker retains the original scenario number. The portfolio lists PowerShell as investigation 003.

### 9.5 Wazuh alert

Sysmon record 50 gives the creation time as 03:58:51.539 UTC. Parent PID 7380 launched PID 7396 with high integrity. Both images resolve to Windows PowerShell. The child GUID is `{05dc264b-c67b-6b1c-1202-000000001300}`. Use this GUID when following descendants because Windows can reuse a PID.

### 9.6 Process correlation

The Wazuh timestamp follows process creation by 2.889 seconds. This difference includes any clock offset and does not measure dashboard latency. Rule 92027 describes the nested interpreter. The marker identifies this specific run. ATT&CK T1059.001 describes the execution mechanism.

**Selected fields from the archived document**

```json
{
  "utcTime": "2026-12-12 03:58:51.539",
  "processId": "7396",
  "parentProcessId": "7380",
  "commandLine": "\\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\" -NoProfile -Command \\\"Write-Output 'SOC_SCENARIO_2_TEST_001'\\\""
}
```

## 10. Incident Timeline

UTC unless specified. Undated entries refer to the alert date.

| Time | Observation | Interpretation |
|---|---|---|
| Dec 11 · 02:34:46.645 | Initial WAZUH_SYSMON_TEST_001 event | PID 6828 belongs to the earlier collection check. |
| Dec 12 · 03:54:05 | Agent 004 keepalive | The dashboard reported active status and build 19045.6456. |
| 03:55:47 | Rule 100503, level 10 | An earlier PowerShell event appears in the same result list. Its command line is not shown there. |
| 03:58:51.539 | Sysmon process creation | Record 50, child 7396 and parent 7380 identify the marker. |
| 03:58:54.428 | Rule 92027, level 4 | The expanded document contains the marker and parent command line. |

## 11. Indicators and Observables

Record 50 · parent 7380 → child 7396 · high integrity · Windows PowerShell · 004

These are lab correlation values. Do not add them to a blocklist.

## 12. Detection Rule Analysis

Rule 92027 describes a nested interpreter. The level-10 row 100503 was a separate result. Its XML and full command line are unavailable.

[Detection catalog](../../rules/detection-catalog.md)

## 13. MITRE ATT&CK Mapping

T1059.001 accurately describes the interpreter. The known Write-Output argument explains the observed execution.

## 14. False Positive Assessment

Administrative scripts commonly spawn child shells. Verify the parent, token, script provenance and arguments together. This test met the detector condition as intended.

## 15. Impact Assessment

The command printed a string. The sample provides no evidence of persistence, payload retrieval or data access.

## 16. Recommended Incident Response

Administration scripts can launch nested shells. For an unexplained event, verify the account, parent chain and script origin, then pivot on the child GUID for network or file activity. Escalate an unexpected elevated chain with corroborating activity. Avoid suppressing all PowerShell children.

[Response playbook](../../playbooks/suspicious-powershell-response.md) · recommendations only.

## 17. Detection Limitations

The source export contains one process start. It cannot establish everything the parent or other descendants did.

## 18. Lessons Learned

Distinguish the Sysmon provider PID from the child PID. Prefer GUIDs for joins across process and network records.

## 19. Final Investigation Conclusion

The parent, child and marker agree across the captured views. Close as authorized PowerShell execution. The supplied evidence does not establish successful compromise.

## 20. References

[Case JSON](logs/alert.json) · [Validation matrix](../../validation/detection-test-matrix.md) · [Technical reference](https://attack.mitre.org/techniques/T1059/001/)

---

[Project index](../../README.md#investigations) · [All cases](../README.md) · [Previous case](../02-ssh-authentication-failures/README.md) · [Next case](../04-file-integrity-monitoring/README.md)
