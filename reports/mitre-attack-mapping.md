[Project index](../README.md)

# MITRE ATT&CK mapping

| Case | Mapping | Rationale |
|---|---|---|
| [ICMP network detection](../investigations/01-network-icmp-detection/README.md) | [Unmapped · T1018 conditional](https://attack.mitre.org/techniques/T1018/) | A single-host connectivity test lacks evidence of remote system enumeration. T1018 would require a discovery objective supported by a wider pattern. |
| [SSH authentication failures](../investigations/02-ssh-authentication-failures/README.md) | [T1110.001 · context](https://attack.mitre.org/techniques/T1110/001/) | T1110.001 and T1021.004 appear in the alert. Password rejection is consistent with a guessing test. Successful remote access and lateral movement remain unproven. |
| [PowerShell execution](../investigations/03-powershell-execution/README.md) | [T1059.001 · execution](https://attack.mitre.org/techniques/T1059/001/) | T1059.001 accurately describes the interpreter. The known Write-Output argument explains the observed execution. |
| [File integrity monitoring](../investigations/04-file-integrity-monitoring/README.md) | [Unmapped · file addition](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html) | No technique assigned. The object was an inert test marker. The addition alone cannot establish persistence or defense impairment. |
| [Custom SSH detection](../investigations/05-custom-detection/README.md) | [T1110 · rule tag](https://attack.mitre.org/techniques/T1110/) | T1110 is the local rule annotation. A source match on one event cannot demonstrate a brute-force campaign. |

## Interpreting the tags

The SSH sample includes [T1021.004](https://attack.mitre.org/techniques/T1021/004/) because the transport was SSH. The selected event is a rejection. An accepted session and evidence of use would be needed for a lateral movement finding. The custom SSH exercise overlaps with the baseline case. Counting both as independent adversary techniques would inflate coverage.

No technique is assigned to the marker file. A claim involving persistence would require evidence of a relevant location, effect and objective. [ATT&CK Enterprise](https://attack.mitre.org/)

## Proposed coverage

Rule 100210 uses T1110 as a triage hypothesis, subject to distinct failures and source attribution. Rule 100211 correlates a later success. Confirm account ownership and session activity before assigning any technique. Rule 100212 retains T1059.001 for interpreter execution. The three file branches and the ICMP threshold have no technique assigned. An event count or a path alone cannot establish an adversary objective.

[Experimental rule rationale](../rules/experimental/README.md) · [Historical evidence](../validation/detection-test-matrix.md)
