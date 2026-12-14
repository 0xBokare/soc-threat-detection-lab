[Project index](../README.md#validation)

# Detection test matrix

A pass requires a recorded positive event with the expected behavior and corresponding indexed evidence. The tests were reviewed retrospectively. Each row represents one use case regardless of document count. There are four activity types and one additional source-specific policy test.

| Case | Rule | Expected | Observed | Evidence | Result |
|---|---|---|---|---|---|
| [001 ICMP network detection](../investigations/01-network-icmp-detection/README.md) | 100005 | Match Windows echo request on Ubuntu | 100005 · SID 1000001, allowed | [JSON](../investigations/01-network-icmp-detection/logs/alert.json) · [Screen](../investigations/01-network-icmp-detection/evidence/05-sid-1000001.png) | PASS |
| [002 SSH authentication failures](../investigations/02-ssh-authentication-failures/README.md) | 5760 | Record a failed SSH password | 5760 · journald, ubantu | [JSON](../investigations/02-ssh-authentication-failures/logs/alert.json) · [Screen](../investigations/02-ssh-authentication-failures/evidence/07-journald-detail.png) | PASS |
| [003 PowerShell execution](../investigations/03-powershell-execution/README.md) | 92027 | Identify nested PowerShell and marker | 92027 · marker in command line | [JSON](../investigations/03-powershell-execution/logs/alert.json) · [Screen](../investigations/03-powershell-execution/evidence/05-process-details.png) | PASS |
| [004 File integrity monitoring](../investigations/04-file-integrity-monitoring/README.md) | 554 | Record a real-time file addition | 554 · added, digest matched | [JSON](../investigations/04-file-integrity-monitoring/logs/alert.json) · [Screen](../investigations/04-file-integrity-monitoring/evidence/09-file-details.png) | PASS |
| [005 Custom SSH detection](../investigations/05-custom-detection/README.md) | 100200 | Raise level 10 for the designated source | 100200 · source matched | [JSON](../investigations/05-custom-detection/logs/alert.json) · [Screen](../investigations/05-custom-detection/evidence/04-custom-detail.png) | PASS |

**5 of 5 recorded positive checks passed.** The SSH baseline confirms an authentication failure under 5760. The plan’s candidate IDs were not acceptance criteria. The real-time change test covers addition only.

## Additional tests

| Control | Expected outcome | Status |
|---|---|---|
| ICMP | Compare an authorized saved request and reply against the sensor rule. Only type 8 should match. | Not run or not retained |
| SSH | Group archived records by host, original time, PID, account, source and port. Preserve conflicting rows. | Not run or not retained |
| PowerShell | Export the local rules and compare a benign child with a different parent. Confirm 92027 selection. | Not run or not retained |
| FIM | In a disposable directory observe separate changes and deletion. Capture action and actor evidence independently. | Not run or not retained |
| Custom rule | Run offline controls. Export both records and compare original messages before counting. | Not run or not retained |

The two manager timestamps in case 005 count as one test. None of the five follow-ups enters the denominator. No false-positive rate, recall or response-time metric can be derived.

For offline integrity checks, run `python3 validation/check_evidence.py` at the repository root. It validates archived fields, hashes, links and rule extracts. Native Wazuh and Suricata tests remain distinct.
