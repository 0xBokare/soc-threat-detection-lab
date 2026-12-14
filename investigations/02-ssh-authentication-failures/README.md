[Project index](../../README.md#investigations) · [All cases](../README.md) · [Indexed alert](logs/alert.json) · [Response guide](../../playbooks/ssh-brute-force-response.md)

# Investigation 002 — SSH authentication failures

[Triage](#8-alert-triage) · [Timeline](#10-incident-timeline) · [Rule analysis](#12-detection-rule-analysis) · [Response](#16-recommended-incident-response) · [Conclusion](#19-final-investigation-conclusion)

## 1. Executive Summary

Six documents matched SSH failure rule 5760 after clearing the Windows agent filter. The expanded journal record identifies the Ubuntu account and Kali source.

## 2. Incident Information

| Field | Value |
|---|---|
| Incident ID | SOC-002 |
| Alert time, UTC | 2026-12-12T04:31:55.650Z |
| Severity | Wazuh level 5 |
| Classification | SSH authentication |
| Status | Closed · lab exercise |
| Disposition | Expected detection of authorized activity |
| Rule | 5760 · sshd: authentication failed. |
| Index | wazuh-alerts-4.x-2026.12.12 |
| Document ID | s2qFaKIBkhUL4xIiora9 |

## 3. Investigation Objective

Why did the first SSH dashboard search return nothing, and how many events does the journal support?

## 4. Lab Environment

Kali 10.39.148.10 was the client. Ubuntu 10.39.148.1 ran sshd and the Wazuh manager.

See the [verified network layout](../../docs/04-network-configuration.md).

## 5. Relevant Log Sources

The service journal preserves process IDs and event times. A separate auth.log input was configured. Only the journal document is expanded in this case.

Reporter **ubantu (000)** · location `journald` · decoder `sshd`.

![The Ubuntu SSH service was running.](evidence/01-ssh-service.png)

*Figure 1. The Ubuntu SSH service was running.*

![The editor shows the journal and file collectors.](evidence/02-collector-edit.png)

*Figure 2. The editor shows the journal and file collectors.*

![The file input appears in ossec.conf alongside recent authentication activity.](evidence/03-auth-log-check.png)

*Figure 3. The file input appears in ossec.conf alongside recent authentication activity.*

## 6. Controlled Attack Simulation

The operator recorded rejected sessions for an invalid account and the lab account. Review the saved denial and journal together. The exercise can be audited without another login attempt.

![The client session ends in a denial.](evidence/04-client-session.png)

*Figure 4. The client session ends in a denial.*

## 7. Initial Alert Detection

Clear `agent.id:004`. Select all agents and search `rule.id:"5760"`. Six results become visible. Open the latest result and check its source location.

![The journal distinguishes invalid and existing account sessions.](evidence/05-journal-failures.png)

*Figure 5. The journal distinguishes invalid and existing account sessions.*

![The corrected filter returns six documents.](evidence/06-six-results.png)

*Figure 6. The corrected filter returns six documents.*

## 8. Alert Triage

Focused search for the captured window in `wazuh-alerts-*`

```text
agent.id:"000" AND rule.id:"5760" AND data.srcip:"10.39.148.10"
```

The captured journal contains nine visible failed-password lines across three processes. The accompanying PAM summaries describe failures already represented in those sessions. The six dashboard rows are a different population. They appear in pairs at approximately 10:01:45, 10:01:51 and 10:01:55 IST. The raw journal uses 04:31:50 for the middle password failure. Allow for collection timing when comparing these records.

The first filter selected the Windows endpoint. After clearing that scope, the successful screenshot uses manager.name ubantu, a seven-day window and rule 5760. Inspect all six locations and full messages before concluding there were three dual-ingested events. The expanded sample establishes one journal source. The earlier invalid-user lines should be reviewed under a broader SSH search such as `rule.groups:sshd`.

![The selected journal record contains the source, account and rule.](evidence/07-journald-detail.png)

*Figure 7. The selected journal record contains the source, account and rule.*

## 9. Technical Investigation

### 9.1 Source IP analysis

The client address agrees with Kali inventory.

### 9.2 Destination host analysis

The target is Ubuntu, so the Windows filter excludes it.

### 9.3 Targeted account analysis

Separate invaliduser_soc_test from ubantu before counting.

### 9.4 Authentication log analysis

1. Confirm the SSH service and inspect the time-bounded journal on the Ubuntu guest.
2. Compare journal messages with any retained authentication file. A text search can skip files containing binary bytes. Check the source before concluding that collection failed.
3. In Threat Hunting, remove the pinned Windows filter, select all agents or 000, and verify the date. Start with rule 5760 alone to reproduce the six-hit view.

```bash
sudo systemctl is-active ssh
sudo journalctl -u ssh --utc --since "2026-12-12 04:30:00 UTC" \
  --until "2026-12-12 04:34:00 UTC" -g 'Failed password|Accepted|Invalid user'
```

### 9.5 Wazuh alert analysis

At 04:31:55 UTC, sshd-session PID 7207 recorded a failed password for `ubantu` from 10.39.148.10 port 45044. The initial plan referenced an invalid username and rules 5710 or 5716. The indexed record names an existing lab account and ends at 5760.

### 9.6 Event correlation

The event belongs to manager 000. Filtering on agent 004 excluded it even though the index contained results. Compare source time, account, process, port and location before counting distinct attempts. T1110.001 and T1021.004 are alert annotations. This record establishes neither a successful login nor lateral movement.

**Selected fields from the archived document**

```text
Dec 12 04:31:55 ubantu sshd-session[7207]: Failed password for ubantu from 10.39.148.10 port 45044 ssh2
```

## 10. Incident Timeline

UTC unless specified. Undated entries refer to the alert date.

| Time | Observation | Interpretation |
|---|---|---|
| 04:23–04:27 | Manager and collector checks | The auth.log excerpt shows sudo activity and configuration lines 342–345. |
| 04:30:12, :19, :26 | PID 7190 | Three failed-password messages for invaliduser_soc_test. |
| 04:31:23, :27, :29 | PID 7203 | Three more invalid-user messages in a separate process. |
| 04:31:45, :50, :55 | PID 7207 | Three failed-password messages for ubantu on port 45044. |
| 04:31:55.650 | Expanded rule 5760 | The selected record originates from journald. |

## 11. Indicators and Observables

10.39.148.10 · destination account ubantu · PID 7207 · port 45044 · sshd-session

These are lab correlation values. Do not add them to a blocklist.

## 12. Detection Rule Analysis

The final rule 5760 describes an authentication failure. The raw message identifies the account. Rules 5710 and 5716 in the original plan are insufficient search filters for this sample.

[Detection catalog](../../rules/detection-catalog.md)

## 13. MITRE ATT&CK Mapping

T1110.001 and T1021.004 appear in the alert. Password rejection is consistent with a guessing test. Successful remote access and lateral movement remain unproven.

## 14. False Positive Assessment

An outdated service credential or typing error can cause repeated failures. Check session ownership and nearby successes. This test met the detector condition as intended.

## 15. Impact Assessment

Authentication was denied in the selected messages. The excerpt cannot rule out other sessions.

## 16. Recommended Incident Response

Check accepted sessions from the same source and account immediately before and after the failures. Confirm whether the analyst or an automation job owned the session. Escalate unexpected success after failures, multiple affected accounts or a source outside the approved lab.

[Response playbook](../../playbooks/ssh-brute-force-response.md) · recommendations only.

## 17. Detection Limitations

No raw export of all six hits exists. Neither distinct attempt count nor the ingestion path for every hit can be determined from the list.

## 18. Lessons Learned

Validate the target account and original timestamps before using a dashboard count to set a threshold.

## 19. Final Investigation Conclusion

The journal and Wazuh agree on the selected rejection. Close the exercise and retain a duplicate-input follow-up. The supplied evidence does not establish successful compromise.

## 20. References

[Case JSON](logs/alert.json) · [Validation matrix](../../validation/detection-test-matrix.md) · [Technical reference](https://attack.mitre.org/techniques/T1110/001/)

---

[Project index](../../README.md#investigations) · [All cases](../README.md) · [Previous case](../01-network-icmp-detection/README.md) · [Next case](../03-powershell-execution/README.md)
