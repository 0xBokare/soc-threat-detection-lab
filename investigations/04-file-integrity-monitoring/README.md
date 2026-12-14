[Project index](../../README.md#investigations) · [All cases](../README.md) · [Indexed alert](logs/alert.json) · [Response guide](../../playbooks/unauthorized-file-modification.md)

# Investigation 004 — File integrity monitoring

[Triage](#8-alert-triage) · [Timeline](#10-incident-timeline) · [Rule analysis](#12-detection-rule-analysis) · [Response](#16-recommended-incident-response) · [Conclusion](#19-final-investigation-conclusion)

## 1. Executive Summary

Wazuh reported the new test file immediately through real-time monitoring. The captured digest matches the exact marker text with one trailing newline.

## 2. Incident Information

| Field | Value |
|---|---|
| Incident ID | SOC-004 |
| Alert time, UTC | 2026-12-13T04:50:32.285Z |
| Severity | Wazuh level 5 |
| Classification | Filesystem change |
| Status | Closed · lab exercise |
| Disposition | Expected detection of authorized activity |
| Rule | 554 · File added to the system. |
| Index | wazuh-alerts-4.x-2026.12.13 |
| Document ID | 4ki9baIBWb_Q3JFXDASY |

## 3. Investigation Objective

Did the manager observe a new file in real time and did its content match the test marker?

## 4. Lab Environment

The monitored host was the Ubuntu manager, ID 000. Windows enrollment was a health check only.

![The original schedule was 43,200 seconds.](evidence/01-scheduled-policy.png)

*Figure 1. The original schedule was 43,200 seconds.*

![The manager service was running.](evidence/02-manager-health.png)

*Figure 2. The manager service was running.*

![The inventory distinguishes 000 from 004.](evidence/03-agent-inventory.png)

*Figure 3. The inventory distinguishes 000 from 004.*

![The operator preserved the previous configuration.](evidence/04-backup.png)

*Figure 4. The operator preserved the previous configuration.*

![The service remained active after the real-time change.](evidence/05-realtime-policy.png)

*Figure 5. The service remained active after the real-time change.*

## 5. Relevant Log Sources

Syscheck records baseline and real-time changes. The file listing confirms size and owner. The alert supplies the path and digest.

Reporter **ubantu (000)** · location `syscheck` · decoder `syscheck_new_entry`.

## 6. Controlled Attack Simulation

The operator wrote a single test marker to `/etc/soc-fim-new-test.txt`. The listing shows 47 bytes including the trailing newline.

![The marker file is 47 bytes long.](evidence/06-create-marker.png)

*Figure 6. The marker file is 47 bytes long.*

## 7. Initial Alert Detection

Search for the full path under 000 and locate rule 554 among neighboring sudo records. Open the document to confirm the action.

![The manager emitted rule 554.](evidence/07-local-alert.png)

*Figure 7. The manager emitted rule 554.*

![The dashboard lists file addition alongside sudo activity.](evidence/08-dashboard-row.png)

*Figure 8. The dashboard lists file addition alongside sudo activity.*

## 8. Alert Triage

Focused search for the captured window in `wazuh-alerts-*`

```text
agent.id:"000" AND rule.id:"554" AND syscheck.path:"/etc/soc-fim-new-test.txt"
```

The initial policy had monitoring enabled, startup scan enabled, alerts for new files enabled and auto-ignore disabled. Line 148 initially combined /etc with /usr/bin and /usr/sbin. The revised configuration shows the real-time attribute on /etc alone. Existing scheduled paths and ignore entries remain relevant when interpreting a missing alert.

The captured dashboard also shows level-3 rule 5402 for successful sudo activity. These rows provide administrative context. Expand the level-5 event and confirm `syscheck.event` and the exact path. The file’s mtime has only second precision, so it cannot support a precise millisecond detection latency calculation.

![The document records the added action.](evidence/09-file-details.png)

*Figure 9. The document records the added action.*

## 9. Technical Investigation

### 9.1 Monitored host

The local manager supplied the file event.

### 9.2 Protected directory

The policy separated /etc from scheduled binary directories.

### 9.3 File identity

The digest check below includes a newline.

### 9.4 Digest and manager inspection

1. Inspect the existing Syscheck policy. The scheduled frequency was 43,200 seconds. Record manager health and save a backup before separating `/etc` from the scheduled paths.
2. Follow the [configuration guide](../../docs/11-log-source-integration.md). Confirm the manager is active and the real-time watch has initialized.
3. The lab created `/etc/soc-fim-new-test.txt` with the text below. Recalculate the expected digest without touching the monitored file.

```bash
printf '%s\n' 'SOC_FIM_NEW_FILE_001 - New file detection test' | sha256sum
sudo jq -c 'select(.syscheck.path=="/etc/soc-fim-new-test.txt") |
  {timestamp,rule_id:.rule.id,event:.syscheck.event,mode:.syscheck.mode,
   digest:.syscheck.sha256_after}' /var/ossec/logs/alerts/alerts.json
```

### 9.5 Wazuh alert

The event type is `added`, mode `realtime`, owner and group `root`, permissions `rw-r--r--`, size 47 bytes and inode 401141. The expected SHA-256 is `8fc3c799c69cec3c21272d2243cd614e214a296dc2a9019867923f8b690d7524`. A shorter path in an early search omitted `-new` and would miss this event.

### 9.6 Change correlation

The digest corroborates the content described in the notes. Ownership alone cannot identify the creating process or operator. Only the addition is evidenced here. Modification, deletion and actor attribution require separate evidence.

**Selected fields from the archived document**

```json
{
  "uname_after": "root",
  "mtime_after": "2026-12-13T04:50:32",
  "size_after": "47",
  "gid_after": "0",
  "mode": "realtime",
  "path": "/etc/soc-fim-new-test.txt",
  "sha1_after": "9e045d210aeb67563d99cb96f68849aee9c55f57",
  "gname_after": "root",
  "uid_after": "0",
  "perm_after": "rw-r--r--",
  "event": "added",
  "md5_after": "6729d8f33d120ccb917ae9526ad24e00",
  "sha256_after": "8fc3c799c69cec3c21272d2243cd614e214a296dc2a9019867923f8b690d7524",
  "inode_after": 401141
}
```

## 10. Incident Timeline

UTC unless specified. Undated entries refer to the alert date.

| Time | Observation | Interpretation |
|---|---|---|
| 03:35:56 | Manager active | Status shows a service override file. Its settings are not visible. |
| 04:37 | Backup recorded | ossec.conf.backup-fim was 9,688 bytes, owned by root. |
| Before 04:50 | Policy changed | The /etc entry was separated and the native test preceded restart. |
| 04:50:32 | Creation on disk | The listing shows a 47-byte root-owned file. |
| 04:50:32.285 | Manager event 554 | Dashboard row appears at 10:20:32 IST. |

## 11. Indicators and Observables

/etc/soc-fim-new-test.txt · root:root · inode 401141 · 47 bytes · realtime · added

These are lab correlation values. Do not add them to a blocklist.

## 12. Detection Rule Analysis

The exported record identifies 554 for a new entry. Compare with a separate modification test before claiming overwrite coverage.

[Detection catalog](../../rules/detection-catalog.md)

## 13. MITRE ATT&CK Mapping

No technique assigned. The object was an inert test marker. The addition alone cannot establish persistence or defense impairment.

## 14. False Positive Assessment

Legitimate package changes can add files under /etc. Check the change ticket and package transaction history. This test met the detector condition as intended.

## 15. Impact Assessment

The controlled change created one marker. No evidence shows a service consumed it or that a protected configuration was replaced.

## 16. Recommended Incident Response

For an unexplained addition, preserve metadata and compare the path with change tickets, package logs and audit records. Prioritize files consumed by privileged services. Remove a test file only after verifying its path, ownership and digest and retaining the evidence.

[Response playbook](../../playbooks/unauthorized-file-modification.md) · recommendations only.

## 17. Detection Limitations

Neither who-data attribution nor subsequent modification or deletion is captured. Ownership alone cannot identify the writer.

## 18. Lessons Learned

Preserve the exact path, mode and digest. Recalculate the expected bytes before attributing a changed hash to an attacker.

## 19. Final Investigation Conclusion

Real-time addition monitoring worked for the selected file. Keep modification and deletion coverage open for separate tests. The supplied evidence does not establish successful compromise.

## 20. References

[Case JSON](logs/alert.json) · [Validation matrix](../../validation/detection-test-matrix.md) · [Technical reference](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html)

---

[Project index](../../README.md#investigations) · [All cases](../README.md) · [Previous case](../03-powershell-execution/README.md) · [Next case](../05-custom-detection/README.md)
