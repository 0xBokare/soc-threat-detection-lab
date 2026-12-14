[Project index](../../README.md#investigations) · [All cases](../README.md) · [Indexed alert](logs/alert.json) · [Response guide](../../playbooks/ssh-brute-force-response.md)

# Investigation 005 — Custom SSH detection

[Triage](#8-alert-triage) · [Timeline](#10-incident-timeline) · [Rule analysis](#12-detection-rule-analysis) · [Response](#16-recommended-incident-response) · [Conclusion](#19-final-investigation-conclusion)

## 1. Executive Summary

The local SSH rule raised a level-10 alert for the designated Kali address. One recorded test produced two alert documents 80 milliseconds apart.

## 2. Incident Information

| Field | Value |
|---|---|
| Incident ID | SOC-005 |
| Alert time, UTC | 2026-12-14T03:27:24.776Z |
| Severity | Wazuh level 10 |
| Classification | Local policy match |
| Status | Closed · lab exercise |
| Disposition | Expected detection of authorized activity |
| Rule | 100200 · SOC CUSTOM: SSH authentication failure from Kali test host. |
| Index | wazuh-alerts-4.x-2026.12.14 |
| Document ID | EZeXcqIB2y65TS45RsHF |

## 3. Investigation Objective

Did the custom rule select the known source and how should the paired documents be counted?

## 4. Lab Environment

Kali was the designated source. Ubuntu handled the rejection and evaluated the local rule in the manager.

See the [verified network layout](../../docs/04-network-configuration.md).

## 5. Relevant Log Sources

The editor establishes the conditions. The terminal shows two manager timestamps. The exported file alert provides the original sshd message.

Reporter **ubantu (000)** · location `/var/log/auth.log` · decoder `sshd`.

![The local rule specifies parent 5716 and the Kali address.](evidence/01-rule-xml.png)

*Figure 1. The local rule specifies parent 5716 and the Kali address.*

## 6. Controlled Attack Simulation

The recorded test contains one controlled denial. The analyst compared the event to a source-specific rule already added beside 100001.

![One controlled denial appears alongside two manager alerts.](evidence/02-paired-alerts.png)

*Figure 2. One controlled denial appears alongside two manager alerts.*

## 7. Initial Alert Detection

Select manager 000, search for rule 100200 and compare the two hits to the terminal timestamps. Expand the earlier result.

![The dashboard lists two custom alerts.](evidence/03-custom-results.png)

*Figure 3. The dashboard lists two custom alerts.*

## 8. Alert Triage

Focused search for the captured window in `wazuh-alerts-*`

```text
rule.id:"100200" AND data.srcip:"10.39.148.10"
```

The split terminal shows a single controlled denial and two manager outputs. The first event’s `firedtimes` equals one even though two documents appear in the result set. Use the original event identity to reconcile the pair. The correct case disposition is one documented test with two records and a probable duplicate collection path.

To complete the attribution, export the second record and compare the source account, port, PID, message and time. If they agree across different locations, group them for counting and preserve both documents. If the records differ, retain separate entries and investigate the second source. No successful login is established by these data.

![The first alert records the file path of the log source and level 10.](evidence/04-custom-detail.png)

*Figure 4. The first alert records the file path of the log source and level 10.*

## 9. Technical Investigation

### 9.1 Source IP analysis

10.39.148.10 matches the reviewed rule condition.

### 9.2 Destination host analysis

The host ubantu processed the event locally.

### 9.3 Targeted account analysis

The rejection concerned ubantu, as recorded in full_log.

### 9.4 Authentication log analysis

1. Review local rule 100001 and preserve it. The lab added [rule 100200](../../rules/wazuh/local_rules.xml) with parent 5716 and source 10.39.148.10.
2. Use the [offline replay procedure](../../docs/12-detection-engineering.md) to check the parent and compare a different source address.
3. Compare the manager output with the dashboard. Include the location and raw log so that two collection paths can be distinguished.

```bash
sudo jq -c 'select((.rule.id|tostring)=="100200") |
  {timestamp,location,level:.rule.level,src:.data.srcip,
   port:.data.srcport,user:.data.dstuser,full_log}' \
  /var/ossec/logs/alerts/alerts.json | tail -n 10
```

### 9.5 Wazuh alert analysis

The auth.log message at 03:27:24.366716 UTC identifies sshd-session PID 5096, target `ubantu` and client port 57034. The first alert arrived at .776 and the second at .856. The notes attribute the pair to auth.log and journald. Only the file document is expanded, so the second location remains unverified.

### 9.6 Event correlation

The parent condition checks the same event. No frequency or time window appears in the rule. T1110 is a context tag and the elevated score reflects the local policy. The earlier case ended at 5760. Replay the raw line on the target ruleset to verify the actual chain.

**Selected fields from the archived document**

```text
2026-12-14T03:27:24.366716+00:00 ubantu sshd-session[5096]: Failed password for ubantu from 10.39.148.10 port 57034 ssh2
```

## 10. Incident Timeline

UTC unless specified. Undated entries refer to the alert date.

| Time | Observation | Interpretation |
|---|---|---|
| Before test | Rule editor | 100001 remains present and 100200 specifies 5716 and the Kali address. |
| 03:27:24.366716 | Source message | The file record identifies PID 5096 and source port 57034. |
| 03:27:24.776 | First manager timestamp | The exported document matches this record. |
| 03:27:24.856 | Second manager timestamp | The terminal output omits the location for this result. |
| 08:57:24 IST | Dashboard pair | Two level-10 rows are visible in the 24-hour search. |

## 11. Indicators and Observables

10.39.148.10 · source port 57034 · PID 5096 · account ubantu · level 10 · 100200

These are lab correlation values. Do not add them to a blocklist.

## 12. Detection Rule Analysis

Rule 100200 requires 5716 on the same event and a matching source. There is no frequency setting. The earlier 5760 case cannot establish this event’s ancestry.

[Detection catalog](../../rules/detection-catalog.md)

## 13. MITRE ATT&CK Mapping

T1110 is the local rule annotation. A source match on one event cannot demonstrate a brute-force campaign.

## 14. False Positive Assessment

A reused DHCP lease could assign the lab address to another host. Verify lease ownership and compare input locations. This test met the detector condition as intended.

## 15. Impact Assessment

The recorded access was rejected. A possible duplicate can inflate alert counts and trigger premature escalation.

## 16. Recommended Incident Response

Verify address ownership before attributing an event to Kali. Reassigned addresses and shared gateways can mislead. Compare both original messages before grouping them. Require repeated distinct failures or supporting evidence before escalating as suspected brute force.

[Response playbook](../../playbooks/ssh-brute-force-response.md) · recommendations only.

## 17. Detection Limitations

The second raw document and different-source control are unavailable. Address ownership can change across leases.

## 18. Lessons Learned

Validate a parent rule against the live decoder path. Never infer a threshold simply from level 10 or two nearby timestamps.

## 19. Final Investigation Conclusion

The positive source match is supported. Close the test while keeping duplicate attribution and negative-control testing open. The supplied evidence does not establish successful compromise.

## 20. References

[Case JSON](logs/alert.json) · [Validation matrix](../../validation/detection-test-matrix.md) · [Technical reference](https://attack.mitre.org/techniques/T1110/)

---

[Project index](../../README.md#investigations) · [All cases](../README.md) · [Previous case](../04-file-integrity-monitoring/README.md)
