[Project index](../../README.md#investigations) · [All cases](../README.md) · [Indexed alert](logs/alert.json) · [Response guide](../../playbooks/suspicious-network-activity.md)

# Investigation 001 — ICMP network detection

[Triage](#8-alert-triage) · [Timeline](#10-incident-timeline) · [Rule analysis](#12-detection-rule-analysis) · [Response](#16-recommended-incident-response) · [Conclusion](#19-final-investigation-conclusion)

## 1. Executive Summary

The Windows guest received five replies from Ubuntu. Suricata identified an echo request on the Ubuntu interface, and Wazuh indexed the signature with both addresses intact.

## 2. Incident Information

| Field | Value |
|---|---|
| Incident ID | SOC-001 |
| Alert time, UTC | 2026-12-12T03:45:17.696Z |
| Severity | Wazuh level 5 |
| Classification | Network packet |
| Status | Closed · lab exercise |
| Disposition | Expected detection of authorized activity |
| Rule | 100005 · Suricata Alert - LOCAL ICMP Echo Request Detected. Signature ID: 1000001. |
| Index | wazuh-alerts-4.x-2026.12.12 |
| Document ID | zWpaaKIBkhUL4xIi8rQk |

## 3. Investigation Objective

Which records represent echo requests from Windows when several signatures share the same Wazuh rule?

## 4. Lab Environment

Windows 10 sent echo requests to Ubuntu on the bridged lab network. Ubuntu hosted the sensor and manager.

See the [verified network layout](../../docs/04-network-configuration.md).

## 5. Relevant Log Sources

The ping summary measures replies. EVE records a sensor decision. The indexed document retains the EVE signature, network tuple and timestamps.

Reporter **ubantu (000)** · location `/var/log/suricata/eve.json` · decoder `json`.

## 6. Controlled Attack Simulation

The operator ran `ping.exe -n 5 10.39.148.1` from the Windows guest. The summary shows five sent, five received and zero loss.

![Windows reports five replies and zero loss.](evidence/01-windows-ping.png)

*Figure 1. Windows reports five replies and zero loss.*

## 7. Initial Alert Detection

Use the dashboard overview only as a health check. Open Threat Hunting, remove the endpoint filter and start with `rule.id:100005`. The 42 hits include unrelated traffic.

![The dashboard overview provides context for the selected time range.](evidence/02-overview.png)

*Figure 2. The dashboard overview provides context for the selected time range.*

![Threat Hunting shows the initial event population.](evidence/03-hunting-baseline.png)

*Figure 3. Threat Hunting shows the initial event population.*

![The rule search returns both ICMP and stream alerts.](evidence/04-icmp-results.png)

*Figure 4. The rule search returns both ICMP and stream alerts.*

## 8. Alert Triage

Focused search for the captured window in `wazuh-alerts-*`

```text
rule.id:"100005" AND data.alert.signature_id:"1000001" AND data.src_ip:"10.39.148.140"
```

The overview and broad hunting view include unrelated activity. After selecting `rule.id:100005` the 24-hour result contained 42 hits. At least four visible rows refer to stream retransmissions with SID 2210054. Filter on `data.alert.signature_id:"1000001"`, source, destination and time before counting echo requests. The decoded `data.alert.action` reads allowed, consistent with receipt of replies.

The flow shows 740 bytes toward the server and 666 toward the client. The packet counts of ten and nine reflect a snapshot taken while the request was in flight. A difference of one at this point cannot establish packet loss. The Windows summary is the appropriate evidence for the five-request command.

![The expanded document exposes the signature, addresses and ICMP type.](evidence/05-sid-1000001.png)

*Figure 5. The expanded document exposes the signature, addresses and ICMP type.*

## 9. Technical Investigation

### 9.1 Sender and sensor

The EVE sender differs from the local reporting agent.

### 9.2 Destination

Destination 10.39.148.1 is the sensor itself.

### 9.3 Traffic type

An echo request has no target user. Review type and code.

### 9.4 EVE inspection

1. Confirm that the destination belongs to the lab and the Ubuntu sensor is listening on `enp0s3`.
2. The recorded Windows test used `ping.exe -n 5 10.39.148.1`. The console shows five sent, five received and zero loss.
3. On Ubuntu, inspect recent EVE records for the same source and signature. For historical review use the retained index or archived logs.

```bash
sudo tail -n 5000 /var/log/suricata/eve.json | jq -c '
  select(.event_type=="alert" and .alert.signature_id==1000001
    and .src_ip=="10.39.148.140") |
  {timestamp,in_iface,src_ip,dest_ip,icmp_type,alert}'
```

### 9.5 Wazuh alert

The flow began at 03:42:05.083341 UTC. The selected packet arrived at 03:45:17.260169 UTC. Type 8 and code 0 identify an echo request. The packet action was allowed. Suricata severity 3 and Wazuh level 5 belong to separate scoring systems.

### 9.6 Flow correlation

The selected flow already counted ten packets toward the server. The dashboard also covers multiple tests. The capture supports visibility between these hosts, but the packet cannot be assigned uniquely to one five-request command. Agent 000 identifies the sensor host. The Windows address sits in the network payload.

**Selected fields from the archived document**

```json
{
  "src_ip": "10.39.148.140",
  "dest_ip": "10.39.148.1",
  "icmp_type": "8",
  "in_iface": "enp0s3",
  "alert": {
    "severity": "3",
    "signature_id": "1000001",
    "rev": "1",
    "gid": "1",
    "signature": "LOCAL ICMP Echo Request Detected",
    "action": "allowed"
  }
}
```

## 10. Incident Timeline

UTC unless specified. Undated entries refer to the alert date.

| Time | Observation | Interpretation |
|---|---|---|
| Dec 9 · preflight | Kali to Ubuntu | Discover shows 11 hits in its selected hour. |
| Dec 12 · 03:42:05.083341 | Start of the selected EVE flow | The source is 10.39.148.140 for this run. |
| 03:45:13–17 | Five visible ICMP rows | The newest rows are about one second apart. |
| 03:45:17.260169 | Packet timestamp | Sensor reports an echo request on enp0s3. |
| 03:45:17.696 | Manager timestamp | The gap is about 436 ms, excluding any later indexing delay. |

## 11. Indicators and Observables

10.39.148.140 → 10.39.148.1 · enp0s3 · type 8/code 0 · SID 1000001 · flow 1483850831311661

These are lab correlation values. Do not add them to a blocklist.

## 12. Detection Rule Analysis

Suricata SID 1000001 tests request type 8. The Wazuh level-5 mapping also handles other signatures. Its original XML was unavailable.

[Detection catalog](../../rules/detection-catalog.md)

## 13. MITRE ATT&CK Mapping

A single-host connectivity test lacks evidence of remote system enumeration. T1018 would require a discovery objective supported by a wider pattern.

## 14. False Positive Assessment

Monitoring checks generate the same packets. Compare the sender with the monitoring inventory. This test met the detector condition as intended.

## 15. Impact Assessment

The packet was allowed. The provided traffic shows connectivity and no demonstrated disruption.

## 16. Recommended Incident Response

Health checks and troubleshooting generate this traffic routinely. Compare the sender with monitoring inventory and examine destination counts over time. Investigate unexpected breadth or sustained volume. A single request provides insufficient evidence for a discovery technique or an intrusion.

[Response playbook](../../playbooks/suspicious-network-activity.md) · recommendations only.

## 17. Detection Limitations

No packet capture links a particular console request to this exact event. The sensor only observed traffic available on the Ubuntu interface.

## 18. Lessons Learned

Count signatures inside the relevant time window. A rule ID shared by stream and ICMP events overstates the number of pings.

## 19. Final Investigation Conclusion

The sensor and SIEM preserved the expected request fields. Close as a successful connectivity check. The supplied evidence does not establish successful compromise.

## 20. References

[Case JSON](logs/alert.json) · [Validation matrix](../../validation/detection-test-matrix.md) · [Technical reference](https://attack.mitre.org/techniques/T1018/)

---

[Project index](../../README.md#investigations) · [All cases](../README.md) · [Next case](../02-ssh-authentication-failures/README.md)
