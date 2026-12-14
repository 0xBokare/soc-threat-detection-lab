[Project index](../../README.md#investigations) · [Ticket SOC-001](../../incident-tickets/SOC-001.md) · [All cases](../README.md) · [Indexed alert](logs/alert.json) · [Response guide](../../playbooks/suspicious-network-activity.md)

# Investigation 001 — ICMP network detection

[Triage](#8-alert-triage) · [Timeline](#10-incident-timeline) · [Rule analysis](#12-detection-rule-analysis) · [Response](#16-recommended-incident-response) · [Conclusion](#19-final-investigation-conclusion)

## 1. Executive Summary

The Windows guest received five replies from Ubuntu. Suricata identified a matching echo request, but the Wazuh search also returned unrelated stream events. The signature ID distinguishes the ICMP traffic.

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

## 6. Controlled Lab Test

The operator ran `ping.exe -n 5 10.39.148.1` from the Windows guest. The summary shows five sent, five received and zero loss.

<details>
<summary>Figure 1 · Windows ping summary</summary>

![Windows reports five replies and zero loss.](evidence/01-windows-ping.png)

*Figure 1. Windows reports five replies and zero loss.*

</details>

## 7. Initial Alert Detection

Use the dashboard overview only as a health check. Open Threat Hunting, remove the endpoint filter and start with `rule.id:100005`. The 42 hits include unrelated traffic.

<details>
<summary>Figures 2–4 · Dashboard overview and mixed signature results</summary>

![The dashboard overview provides context for the selected time range.](evidence/02-overview.png)

*Figure 2. The dashboard overview provides context for the selected time range.*

![Threat Hunting shows the initial event population.](evidence/03-hunting-baseline.png)

*Figure 3. Threat Hunting shows the initial event population.*

![The rule search returns both ICMP and stream alerts.](evidence/04-icmp-results.png)

*Figure 4. The rule search returns both ICMP and stream alerts.*

</details>

## 8. Alert Triage

Use the following query in `wazuh-alerts-*` for the recorded time window.

```text
rule.id:"100005" AND data.alert.signature_id:"1000001" AND data.src_ip:"10.39.148.140"
```

The overview and broad hunting view include unrelated activity. After selecting `rule.id:100005` the 24-hour result contained 42 hits. At least four visible rows refer to stream retransmissions with SID 2210054. Filter on `data.alert.signature_id:"1000001"`, source, destination and time before counting echo requests. The decoded `data.alert.action` reads allowed, consistent with receipt of replies.

The flow shows 740 bytes toward the server and 666 toward the client. At the time of the alert, the flow counters recorded ten packets to the server and nine to the client. The difference alone cannot establish packet loss. The Windows summary is the appropriate evidence for the five-request command.

![The expanded document exposes the signature, addresses and ICMP type.](evidence/05-sid-1000001.png)

*Figure 5. The expanded document exposes the signature, addresses and ICMP type.*

## 9. Technical Investigation

| Check | Evidence |
|---|---|
| Sender | Windows host `10.39.148.140` sent the request. Ubuntu agent `000` reported it. |
| Destination | Ubuntu `10.39.148.1` received the packet on `enp0s3`. |
| Packet type | ICMP type `8`, code `0` identifies an IPv4 echo request. |

### EVE inspection

1. Confirm that the destination belongs to the lab and the Ubuntu sensor is listening on `enp0s3`.
2. The recorded Windows test used `ping.exe -n 5 10.39.148.1`. The console shows five sent, five received and zero loss.
3. On Ubuntu, inspect recent EVE records for the same source and signature. For historical review use the retained index or archived logs.

```bash
sudo tail -n 5000 /var/log/suricata/eve.json | jq -c '
  select(.event_type=="alert" and .alert.signature_id==1000001
    and .src_ip=="10.39.148.140") |
  {timestamp,in_iface,src_ip,dest_ip,icmp_type,alert}'
```

### Wazuh alert

The flow began at 03:42:05.083341 UTC. The sensor timestamp for the selected packet was 03:45:17.260169 UTC. Type 8 and code 0 identify an echo request. The packet action was allowed. Suricata severity 3 and Wazuh level 5 belong to separate scoring systems.

### Flow correlation

The selected flow already counted ten packets toward the server. The dashboard also covers multiple tests. The capture supports visibility between these hosts, but the packet cannot be assigned uniquely to one five-request command. Agent 000 identifies the sensor host. The Windows address sits in the network payload.

Correlate the sensor identity, `data.flow_id`, address pair and packet time together. The counter of packets to the server cannot substitute for the count of SID 1000001 alerts.

<details>
<summary>View the saved alert excerpt</summary>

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

</details>

## 10. Incident Timeline

Times are in UTC on December 12, 2026 unless otherwise marked.

| Time | Observation | Interpretation |
|---|---|---|
| Dec 9 · preflight | Kali to Ubuntu | Discover shows 11 hits in its selected hour. |
| Dec 12 · 03:42:05.083341 | Start of the selected EVE flow | The source is 10.39.148.140 for this run. |
| 03:45:13–17 | Five visible ICMP rows | The newest rows are about one second apart. |
| 03:45:17.260169 | Packet timestamp | Sensor reports an echo request on enp0s3. |
| 03:45:17.696 | Manager timestamp | The gap is about 436 ms, excluding any later indexing delay. |

## 11. Indicators and Observables

10.39.148.140 → 10.39.148.1 · enp0s3 · type 8/code 0 · SID 1000001 · flow 1483850831311661

## 12. Detection Rule Analysis

Suricata SID 1000001 tests request type 8. The Wazuh level-5 mapping also handles other signatures. Its original XML was unavailable.

[Detection catalog](../../rules/detection-catalog.md)

## 13. MITRE ATT&CK Mapping

A single-host connectivity test lacks evidence of remote system enumeration. T1018 would require a discovery objective supported by a wider pattern.

## 14. False Positive Assessment

Monitoring checks generate the same packets. Compare the sender with the monitoring inventory.

## 15. Impact Assessment

The packet was allowed. The provided traffic shows connectivity and no demonstrated disruption.

## 16. Recommended Incident Response

**Escalation decision** — Close at L1. Reopen if destination breadth or service impact falls outside the agreed connectivity check.

Health checks and troubleshooting generate this traffic routinely. Compare the sender with monitoring inventory and examine destination counts over time. Investigate unexpected breadth or sustained volume. A single request provides insufficient evidence for a discovery technique or an intrusion.

[Response playbook](../../playbooks/suspicious-network-activity.md) · recommendations only.

## 17. Detection Limitations

No packet capture links a particular console request to this exact event. The sensor only observed traffic available on the Ubuntu interface.

## 18. Lessons Learned

Count signatures inside the relevant time window. Counting every rule 100005 match would include stream alerts and overstate the number of pings.

## 19. Final Investigation Conclusion

The ping completed successfully. The saved alert confirms that Suricata and Wazuh captured the expected traffic. The available records do not tie the selected packet to a particular sequence number.

## 20. References

[Case JSON](logs/alert.json) · [Validation matrix](../../validation/detection-test-matrix.md) · [Technical reference](https://attack.mitre.org/techniques/T1018/)

---

[Project index](../../README.md#investigations) · [All cases](../README.md) · [Next case](../02-ssh-authentication-failures/README.md)
