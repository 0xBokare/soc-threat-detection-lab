[Lab guide](../README.md#lab-guide) · [Previous](13-dashboard-configuration.md) · [Next](15-limitations-and-improvements.md)

# 14 · Troubleshooting

The links below pair symptoms with diagnostic checks and the evidence available after recovery. When the exact repair is unknown, the entry says so. Use archived logs for historical dates.

| Area | Symptom |
|---|---|
| Services | [Manager timeout](#1-manager-startup-timeout) · [Dashboard unavailable](#2-dashboard-server-not-ready) |
| Network | [Missing Suricata alerts](#3-suricata-alerts-missing) · [Invalid EVE JSON](#4-invalid-eve-json) |
| Windows | [Missing Sysmon records](#5-sysmon-records-missing) · [Agent connectivity](#6-agent-connectivity-and-identity) |
| SSH | [Empty search](#7-dashboard-shows-zero-ssh-hits) · [Duplicate alerts](#8-custom-rule-selection-and-duplicate-alerts) · [Check the index](#read-only-index-cross-check) |
| Files | [Missing file integrity alert](#9-missing-fim-alert) |

## 1. Manager startup timeout

**Symptom** — systemd reported a timed-out start while processes remained visible.

**Root cause** — Unconfirmed. The Wazuh installation assistant warned about operating system compatibility and skipped hardware checks. The later status shows a service override, but its content is unknown.

```bash
systemctl status wazuh-manager --no-pager
sudo systemctl cat wazuh-manager
sudo journalctl -u wazuh-manager -b -n 80
free -h
df -h /
```

**Resolution and evidence** — A later status showed active since 03:35:56 UTC on December 13. The exact corrective change was not captured. For recurrence, inspect the first failing daemon and test configuration before a controlled restart. [View capture](../investigations/04-file-integrity-monitoring/evidence/02-manager-health.png)

**Prevention** — Retain unit overrides, startup duration and memory pressure measurements.

## 2. Dashboard server not ready

**Symptom** — The browser could reach the service but the interface was still initializing.

**Root cause** — Unconfirmed. The archive cannot distinguish delayed indexer readiness from a certificate or dashboard dependency issue.

```bash
systemctl status wazuh-indexer wazuh-dashboard filebeat --no-pager
sudo journalctl -u wazuh-indexer -u wazuh-dashboard -n 60
sudo filebeat test output
```

**Resolution and evidence** — The overview later rendered. Check the configured indexer endpoint, TLS trust and resource availability before changing anything. No specific repair is proven. [View capture](../screenshots/02-wazuh/03-first-overview.png)

**Prevention** — Verify dependency readiness after each cold start.

## 3. Suricata alerts missing

**Symptom** — The analyst could ping Ubuntu without initially seeing expected Wazuh events.

**Root cause** — Unconfirmed. Interface selection, rule loading and collector scope were separate possibilities.

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo grep -an "LOCAL ICMP" /var/log/suricata/eve.json | tail -n 3
sudo grep -n "eve.json" /var/ossec/etc/ossec.conf
```

**Resolution and evidence** — The working chain used enp0s3, HOME_NET 10.39.148.0/24, SID 1000001 and JSON collection. Discover later showed Kali traffic and the formal case showed Windows traffic. [View capture](../screenshots/03-suricata/01-suricata-discover-preflight.png)

**Prevention** — Verify the EVE record before changing a Wazuh rule.

## 4. Invalid EVE JSON

**Symptom** — A full-file jq check failed near line 4714, column 375.

**Root cause** — The parser rejected input. The original line and the reason for the invalid bytes were not retained.

```bash
sudo sed -n "4714p" /var/log/suricata/eve.json | jq -e .
sudo tail -n 20 /var/log/suricata/eve.json | jq -c .event_type
```

**Resolution and evidence** — Preserve the original generation. Check new completed lines separately. Later valid alerts prove ingestion resumed or continued for some data. Repair of the historical file is unverified. [View capture](../investigations/01-network-icmp-detection/evidence/05-sid-1000001.png)

**Prevention** — Track malformed rows during rotation. Never silently discard failures from volume reports.

## 5. Sysmon records missing

**Symptom** — Windows was enrolled but an expected process was initially absent from search.

**Root cause** — Unconfirmed. The schema mismatch is documented. Successful service startup does not link that warning to missing results.

```powershell
Get-Service WazuhSvc,Sysmon64
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5
```

**Resolution and evidence** — The operator restarted WazuhSvc and verified the marker locally and in Discover. The December 12 case then confirmed a new process under agent 004. [View capture](../screenshots/04-sysmon/05-sysmon-indexed-marker.png)

**Prevention** — Verify the effective subscription and generate a fresh marker after each policy change.

## 6. Agent connectivity and identity

**Symptom** — An early lookup of agent 001 failed and only the local manager was listed.

**Root cause** — The lookup used an unregistered ID. The cause of any earlier enrollment failure remains unresolved.

```bash
sudo /var/ossec/bin/agent_control -lc
sudo ss -lntp | grep -E ":1514|:1515"
```

**Resolution and evidence** — The later inventory shows 004 active in Lab-1. Use the current ID, verify keepalive and compare agent logs with manager registration events. [View capture](../screenshots/02-wazuh/09-endpoint-active.png)

**Prevention** — Record name, ID and registration time after each enrollment.

## 7. Dashboard shows zero SSH hits

**Symptom** — An index query returned six hits while Threat Hunting appeared empty.

**Root cause** — Confirmed scope mismatch. The active Windows filter excluded manager-local events.

```bash
sudo jq -c 'select(.rule.id=="5760") | [.timestamp,.agent.id,.location]' /var/ossec/logs/alerts/alerts.json | tail
```

**Resolution and evidence** — Removing the Windows filter and applying the rule search to the manager exposed six documents in the captured window. [View capture](../investigations/02-ssh-authentication-failures/evidence/06-six-results.png)

**Prevention** — Start with an absolute date and all agents. Pin a filter only after checking reporter identity.

## 8. Custom rule selection and duplicate alerts

**Symptom** — The baseline ended at 5760, but the new rule used 5716. One denial yielded two custom records.

**Root cause** — The two cases used different source records. The custom rule explicitly requires parent 5716. Overlapping journal and file collection could explain the paired alerts, but the second location is unverified.

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-logtest
```

**Resolution and evidence** — The recorded level-10 match establishes the positive case. Compare both raw locations and decoder paths before concluding that the stream is deduplicated. [View capture](../investigations/05-custom-detection/evidence/02-paired-alerts.png)

**Prevention** — Maintain a unique ID register, test negative inputs and normalize duplicate events before counting.

## 9. Missing FIM alert

**Symptom** — A search yielded no matching test file.

**Root cause** — The original policy was scheduled and an early query omitted -new from the filename. Their individual contributions are uncertain.

```bash
sudo grep -n "directories" /var/ossec/etc/ossec.conf
sudo /var/ossec/bin/wazuh-syscheckd -t
sudo grep -F "/etc/soc-fim-new-test.txt" /var/ossec/logs/alerts/alerts.json | tail
```

**Resolution and evidence** — The operator enabled real-time /etc monitoring, restarted the manager and verified the exact marker path locally and on the dashboard. [View capture](../investigations/04-file-integrity-monitoring/evidence/07-local-alert.png)

**Prevention** — Check baseline completion, directory scope, exclusions and event type before repeating the test.

## Read-only index cross-check

In an authorized indexer Dev Tools console, restrict the query to the recorded date. This reproduces the SSH investigation’s index check if the historical index still exists.

```text
GET wazuh-alerts-4.x-2026.12.12/_search
{
  "size": 10,
  "track_total_hits": true,
  "query": {"term": {"rule.id": "5760"}},
  "_source": ["timestamp","agent.id","location","data.srcip","data.dstuser","full_log"],
  "sort": [{"timestamp": {"order": "desc"}}]
}
```

The original search returned six documents. If the index contains them and Threat Hunting does not, compare the browser time zone and all active filters. If only the manager file has the event, review `sudo filebeat test output` and `sudo journalctl -u filebeat -n 50`. If neither contains it, return to the raw source and decoder.

---

[Lab guide](../README.md#lab-guide) · [Previous](13-dashboard-configuration.md) · [Next](15-limitations-and-improvements.md)
