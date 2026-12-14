[Matrix](detection-test-matrix.md) · [Deployment prerequisites](../configurations/examples/README.md) · [Evidence policy](../SECURITY.md)

# Manual validation on an isolated clone

**Current status** — Native and new live tests are **NOT RUN**. The procedures below give expected outcomes. Never use real credentials to generate failures. Never run the proposed checks against public systems. No test requires a malicious payload or a change to a real access policy.

## Prepare a run

1. Use an authorized, disconnected snapshot with one manager and one Windows endpoint. Follow the [merge and health checks](../configurations/examples/README.md#native-checks-and-health). Record the guest addresses, UTC offsets, exact binary versions, rule and configuration hashes and a run ID. Keep the source tree read-only.
2. Create a restricted run directory outside Git. Record each input and control, expected rule, actual rule, exit status, start and end UTC, operator observations and filenames. Keep a baseline snapshot, then enable one candidate family at a time on a separate clone.
3. Use **PASS** only for an executed check with matching retained evidence. Use **FAIL** for an observed mismatch, **NOT RUN** for pending work, **BLOCKED** for an unmet prerequisite and **EVIDENCE UNAVAILABLE** for a missing historic artifact. Keep engine results separate from delivery results.
4. For delivery, verify the source event, manager record in `/var/ossec/logs/alerts/alerts.json` and full indexed JSON in `wazuh-alerts-*`. Capture the absolute time range, agent, filters and document detail. For a negative control retain proof that input arrived, an unfiltered baseline and a scoped zero-result search after normal ingestion catches up. A silent collector cannot pass a negative control.

Copy [the seven blank native records](native-tests.json) outside the checkout before testing. The source SHA-256 covers the checked-in rule file. Record the actual engine version and hash the effective configuration separately. For multiple files, hash a sorted inventory of their digests and preserve the inventory with the run. For each positive and control record UTC, actual selection, relevant fields, test status and private evidence paths. Use separate copies if outcomes differ. Keep absent observations null. A competing winner or a missing input is a reason to investigate.

## SSH without login attempts

**Source policy.** Start a fresh `sudo /var/ossec/bin/wazuh-logtest` with the archived rule installed on the clone. Paste just the raw message returned by the following command from the project root.

```bash
jq -r '._source.full_log' investigations/05-custom-detection/logs/alert.json
```

Expect a decoded `srcip` of `10.39.148.10` and a target of 100200 at level 10. In a fresh session replace only that address in the pasted copy with `192.0.2.44`. Expect no 100200. Keep the decoder, all available parent information and final selection. If the installed hierarchy selects 5760 instead, record the discrepancy and preserve the original.

**Correlation.** The [six input lines](fixtures/ssh-logtest.txt) are entirely synthetic text for logtest. They represent no real login. With the experimental SSH pair loaded, submit the first five lines individually within 120 seconds in one session, then the last within 300 seconds. Check 5760 on early lines, target 100210 at the fifth failure and 100211 on the 5715 success. Record input order, agent identity and actual elapsed time. Pasted timestamps alone may not control correlation clocks.

Repeat in fresh sessions with only four failures, with a different final success address and with the success delayed more than 300 seconds after the cluster. Expect no 100211 in each. Keep the session open for a second cluster, then replay in a fresh session. Compare the first matching row and subsequent suppression or reset. Capture whether another rule takes precedence and whether agent and source match. Do not assume a restart based on pasted timestamps. For a delivery test use approved retained SSH input on a dedicated disposable log source with the same decoder and a documented test location. Do not append to system authentication logs. If no such replay facility exists, mark delivery **BLOCKED**.

**Historical reconciliation.** Export all six 5760 documents from December 12 and both 100200 documents from December 14 if still retained. Use the [original windows](../threat-hunting/wazuh-dashboard-queries.md). For each export record `_index`, `_id`, Wazuh `id`, `location`, `full_log`, UTC source time, host, PID, source address, port, account and outcome. Compare with original journal and file records. Preserve both rows and document conflicts. Equal timestamps or matching keys alone do not resolve identity. Replays cannot recover absent originals.

Compare one search window at a time in a private directory. The [read-only utility](reconcile_ssh.py) accepts individual Wazuh JSON documents, lists, JSON Lines or OpenSearch hits. Supply the year and offset only when verified for yearless syslog timestamps.

```sh
python3 -IB validation/reconcile_ssh.py --syslog-year 2026 --syslog-offset +0000 /private/dec12.json
python3 -IB validation/reconcile_ssh.py /private/dec14.json
```

Row numbers follow file and export order. A candidate shares original time, reporter, message host, PID, IP, port, account, outcome and message body. Inspect source locations and exact-line equality separately. Conflicting identities are distinct. Unsupported messages, repeated document IDs and unresolved time precision require manual review. No classification removes evidence. A single export provides no comparison. The two archived sets remain unresolved.

## ICMP sensor and delivery

Use only the two isolated guests. Replace the example interface and documentation addresses with the verified sensor and guest values. Verify HOME_NET includes the Ubuntu destination. On the Ubuntu clone, from a fresh private directory, capture only the approved guest pair. Stop after the test if fewer than 22 packets arrive.

```bash
sudo tcpdump -i enp0s3 -nn -c 22 -w echo.pcap 'icmp and host 192.0.2.10 and host 192.0.2.20'
```

On the Windows guest run `ping.exe -n 11 192.0.2.20` with your Ubuntu address. Keep the console summary. Check type 8 requests and type 0 replies with `sudo tcpdump -nn -r echo.pcap`. Validate complete packet counts before judging the rule. Retain the capture privately.

For native replay use separate empty output directories. Set `REPO` to the absolute checkout path. Keep replay logs outside the monitored EVE location. The `-S` option restricts this run to one rule file.

```bash
mkdir baseline candidate
sudo suricata -c /etc/suricata/suricata.yaml -r echo.pcap -S "$REPO/rules/suricata/local.rules" -l "$PWD/baseline"
sudo suricata -c /etc/suricata/suricata.yaml -r echo.pcap -S "$REPO/rules/experimental/icmp.rules" -l "$PWD/candidate"
sudo jq -c 'select(.event_type=="alert") | [.timestamp,.src_ip,.dest_ip,.icmp_type,.alert.signature_id]' baseline/eve.json candidate/eve.json
```

Expect 1000001 on requests only and a single 1000002 at the tenth qualifying request within 60 seconds. For a short-count control, repeat with nine requests and a fresh capture and replay directory. Expect no 1000002. For a boundary check, use only captures with verified packet times. Compare a tenth eligible packet exactly 60 seconds after the first with one just beyond 60 seconds in a separate replay. Expect the former to qualify and the latter to begin a new bucket. If no precise capture exists, keep the boundary test NOT RUN. If the live sensor is also enabled, compare its separate EVE rows with manager and indexer exports. Search by sensor SID. The new manager rule ID may differ because the historical 100005 XML is unavailable.

## Windows process lineage

With Sysmon and the agent healthy, open Windows PowerShell in the clone. Record the UTC start and run a benign marker.

```powershell
[DateTime]::UtcNow.ToString('o')
powershell.exe -NoProfile -Command "Write-Output 'SOC_LAB_RECHECK_001'"
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 10 |
  Where-Object Message -like '*SOC_LAB_RECHECK_001*' |
  Select-Object TimeCreated, RecordId, Message
```

Save the matching event XML and process tree. Compare the parent and child GUIDs, command, user and integrity in the dashboard. The nested shell is a candidate for 92027 and should miss 100212. As a parent control, launch the same command from an existing Command Prompt. Confirm the actual direct parent before evaluating either result.

For the 100212 positive, use an approved benign Office-parent Event 1 captured independently or a clearly marked synthetic copy in an isolated EventChannel replay harness. In the copy change the direct parent image to `C:\Lab\WINWORD.EXE`, retain the PowerShell child and compare P1 with P2. Require 61603 and both decoded fields before expecting 100212. Do not run Office macros. An indexed wrapper pasted into generic logtest is insufficient. Mark this check **BLOCKED** if a compatible input harness or approved record is unavailable.

## File lifecycle

Start with the disposable directory from the [example](../configurations/examples/wazuh-manager.xml), an active real-time watch and a completed initial scan. Use a root console on the clone. Check `namei -l /var/lib/soc-lab/critical` for the intended owner and absence of symlinks. Stop if the test file already exists. Perform each action separately and wait for its event before continuing.

| Step | Manual action in the verified empty directory | Baseline → candidate |
|---|---|---|
| Add | `(set -C && printf 'lab-v1\n' > policy.conf)` | added · 554 → 100213 |
| Modify | Verify the file and record `sha256sum policy.conf`. Run `printf 'lab-v2\n' >> policy.conf` and hash again. | modified · 550 → 100214 |
| Delete | Verify path, regular file, contents and digest again. Remove only the disposable file with `rm -i -- policy.conf`. | deleted · 553 → 100215 |
| Control | Repeat on a new disposable `policy.conf.bak` in the same monitored directory. | Baseline changes remain visible. No experimental match. |

Save the event type, path, mode, before and after hashes where available, and an independent audit record if writer attribution is needed. A child rule can replace the parent in the final alert. Run the baseline and candidates separately. Never edit `/etc/ssh/sshd_config` for these checks.

## Handover

Repeat the [rollback and baseline](../configurations/examples/README.md#release-and-recovery). Capture the restored service health, exact loaded rules and a known-good event. Hash the private originals and sanitized copies separately. Review the files before publication. Keep new results in a dated run folder outside the historical manifest.
