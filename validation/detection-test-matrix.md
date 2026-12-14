[Project index](../README.md#validation)

# Detection test matrix

For the historical rows, PASS requires a recorded positive event with the expected behavior and corresponding indexed evidence. The tests were reviewed retrospectively. Each row represents one use case regardless of document count. There are four activity types and one additional source-specific policy test.

## Archived positives

| Case | Rule | Expected | Observed | Evidence | Result |
|---|---|---|---|---|---|
| [001 ICMP network detection](../investigations/01-network-icmp-detection/README.md) | 100005 | Match Windows echo request on Ubuntu | 100005 · SID 1000001, allowed | [JSON](../investigations/01-network-icmp-detection/logs/alert.json) · [Screen](../investigations/01-network-icmp-detection/evidence/05-sid-1000001.png) | PASS |
| [002 SSH authentication failures](../investigations/02-ssh-authentication-failures/README.md) | 5760 | Record a failed SSH password | 5760 · journald, ubantu | [JSON](../investigations/02-ssh-authentication-failures/logs/alert.json) · [Screen](../investigations/02-ssh-authentication-failures/evidence/07-journald-detail.png) | PASS |
| [003 PowerShell execution](../investigations/03-powershell-execution/README.md) | 92027 | Identify nested PowerShell and marker | 92027 · marker in command line | [JSON](../investigations/03-powershell-execution/logs/alert.json) · [Screen](../investigations/03-powershell-execution/evidence/05-process-details.png) | PASS |
| [004 File integrity monitoring](../investigations/04-file-integrity-monitoring/README.md) | 554 | Record a real-time file addition | 554 · added, digest matched | [JSON](../investigations/04-file-integrity-monitoring/logs/alert.json) · [Screen](../investigations/04-file-integrity-monitoring/evidence/09-file-details.png) | PASS |
| [005 Custom SSH detection](../investigations/05-custom-detection/README.md) | 100200 | Raise level 10 for the designated source | 100200 · source matched | [JSON](../investigations/05-custom-detection/logs/alert.json) · [Screen](../investigations/05-custom-detection/evidence/04-custom-detail.png) | PASS |

**All five recorded positive checks passed.** The SSH baseline confirmed a rejected login under rule 5760. The file integrity test confirmed only the addition of the marker file.

## Independent checks

| Layer | Input and decision | Result |
|---|---|---|
| Historical integrity | Published CSV, file hashes, saved fields, case sections and local navigation | PASS |
| Offline model | 43 named synthetic expectations executed in JavaScript, including a Node run in GitHub Actions | PASS |
| Regression and mutation checks | 18 boundary and isolation checks, 26 changed conditions detected and four invalid or unsupported inputs rejected | PASS |
| Native detection engines | Wazuh analysis, logtest, Sysmon policy acceptance and Suricata rule and PCAP checks | NOT RUN |
| Fresh end-to-end delivery | Lab source → collector → manager → searchable document for each control | NOT RUN |
| Historical reconstruction | Other five 5760 exports, second 100200 export, local 100005 and 100503 XML, original Sysmon policy | EVIDENCE UNAVAILABLE |

### Reading the fixtures

[Synthetic logtest lines](fixtures/ssh-logtest.txt) · [Inputs and expected outputs](fixtures/synthetic.json) · [Offline runner](run-fixtures.mjs) · [Candidate tests by ID](../rules/experimental/README.md#test-contract)

| Set | Expected behavior | Model result |
|---|---|---|
| I1–I4 | Historical type 8 matches toward HOME_NET, even with an unusual code. Reply and outside destination miss. | PASS |
| S1–S3 | 100200 requires both the specified parent and source. | PASS |
| D1–D4 | Same comparison keys give a candidate pair. Port or outcome conflicts stay distinct. A missing PID leaves the pair incomplete. | PASS |
| A1–A10 | Count failure rows by source, inspect later successes and test expiration. A10 deliberately repeats a row to illustrate premature triggering. | PASS |
| P1–P6 | Direct Office parent and PowerShell child qualify. Nested PowerShell, unrelated child, lookalike name and wrong event miss. | PASS |
| F1–F8 | Exact monitored paths select different addition, modification and deletion branches. Backup filenames miss. | PASS |
| R1–R8 | Count qualifying requests by source. Check under-threshold, timing, split-source, type, code, scope and suppression. | PASS |

All inputs here are synthetic. Sequence tuples contain elapsed seconds, source address, assumed parent ID and optionally a reporting agent. The original tuples default to one agent. Rate inputs use elapsed seconds and an explicit final sender. `home` indicates destination membership. No packets are sent. A fixture's `expect` lists only target decisions. D1–D4 are triage labels, never permission to delete records. Model time windows and simplified state do not reproduce decoder selection, live clocks, native correlation resets or packet parsing.

### Model boundary

The [model](detection-model.mjs) reads both SSH rules' parents, historical SIDs, source constraints, frequencies and windows. A synthetic match needs the current parent and at least frequency minus one earlier qualifying records. Agent histories stay separate. Every evaluation starts empty and reports the first qualifying sequence per rule and key. Repeated failures can count more than once. Overlapping clusters, session resets, consumed matches and winning child rules need [native tests](manual-lab.md). [Wazuh history implementation](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/eventinfo.c)

The process and file branches consume the XML parent and field patterns. Event 1 → 61603 and added/modified/deleted → 554/550/553 are fixed upstream assumptions. JavaScript supports the expressions used here, with no general PCRE2 compatibility claim. For ICMP, the home-network flag comes from the fixture. The rate check accepts only `type both` with `by_src`. The [Suricata 8.0.6 implementation](https://github.com/OISF/suricata/blob/suricata-8.0.6/src/detect-engine-threshold.c) includes the end instant. A later packet starts the next bucket.

The runner changes one condition at a time in memory. Each supported mutation must change its designated fixture result. A parser error cannot count as detection of that mutation. The [SSH export tool](reconcile_ssh.py) separately checks source timestamps and original messages. D1–D4 alone cannot establish duplicate ingestion.

## Reproduce the offline checks

From the repository root use Python 3.9+ and a maintained Node.js release. The Python and JavaScript checks use standard libraries. The [validator tests](test_checker.py) supply invalid inputs in memory. [SSH reconciliation tests](test_reconcile_ssh.py) cover synthetic comparisons and the two single-export limitations.

```sh
python3 -IB validation/check_evidence.py
python3 -IB -m unittest discover -s validation -p 'test_*.py'
node validation/run-fixtures.mjs
bash -n scripts/health-linux.sh
```

The [workflow](../.github/workflows/validate.yml) runs with read-only repository permissions. The checker parses JSON and XML, recognizes two comment-only historical notes, checks the CSV against the evidence folders, and verifies pinned historical rules and the normalized manifest digest. It follows the repository's inline Markdown links and plain headings. The publication check flags high-confidence key and token formats and private export filenames. It cannot detect every secret or inspect screenshot pixels. External URLs and DQL execution remain outside CI.

For the next run, follow the [manual guide](manual-lab.md). Record **FAIL** on a mismatch and **BLOCKED** for a missing prerequisite. Preserve negative results. Count the December 14 pair as one exercise. The sample cannot support an accuracy, recall, false positive rate or response time estimate.
