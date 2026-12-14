[Catalog](../detection-catalog.md) · [Fixture inputs](../../validation/fixtures/synthetic.json) · [Test matrix](../../validation/detection-test-matrix.md)

# Experimental detections

The [Wazuh candidates](wazuh.xml) and [Suricata candidate](icmp.rules) are proposals. Every row has the same validation boundary. The offline expectation model ran on synthetic data. Native evaluation and live delivery are **NOT RUN**. The engine may select a different rule. No candidate has been deployed by this project.

## Selection and rationale

| ID and name | Required source and condition | Priority rationale | ATT&CK interpretation |
|---|---|---|---|
| 100210 · SSH failure cluster | SSH logs decoded as 5760 on the same agent. Aim for five records from one `srcip` in 120 s. | L8 prompts review of a burst before account impact is known. | T1110 hypothesis only. It can count different accounts. |
| 100211 · SSH success after cluster | Current 5715 success and a previous 100210 from the same agent and source within 300 s. | L10 increases urgency because access may have succeeded. | Unmapped. Confirm the actual session and account before considering valid-account abuse. |
| 100212 · Office starts PowerShell | Sysmon Operational Event 1 via 61603. Both full image paths must match the direct parent and child patterns. | L8 flags an unusual launch context with legitimate automation exceptions. | T1059.001 describes the child interpreter. |
| 100213 · Protected file added | Syscheck 554 and an exact protected path. | L7 prompts review of a new object. | Unmapped without evidence of use. |
| 100214 · Protected file modified | Syscheck 550 and the same path set. | L9 prioritizes possible changes to an existing access policy. | Unmapped until the effect of the change is known. |
| 100215 · Protected file deleted | Syscheck 553 and the same path set. | L9 prompts an availability and recovery check. | Unmapped without intent and impact. |
| 1000002 rev 1 · Frequent echo requests | Sensor sees type 8, code 0 toward `$HOME_NET`. Independent SID with no parent. Aim for one alert at ten matches per source in 60 s. | Suricata priority 3 keeps diagnostic traffic low urgency. | Unmapped. Volume alone cannot establish host discovery. |

### SSH correlation

`if_sid` selects the current event. `if_matched_sid` uses history. Rule 100211 uses frequency 2 for a prior cluster and the current success. Confirm this mixed sequence in one fresh logtest session. Rule 100210 counts qualifying **records**. An overlapping collector, a stale automation credential or several users behind one gateway may cross the threshold. A different account may produce the later success. Check the lease, destination account, local session and raw messages before declaring the success unexpected. Tune by reporting host and approved automation after resolving collector overlap.

The [4.14.11 SSH rules](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) allow 5760 beneath 5700 or 5716. The stock 5720 correlation, the historical 100200 override and other children may alter the winning rule or retained history. Start with the candidates alone and compare a second run with the override present. Confirm 5760 actually wins for the first events. Persist the observed threshold and parent selection even if they differ from the design.

### Process and file scope

100212 accepts WinWord, Excel or PowerPoint starting `powershell.exe` or `pwsh.exe` directly, case-insensitively. It misses intermediary processes, renamed images and missing parent data. Check approved add-ins with the endpoint owner and narrow exceptions to verified workflows. The archived PowerShell-to-PowerShell marker is a useful negative control for this rule.

100213–100215 match `/etc/ssh/sshd_config` and a disposable stand-in, `/var/lib/soc-lab/critical/policy.conf`. Test changes only on the stand-in. The [decoder](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/decoders/syscheck.c) uses `file` at rule time. Inspect `syscheck.path` in the saved document. Each branch depends on a monitored directory, a completed baseline and the expected [Syscheck parent](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0015-ossec_rules.xml). An installation can add a file, configuration management can edit it and package cleanup can delete it. Check authorized paths and windows separately for each action. Atomic saves may appear as remove and add. Verify the actual event sequence before tuning.

### Sensor scope

1000002 uses `threshold:type both`. An approved health monitor can reach the limit against a single host. Inspect destination breadth and packet loss separately. Tune the window against a benign baseline for each network segment. Verify that global threshold settings and the loaded SID list agree with the test. This rule does not measure unique destinations or inspect payloads.

## Test contract

The [runner](../../validation/run-fixtures.mjs) reads selected parameters from the rule files. Each fixture specifies an ordered `expect` array. An empty array means no target match. The same event may still generate another alert.

| Detection | Positive expectation | Negative or competing control |
|---|---|---|
| 100210 | A1 reaches five. A10 demonstrates inflation from a repeated row. | A2–A4 below count, split source or expired window |
| 100211 | A5 returns 100210 then 100211 | A6–A7 cluster only, A8–A9 no qualifying history |
| 100212 | P1 and P3 eligible direct children | P2, P4–P6 wrong parent, child or event |
| 100213 | F1 addition | F2 suffix and F7 historical marker path |
| 100214 | F3 stand-in and F8 synthetic configuration edit | F4 backup path |
| 100215 | F5 deletion | F6 backup path |
| 1000002 | R1 and R8 alert once | R2–R7 short count, slow rate, split sender, reply, code or destination |

## Lab deployment and rollback

Follow the [isolated deployment guide](../../configurations/examples/README.md) for backups, paths and prerequisites. For each Wazuh row, stage the selected rule in a dedicated group under `/var/ossec/etc/rules/`. Include 100210 when testing 100211. Validate with `wazuh-analysisd -t`. Remove only that test file to roll back, then validate and recheck the prior selection. For 1000002 use a separate rule file and `suricata -T`. Restore the saved rule list to roll back. Recheck service health and historical controls after any manual reload on a clone. [Native and delivery procedure](../../validation/manual-lab.md)

## Versioned references

- Wazuh 4.14.11 [rule syntax](https://github.com/wazuh/wazuh-documentation/blob/v4.14.11/source/user-manual/ruleset/ruleset-xml-syntax/rules.rst), [Sysmon parent rules](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0595-win-sysmon_rules.xml), [rule loading](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/rules.c) and [correlation history](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/eventinfo.c)
- Suricata 8.0.6 [ICMP header keywords](https://github.com/OISF/suricata/blob/suricata-8.0.6/doc/userguide/rules/header-keywords.rst) and [threshold semantics](https://github.com/OISF/suricata/blob/suricata-8.0.6/doc/userguide/rules/thresholding.rst)
