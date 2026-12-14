[Project index](../README.md)

# Technical report · 6–14 December 2026

> **Report status** — This Markdown report is current. The [15-page PDF](final-project-report.pdf) is historical and **requires manual revision**. No editable report source or build process was included. Revise page 1 to treat input overlap as one hypothesis, page 5 to remove the implied timing guarantee and page 6 to avoid assigning both records to one source event. Add separate offline, native and live validation results before reissuing it.

## Build the current report

Download **soc-lab-report** from a successful [validation run](https://github.com/0xBokare/soc-threat-detection-lab/actions/workflows/validate.yml) within 14 days. The two-page summary uses the five decisions below, saved timestamps and rule IDs, current offline checks and the [native record templates](../validation/native-tests.json). Only reviewed native evidence should change the published status. The archived PDF stays untouched.

To regenerate locally with Python 3.9+ and Node.js, run `python3 -IB reports/build_report.py > report.html` from the repository root. Open the standalone HTML and print to A4 with browser headers off. The [generator](build_report.py) stops if an offline check fails. [CI](../.github/workflows/validate.yml) compares two HTML builds and checks the rendered PDF page count. Browser versions, fonts and PDF metadata can change PDF bytes.

## Scope and method

Kali hosted the Windows and Ubuntu guests in VirtualBox. Ubuntu combined the manager, indexer, dashboard and network sensor. Compare alert timestamps in UTC with browser timestamps in IST. This review uses 30 case screenshots, 22 setup screenshots and five selected alert documents. See the [evidence manifest](../validation/evidence-manifest.csv).

![Telemetry architecture](../architecture/soc-architecture.png)

## Findings

| Case | Telemetry | Rule | Level | ATT&CK context |
|---|---|---|---|---|
| [001 · ICMP network detection](../investigations/01-network-icmp-detection/README.md) | Suricata EVE | 100005 | 5 | Unmapped · T1018 conditional |
| [002 · SSH authentication failures](../investigations/02-ssh-authentication-failures/README.md) | SSH journal | 5760 | 5 | T1110.001 · context |
| [003 · PowerShell execution](../investigations/03-powershell-execution/README.md) | Sysmon Event 1 | 92027 | 4 | T1059.001 · execution |
| [004 · File integrity monitoring](../investigations/04-file-integrity-monitoring/README.md) | Syscheck | 554 | 5 | Unmapped · file addition |
| [005 · Custom SSH detection](../investigations/05-custom-detection/README.md) | SSH auth.log | 100200 | 10 | T1110 · rule tag |

### ICMP network detection

The flow began at 03:42:05.083341 UTC. Suricata recorded the selected packet at 03:45:17.260169 UTC. Type 8 and code 0 identify an echo request. The packet action was allowed. Suricata severity 3 and Wazuh level 5 belong to separate scoring systems.

The selected flow already counted ten packets toward the server. The dashboard also covers multiple tests. The capture supports visibility between these hosts, but the packet cannot be assigned uniquely to one five-request command. Agent 000 identifies the sensor host. The Windows address sits in the network payload.

**Decision** — The sensor and SIEM preserved the expected request fields. Close as a successful connectivity check.

### SSH authentication failures

At 04:31:55 UTC, sshd-session PID 7207 recorded a failed password for `ubantu` from 10.39.148.10 port 45044. The initial plan referenced an invalid username and rules 5710 or 5716. The indexed record identifies the existing lab account and matches rule 5760.

The event belongs to manager 000. Filtering on agent 004 excluded it even though the index contained results. Compare source time, account, process, port and location before counting distinct attempts. T1110.001 and T1021.004 are alert annotations. This record establishes neither a successful login nor lateral movement.

**Decision** — The journal and Wazuh agree on the selected rejection. Verify the original messages before treating the six dashboard records as separate attempts.

### PowerShell execution

Sysmon record 50 gives the creation time as 03:58:51.539 UTC. Parent PID 7380 launched PID 7396 with high integrity. Both images resolve to Windows PowerShell. The child GUID is `{05dc264b-c67b-6b1c-1202-000000001300}`. Use this GUID when following descendants because Windows can reuse a PID.

The Wazuh timestamp follows process creation by 2.889 seconds. This difference includes any clock offset and does not measure dashboard latency. Rule 92027 describes the nested interpreter. The marker identifies this specific run. ATT&CK T1059.001 describes the execution mechanism.

**Decision** — The parent, child and marker agree across the captured views. Close as authorized PowerShell execution.

### File integrity monitoring

The event type is `added`, mode `realtime`, owner and group `root`, permissions `rw-r--r--`, size 47 bytes and inode 401141. The expected SHA-256 is `8fc3c799c69cec3c21272d2243cd614e214a296dc2a9019867923f8b690d7524`. A shorter path in an early search omitted `-new` and would miss this event.

The digest corroborates the content described in the notes. Ownership alone cannot identify the creating process or operator. Only the addition is evidenced here. Modification, deletion and actor attribution require separate evidence.

**Decision** — Real-time addition monitoring worked for the selected file. Keep modification and deletion coverage open for separate tests.

### Custom SSH detection

The auth.log message at 03:27:24.366716 UTC identifies sshd-session PID 5096, target `ubantu` and client port 57034. The manager recorded the first alert at 03:27:24.776 UTC and the second at 03:27:24.856 UTC. One hypothesis is that the journal and file collectors forwarded the same message. Only the first alert has a saved source location, so the second remains unverified.

The parent condition checks the same event. No frequency or time window appears in the rule. T1110 is a context tag and the elevated score reflects the local policy. The earlier SSH case matched rule 5760. Replay the raw line on the target ruleset to verify the actual chain.

**Decision** — Rule 100200 matched the designated source. To close the remaining questions, compare both original records and verify that an event from a different source does not trigger this rule.

## Detection engineering review

The [source rules](../rules/README.md) answer narrow questions. SID 1000001 filters on ICMP type and destination scope without testing the code. Rule 100200 tests a decoded source under 5716. Neither contains a recurrence condition. The Ubuntu inventory represents the central server, with a single enrolled Windows endpoint. The sensor's position cannot demonstrate network-wide coverage.

The [experimental branch of the catalog](../rules/experimental/README.md) separates five proposed behaviors into six Wazuh rules and one Suricata signature. The [offline model](../validation/detection-test-matrix.md#independent-checks) matched 43 synthetic expectations. One repeated input can take a stream from four qualifying records to five without proving a fifth distinct attempt. Native selection, end-to-end delivery and normal operational volume remain unmeasured.

## Operational follow-up

Review [startup and collection failures](../docs/14-troubleshooting.md) before extending coverage. Preserve a different-source SSH control and collect the second record before enabling recurrence logic. Recover the original Sysmon XML if available and compare its schema with the binary. Document file modification and deletion separately. [Open gaps](../validation/detection-gaps.md) · [ATT&CK review](mitre-attack-mapping.md)
