[Project index](../README.md) · [All investigations](../investigations/README.md) · [Technical report](../reports/technical-report.md)

# From a missing alert to a verified finding

Why did the dashboard show no SSH failures when Ubuntu had logged them? Follow the records from two lab sessions to see how the search scope and the log source affect the answer. You can review every step here without running the lab.

## 1. Find the reporting host

In the [network diagram](../architecture/network-topology.png), Kali is the SSH client. Ubuntu hosts both the SSH service and the Wazuh manager. The [agent inventory](../investigations/04-file-integrity-monitoring/evidence/03-agent-inventory.png) identifies Ubuntu as local agent `000` and Windows as agent `004`.

A search pinned to Windows excluded the Ubuntu events. On December 12, clearing that filter and searching for rule `5760` on the manager returned six results.

![Wazuh shows six SSH authentication failures for the Ubuntu host.](../investigations/02-ssh-authentication-failures/evidence/06-six-results.png)

## 2. Verify one result against the source

Compare the [Ubuntu journal](../investigations/02-ssh-authentication-failures/evidence/05-journal-failures.png) with the [saved Wazuh alert](../investigations/02-ssh-authentication-failures/logs/alert.json). The hostname and account are both spelled `ubantu` in the lab.

| Field | Value to match |
|---|---|
| Source time | December 12, 2026 at 04:31:55 UTC |
| SSH process | `sshd-session`, PID `7207` |
| Client | `10.39.148.10`, source port `45044` |
| Account | `ubantu` |
| Outcome | Password rejected |

The manager timestamp is 04:31:55.650 UTC, which corresponds to 10:01:55.650 IST in the dashboard time zone. The selected alert came from `journald`. Only one of the six documents was saved in full, so the number of distinct attempts remains uncertain.

## 3. Explain the second pair of alerts

On December 14, [custom rule 100200](../rules/wazuh/local_rules.xml) assigned level 10 to an SSH failure from the designated Kali address. The terminal shows one documented denial and two manager records.

![The two manager timestamps end in .776 and .856 for the same rule and client address.](../investigations/05-custom-detection/evidence/02-paired-alerts.png)

| Manager time (UTC) | Evidence |
|---|---|
| 03:27:24.776 | The [first alert](../investigations/05-custom-detection/logs/alert.json) identifies `/var/log/auth.log`, PID `5096` and client port `57034`. |
| 03:27:24.856 | The second row appears 80 ms later. Its source location and full message are missing from the capture. |

**Decision.** Count one authorized test and two alert records. Journal and file collection may have captured the same event. To confirm that, compare both original messages, timestamps, accounts, process IDs and source ports. The rule can match a single event, so its level alone cannot establish repeated guessing.

[Read the SSH investigation](../investigations/02-ssh-authentication-failures/README.md) · [Review the custom detection](../investigations/05-custom-detection/README.md) · [See the remaining tests](../validation/detection-gaps.md)
