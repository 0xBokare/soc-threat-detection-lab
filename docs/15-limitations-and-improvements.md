[Lab guide](../README.md#lab-guide) · [Previous](14-troubleshooting.md) · [Cases](../investigations/README.md)

# 15 · Limitations and improvements

## What the archive can support

The scope is one manager and one enrolled Windows endpoint. The Wazuh manager, indexer, dashboard and Suricata sensor share an Ubuntu VM. A VM outage interrupts several stages together. The bridged sensor observed traffic directed to Ubuntu. No mirror port, full network capture or independent collector is documented.

## Improvement order

1. Address the [detection gaps](../validation/detection-gaps.md). Preserve complete raw messages and negative-control outcomes before claiming accuracy.
2. Rebuild on maintained operating systems with adequate memory and disk, verify trusted TLS and document startup timing. Keep enrollment secrets out of Git.
3. Export sanitized effective policies and dependency versions. Validate a restore from backup on an isolated copy. Record any resulting rule precedence changes.
4. Exercise the playbooks as tabletop scenarios. Track decisions, authorization, elapsed time and evidence required to close. The recommendations in this project have not been tested as incident containment.

## Publication boundary

See the [security policy](../SECURITY.md) for the original and published hashes and the [audit](../reports/repository-audit.md) for outstanding evidence limits.

The public evidence retains private lab addresses, host labels, process identifiers and timestamps so readers can correlate records. Credentials, the installer archive and raw backup notes are excluded. The [setup index](../screenshots/README.md) summarizes five network captures that contain global addresses or hardware identifiers. The [SSH client screenshot](../investigations/02-ssh-authentication-failures/evidence/04-client-session.png) masks the global IPv6 address. The [evidence manifest](../validation/evidence-manifest.csv) records the SHA-256 hash of that redacted copy.

---

[Lab guide](../README.md#lab-guide) · [Previous](14-troubleshooting.md) · [Cases](../investigations/README.md)
