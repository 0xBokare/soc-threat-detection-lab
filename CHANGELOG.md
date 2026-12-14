[Project index](README.md)

# Changelog

## 2026-12-14 · Detection validation

Reviewed [main at 6687e95](https://github.com/0xBokare/soc-threat-detection-lab/commit/6687e95c8adec3d661222551094bd1d44af318c9). The fixture runner assumed a single agent, ignored the success rule's frequency and history, and expired the ICMP threshold at the exact boundary. The [revised model and tests](validation/detection-test-matrix.md#model-boundary) retain the original 43 fixtures. The [SSH comparison tool](validation/reconcile_ssh.py) keeps the historic sets unresolved.

Added [blank native records](validation/native-tests.json) and a [repeatable report build](reports/technical-report.md#build-the-current-report). [Windows pivots](docs/10-sysmon-installation.md#proposed-windows-pivots) and the [file-change tabletop](playbooks/unauthorized-file-modification.md) remain proposals.

## 2026-12-14 · SOC analyst portfolio review

### Added

- [Pre-upgrade audit](reports/repository-audit.md), [L1 tickets](investigations/README.md#l1-tickets) and explicit escalation decisions for the five exercises.
- [Seven experimental detections](rules/experimental/README.md), synthetic test cases and a separate [native validation guide](validation/manual-lab.md).
- [Isolated deployment examples](configurations/examples/README.md), read-only health scripts, [CI](.github/workflows/validate.yml) and a [publication policy](SECURITY.md).

### Changed

- Put the architecture, findings and evidence links near the beginning of the project index. Expanded the five hunts and clarified coverage limits in the reports.
- Reconciled the evidence inventory with the manifest and extended validation to alert fields, local links, historical rule digests, experiment dependencies and case sections.

### Preserved

The [prior revision](https://github.com/0xBokare/soc-threat-detection-lab/tree/e684b110e892d62dbd07967ab2aad25286eb1a09) contains the original five case studies. All published evidence, the manifest, two historical rules, four configuration excerpts or notes, diagrams and license remain unchanged. The archived PDF requires manual revision. No experimental deployment or live containment took place.
