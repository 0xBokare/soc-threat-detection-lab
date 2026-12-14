[Project index](README.md)

# Changelog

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
