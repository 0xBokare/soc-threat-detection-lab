[Project index](../README.md)

# Repository audit

Reviewed [the pre-upgrade revision](https://github.com/0xBokare/soc-threat-detection-lab/tree/e684b110e892d62dbd07967ab2aad25286eb1a09) before changing the project layout. Scope covered all 109 tracked files, including the 15-page PDF, three diagrams, 52 screenshots, five indexed documents, configuration excerpts, rules, scripts and 37 Markdown pages.

## Baseline checks

| Check | Result | Interpretation |
|---|---|---|
| Git object content | PASS | All 109 file sizes and Git blob IDs agreed with the tree. |
| Published evidence | PASS | All 57 manifest SHA-256 values matched. This measures integrity against the published snapshot. |
| Navigation | PASS | 505 local links including 100 fragments resolved. The original index required every page to appear directly on the front page. |
| Case consistency | PASS | Five alert IDs, UTC times, excerpt fields, image references and marker digest agreed with the case notes. |
| Native replay and new live tests | NOT RUN | The audit used stored files and offline JavaScript checks. |

## Decisions by risk

1. **Counting SSH activity.** The six December 12 results and the December 14 pair are separate observations. One export survives for each set. Preserve all rows as observations and request full source messages before grouping. The PDF's opening assessment gives overlap more weight than the records support.
2. **Attribution.** A Suricata SID identifies the echo alert more precisely than manager rule 100005. The two PowerShell rows have separate times. Retain 92027 for the formal marker. The original 100005 and 100503 definitions are unavailable. A file owner cannot identify the writer. Real-time mode gives no exact latency.
3. **Coverage.** Rule 100200 raises severity on one source match. Neither a repetition threshold nor a negative control was captured. The earlier 5760 result warrants a rule-selection test. ICMP reply exclusion and file modification and deletion need independent controls.
4. **Rebuild.** The profile label differs from the running OS. Installer warnings, a small initial disk, an outdated policy schema and unavailable Windows policies preclude an exact reconstruction. Use isolated, maintained guests and separate examples. The diagram shows the historical bridge and overlapping collection routes.
5. **Presentation.** Keep one investigation narrative per case. Link concise tickets to existing evidence. Keep the two walkthrough formats distinct. The PDF has no editable source or build recipe here and requires manual revision. Use the technical report for current conclusions.
6. **Publication review.** No plaintext credential, token, enrollment key or private key was identified in the reviewed snapshot. The login image contains a masked field. A desktop capture includes background tabs, account display text and a shell prompt. Lab names, process identifiers, private addresses and versions remain visible. Preserve correlation evidence and minimize background UI in future exports. Product interfaces and documentation remain third-party material.
7. **Automation.** The original script checked hashes and selected case details but used a fixed count, relied on assertions and did not reconcile evidence directories with the CSV. Add inventory checks, field checks and separate synthetic controls. Keep engine testing outside CI.
