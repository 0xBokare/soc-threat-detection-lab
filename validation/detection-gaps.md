[Project index](../README.md#validation)

# Detection gaps

| Source | Evidence gap | Next validation |
|---|---|---|
| ICMP | No one-to-one packet attribution or evidence of other switched traffic. | Compare an authorized saved request and reply against the sensor rule. Only type 8 should match. |
| SSH | The six documents lack a complete source-by-source export. | Group archived records by host, original time, PID, account, source and port. Preserve conflicting rows. |
| PowerShell | The earlier 100503 logic is missing. | Export the local rules and compare a benign child with a different parent. Confirm 92027 selection. |
| FIM | Only addition was demonstrated. | In a disposable directory observe separate changes and deletion. Capture action and actor evidence independently. |
| Custom rule | The different-source control and second location are missing. | Run offline controls. Export both records and compare original messages before counting. |

Prioritize the SSH source overlap before adding thresholds. The archived tests do not measure recall, specificity, production volume, detection latency or response effectiveness.

[Review test results](detection-test-matrix.md) · [Compare SSH records](../demo/README.md) · [Read the improvement plan](../docs/15-limitations-and-improvements.md)
