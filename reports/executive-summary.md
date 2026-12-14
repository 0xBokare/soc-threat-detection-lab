[Project index](../README.md)

# Executive summary

**6–14 December 2026 · Controlled home lab · Balaji Subhash Bokare**

The lab produced searchable alerts for five controlled tests across four data sources. The most important finding was that collection and search settings changed how many SSH events an analyst could see. A Windows filter hid Ubuntu failures. A later test generated two manager records for one documented denial. The second record’s original location remains unverified.

## Decisions

- Close the five exercises as authorized activity. The retained samples provide no evidence of successful compromise.
- Verify the two SSH ingestion paths before relying on frequency alerts. Avoid using document counts as login counts.
- Preserve a complete set of source records and control results on the next run. Confirm that the monitoring stack can recover after a restart on a suitably sized host.

## Scope

One Windows endpoint and one Ubuntu monitoring server were observed. The analyst used Kali. The positive checks establish selected telemetry paths. They cannot quantify detection accuracy, business impact or containment effectiveness.

[Technical report](technical-report.md) · [Validation matrix](../validation/detection-test-matrix.md) · [PDF report](final-project-report.pdf)
