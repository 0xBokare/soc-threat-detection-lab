[Project index](../README.md)

# Executive summary

**6–14 December 2026 · Controlled home lab · Balaji Subhash Bokare**

All five authorized tests produced searchable alerts. The clearest operational finding came from SSH. A filter for the Windows endpoint hid six Ubuntu records. In a separate test, one documented password rejection appeared alongside two alerts 80 milliseconds apart.

**Why it matters.** A narrow search can hide activity, and counting every alert as a separate attempt can inflate the apparent number of failures. The [guided walkthrough](../demo/README.md) shows how to verify the reporting host and compare a dashboard result with its source.

## Decisions

- Close the five exercises as authorized activity. The retained samples provide no evidence of successful compromise.
- Compare the journal and file inputs before using counts to trigger escalation. The second alert’s original source remains unverified.
- Preserve a complete set of source records and control results on the next run. Confirm that the monitoring stack can recover after a restart on a suitably sized host.

## Scope

One Windows endpoint and one Ubuntu monitoring server were observed. The analyst used Kali. The positive checks establish selected telemetry paths. They cannot quantify detection accuracy, business impact or containment effectiveness.

## Engineering follow-up

Five [L1 tickets](../investigations/README.md#l1-tickets) explain the closure decisions. Seven experimental rules address correlation, process ancestry, file changes and network volume. The offline model met 43 synthetic expectations. Engine and delivery tests remain open. Resolve the SSH source question before relying on thresholds.

[Technical report](technical-report.md) · [Validation matrix](../validation/detection-test-matrix.md) · [Archived PDF · manual update required](final-project-report.pdf)
