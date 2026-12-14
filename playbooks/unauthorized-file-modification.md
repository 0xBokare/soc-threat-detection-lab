[Project index](../README.md#analyst-resources) · [All cases](../investigations/README.md)

# Unauthorized file change

Use this playbook for an unexpected file addition, modification or deletion in a monitored directory. The steps are recommendations for an authorized response. The lab did not test containment.

## 1. Preserve evidence

Open a case, record the UTC interval and retain path, action, hash, permissions, owner, inode, event time, prior baseline and available writer audit records. Keep the original record separate from analyst annotations.

## 2. Investigate

Compare against an approved deployment, package transaction or maintenance window. Identify services that consume the file. Compare trusted prior content without executing an unknown file.

## 3. Decide and escalate

Escalate unexplained changes to privileged configuration or persistent execution paths. A file owner is insufficient for writer attribution. Record the decision owner, supporting facts and any data still missing.

## 4. Contain with authorization

Preserve a restricted copy and obtain service-owner approval before isolating a host or disabling use of a suspect file.

## 5. Recover and close

Restore from a known-good version and validate dependent services. Recheck the digest and permissions before accepting a new baseline. Document scope, changes, rollback criteria and the next validation time. For expected activity, close with the authorization reference and avoid a blanket exclusion.

## Tabletop exercise · unexpected policy change

**Proposed only · NOT RUN.** On an authorized disposable clone, use the [harmless file lifecycle](../validation/manual-lab.md#file-lifecycle). The exercise lead authorizes a marker creation and a harmless append in advance, while the analyst initially sees only the creation approval. No real service consumes the file. Discuss the following decisions before taking any action.

| Stage | L1 decision and evidence |
|---|---|
| Detect and prioritize | Treat a change to the stand-in policy as P3 for verification. Check the exact path, digest and timestamp. Raise urgency only for credible unauthorized use or service impact. |
| Preserve and scope | Save the original marker and changed copy, metadata, hashes, raw Syscheck event and indexed document. Compare the exercise window, other affected paths and available writer records. Owner alone cannot identify the writer. |
| Escalate | Ask the change owner to confirm the append. If unexplained or outside the clone, stop the exercise and escalate to L2. Preserve evidence before cleanup. |
| Authorization gate | The exercise lead and VM owner must explicitly authorize containment and recovery. Without approval, record the recommendation and stop at discussion. No host isolation or real policy edits are necessary. |
| Contain and recover | If approved, pause only planned test writes. Keep evidence outside the snapshot. Restore the known-good marker with its recorded permissions. If verification fails, stop and revert the disposable snapshot under the same approval. |
| Verify and close | Compare restored content, owner, mode and hash. Confirm the watcher and manager are healthy and a fresh approved control reaches the dashboard. Close only after authorization and scope are reconciled. Otherwise leave the unresolved item open. |
| Review | Record which missing field delayed attribution and whether the change ticket specified the entire test. Assign a follow-up for missing writer telemetry. |

**Owner checklist** — Retain the authorization and UTC window, before/change/after digests, source and indexed records, scoped dashboard capture, decision log and recovery check if performed. Mark skipped steps as NOT RUN with a reason. A discussion alone provides no evidence of containment.

[Worked example](../investigations/04-file-integrity-monitoring/README.md) · [Queries](../threat-hunting/wazuh-dashboard-queries.md)
