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

[Worked example](../investigations/04-file-integrity-monitoring/README.md) · [Queries](../threat-hunting/wazuh-dashboard-queries.md)
