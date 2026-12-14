[Project index](../README.md#analyst-resources) · [All cases](../investigations/README.md)

# Unexpected ICMP activity

Use this playbook for ICMP traffic from an unfamiliar sender or requests to an unusual number of hosts. The steps are recommendations for an authorized response. The lab did not test containment.

## 1. Preserve evidence

Open a case, record the UTC interval and retain EVE timestamps, flow IDs, type, code, interface, direction, action and the sensor clock. Keep the original record separate from analyst annotations.

## 2. Investigate

Compare the sender with monitoring inventory. Group echo requests by sender and distinct destinations. Compare with an approved troubleshooting window. Check adjacent endpoint events and confirm what the sensor can actually see.

## 3. Decide and escalate

Escalate persistent high volume, unexpected reach across hosts or correlated endpoint anomalies. A single expected echo requires no isolation. Record the decision owner, supporting facts and any data still missing.

## 4. Contain with authorization

Ask network operations for a narrow, reversible policy change if ongoing disruption is confirmed. Record the existing policy first.

## 5. Recover and close

Restore normal access after owner approval. Verify legitimate monitoring still works and compare post-change traffic with the original baseline. Document scope, changes, rollback criteria and the next validation time. For expected activity, close with the authorization reference and avoid a blanket exclusion.

[Worked example](../investigations/01-network-icmp-detection/README.md) · [Queries](../threat-hunting/wazuh-dashboard-queries.md)
