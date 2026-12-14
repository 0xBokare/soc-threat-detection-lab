[Project index](../README.md#analyst-resources) · [All cases](../investigations/README.md)

# Suspicious PowerShell execution

Use this playbook for unexplained elevated PowerShell activity or unexpected process ancestry. The steps are recommendations for an authorized response. The lab did not test containment.

## 1. Preserve evidence

Open a case, record the UTC interval and retain Event 1 XML, GUIDs, user and logon ID, image path, command, hashes, parent and child activity. Keep the original record separate from analyst annotations.

## 2. Investigate

Match the event to a change ticket or administration job. Review relevant script block logs if collected. Follow the process GUID to file or network events. Handle command-line secrets in restricted evidence.

## 3. Decide and escalate

Escalate unexplained elevated execution with untrusted script origin, suspicious outbound traffic or unauthorized state changes. Record the decision owner, supporting facts and any data still missing.

## 4. Contain with authorization

If ongoing harm is supported, coordinate endpoint isolation through the approved response channel. Preserve volatile context before terminating a process when feasible.

## 5. Recover and close

Remove confirmed unauthorized changes through change control. Recheck process ancestry, agent connectivity and baseline application function before reconnecting. Document scope, changes, rollback criteria and the next validation time. For expected activity, close with the authorization reference and avoid a blanket exclusion.

[Worked example](../investigations/03-powershell-execution/README.md) · [Queries](../threat-hunting/wazuh-dashboard-queries.md)
