[Project index](../README.md#analyst-resources) · [All cases](../investigations/README.md)

# Suspected SSH password guessing

Use this playbook for unexpected SSH rejections or an accepted session after repeated failures. The steps are recommendations for an authorized response. The lab did not test containment.

## 1. Preserve evidence

Open a case, record the UTC interval and retain journal and auth.log excerpts, original message times, PID, source port, destination account, client address and accepted sessions. Keep the original record separate from analyst annotations.

## 2. Investigate

Separate invalid usernames from existing accounts. Group overlapping file and journal inputs without discarding originals. Check authentication successes, new sessions, sudo use and key changes for the same identity. Confirm who owned the client address.

## 3. Decide and escalate

Escalate an unexpected accepted login, privileged target or activity across accounts. A rule-level increase alone cannot establish compromise. Record the decision owner, supporting facts and any data still missing.

## 4. Contain with authorization

With the identity owner, restrict the affected session or source if justified. Preserve another trusted administration path and avoid broad lockouts.

## 5. Recover and close

Review authorized access and rotate affected credentials if exposure is confirmed. Verify approved access, revoke temporary restrictions and confirm any repeat failures have stopped. Document scope, changes, rollback criteria and the next validation time. For expected activity, close with the authorization reference and avoid a blanket exclusion.

[Worked example](../investigations/02-ssh-authentication-failures/README.md) · [Queries](../threat-hunting/wazuh-dashboard-queries.md) · [Custom rule case](../investigations/05-custom-detection/README.md)
