[Lab guide](../README.md#lab-guide) · [Previous](11-log-source-integration.md) · [Next](13-dashboard-configuration.md)

# 12 · Detection engineering

## Start with the original selection logic

Two source rules can be recovered directly. The [sensor rule](../rules/suricata/local.rules) identifies a packet. The [local Wazuh rule](../rules/wazuh/local_rules.xml) assigns a higher level to a specific SSH source. Results also show other IDs. The original local XML for 100005 and 100503 was unavailable. [Detection catalog](../rules/detection-catalog.md)

### From a packet to an indexed alert

| Sensor expression | Interpretation |
|---|---|
| `alert icmp` | Emit a sensor event for ICMP. The captured action was allowed |
| `any any -> $HOME_NET any` | Source may also be inside HOME_NET. Destination must be in the configured range |
| `itype:8` | Select IPv4 echo requests. Echo replies use another type |
| `sid:1000001; rev:1;` | Local signature and revision. Check for collisions before loading |

On December 12, the search for 100005 returned both SID 1000001 and SID 2210054. The 42 results cover a day. Filter by `data.alert.signature_id` before using them as evidence of a specific signature. The sensor's severity 3 and manager's level 5 are separate fields. The decoder receives the EVE object. The indexed document exposes source fields under `data`.

### From a password rejection to a local rule

The captured editor places 100200 beside the existing example 100001. The standalone extract preserves the custom rule and group. `if_sid` checks 5716 within the event. The decoder must extract `srcip` as 10.39.148.10 for the custom child. The local policy sets level 10. Rule 100200 has no frequency condition, so it can fire on a single rejection. A brute-force assessment requires additional evidence.

## Review, replay and release

1. Run `sudo grep -REn 'id="100200"' /var/ossec/etc/rules /var/ossec/ruleset/rules` and inspect the target group. Skip installation if the same rule is already present. Back up the existing file to a restricted location outside the loaded directory.
2. In a disposable manager, merge only the rule element into the matching local group. Keep the original example and any unrelated rules. Avoid nested group wrappers. Never overwrite the entire local rules file with the extract.
3. Run `sudo /var/ossec/bin/wazuh-analysisd -t`. On a successful result, start a fresh `sudo /var/ossec/bin/wazuh-logtest` session. Read the source message from the archived case rather than forwarding the indexed wrapper.

```bash
jq -r '._source.full_log' investigations/05-custom-detection/logs/alert.json
```

4. Submit that one line to the test utility and record the predecoder, decoded source, selected parent chain if available and final rule. A different installed ruleset may choose 5760. If so, investigate the live hierarchy before editing a condition. Do not change a parent based on an unrelated final rule.
5. For an offline control, substitute the documentation address `192.0.2.44` in a copy of the line. Rule 100200 should no longer match. A second control can use an existing successful authentication record. The supplied evidence does not establish either result.
6. Only after the native tests pass, restart the lab manager, confirm the service is active and compare a new approved event against the original capture. Record who approved the change and the actual rule version. Keep the test output separate from the historical evidence.
7. If the original baseline changes unexpectedly, restore the saved file, repeat the native checks and restart the manager. Recheck the other sources as well.

## Process and file rules

Rule 92027 is supported by nested process creation on the Windows guest. A broad process-image rule might take precedence over an ancestry check. Preserve the two observed outcomes separately. Rule 554 records an added entry. It establishes neither a write by a specific person nor a subsequent edit.

## Experimental controls

[Seven lab candidates](../rules/experimental/README.md) have separate IDs and test cases. Follow the [manual validation guide](../validation/manual-lab.md) before interpreting any proposed behavior as a working detection.

## Change-control checklist

| Stage | Evidence to preserve | Stop condition |
|---|---|---|
| Inventory | Installed manager version, local IDs, SHA-256 of each changed file | Collision or unavailable parent |
| Syntax | Native rule test, Suricata configuration test and effective Sysmon settings | Parsing failure, missing files or ignored filters |
| Replay | Raw fixture, decoded fields, winning rule, negative result | Control triggers the target rule |
| Delivery | Source record, manager alert and indexed document with matching fields | Duplicate input or missing expected event |
| Rollback | Restore previous file, retest and repeat baseline query | Baseline rule no longer observed |

[Wazuh rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html) · [File integrity monitoring settings](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html)

---

[Lab guide](../README.md#lab-guide) · [Previous](11-log-source-integration.md) · [Next](13-dashboard-configuration.md)
