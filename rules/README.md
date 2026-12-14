[Project index](../README.md#analyst-resources)

# Rules and provenance

| Component | Evidence | How to use it |
|---|---|---|
| [Wazuh rule 100200](wazuh/local_rules.xml) | [Editor](../investigations/05-custom-detection/evidence/01-rule-xml.png) and [indexed result](../investigations/05-custom-detection/evidence/04-custom-detail.png) | Review the custom rule element. Preserve existing 100001 and other local definitions. |
| [Suricata SID 1000001](suricata/local.rules) | Recorded rule text and [indexed fields](../investigations/01-network-icmp-detection/evidence/05-sid-1000001.png) | Check local SID uniqueness and the active rule-files list before loading. |

These files contain the lab-specific logic. Do not overwrite an existing manager file with the single-rule extract. The [Windows agent](../configurations/wazuh/windows-agent-ossec.conf) and [Sysmon](../configurations/sysmon/sysmon-config.xml) files contain evidence notes only. The original XML for rules 100005 and 100503 was unavailable, so their descriptions in the catalog reflect observed alerts.

[Experimental rules and test cases](experimental/README.md) · [Catalog](detection-catalog.md) · [Review and rollback](../docs/12-detection-engineering.md) · [Acceptance tests](../validation/detection-test-matrix.md)
