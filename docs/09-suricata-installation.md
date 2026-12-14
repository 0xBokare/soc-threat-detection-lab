[Lab guide](../README.md#lab-guide) · [Previous](08-wazuh-agent-configuration.md) · [Next](10-sysmon-installation.md)

# 09 · Suricata installation

## Prepare Ubuntu telemetry

Install the distribution packages on a fresh guest. The repository version may differ from the recorded Suricata 8.0.6. Keep existing SSH access settings and use saved messages for rule testing.

```bash
sudo apt-get update
sudo apt-get install suricata jq
suricata -V
ip -br link
```

Before changing the sensor, save the existing configuration and rules outside the active rules directory. The [collector configuration guide](11-log-source-integration.md) includes a backup procedure.

## Suricata sensor and EVE

Confirm the service capture interface with `systemctl cat suricata`. In `/etc/suricata/suricata.yaml`, set the active capture interface to the lab NIC and set `vars.address-groups.HOME_NET` to `"[10.39.148.0/24]"` for this topology. Keep existing rules. Add the [ICMP signature](../rules/suricata/local.rules) once to `/etc/suricata/rules/local.rules` and reference that absolute path under the existing `rule-files` list. Verify that the enabled EVE output includes alerts.

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml &&
  sudo systemctl restart suricata &&
  sudo systemctl is-active suricata
sudo tail -n 10 /var/log/suricata/eve.json | jq -c '.event_type'
```

On the Ubuntu manager, add this block once inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`. Use the [configuration checks and restart procedure](11-log-source-integration.md#validate-and-recover) before checking the dashboard. The file integrity test in that section is a separate exercise.

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```

If parsing fails, preserve the affected lines and compare fresh complete records with the older file. Check output format, rotation and permissions. [Earlier Discover capture](../screenshots/03-suricata/01-suricata-discover-preflight.png) · [Integration reference](https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html)

## YAML merge example for a fresh installation

Inspect the service invocation before editing YAML. The sample below shows relevant keys only. Merge them into existing sections, retaining the distribution rules, other output types and interface options. Never paste a second top-level `outputs` or `vars` block.

```yaml
vars:
  address-groups:
    HOME_NET: "[10.39.148.0/24]"
af-packet:
  - interface: enp0s3
rule-files:
  - suricata.rules
  - /etc/suricata/rules/local.rules
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
```

On the original Ubuntu instance, the network was `10.39.148.0/24` and indexed records show `enp0s3`. The capture method and complete YAML are illustrative. If the service passes a different interface on its command line, reconcile that with the configuration. Ensure every listed rules file exists. Check the configured default rule path before using a relative filename.

```bash
sudo systemctl cat suricata
sudo grep -nE 'HOME_NET:|interface:|default-rule-path:|rule-files:|eve-log:|filename:' /etc/suricata/suricata.yaml
sudo grep -R -n 'sid:1000001;' /etc/suricata/rules /var/lib/suricata/rules
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo journalctl -u suricata -n 40 --no-pager
sudo stat /var/log/suricata/eve.json
```

The initial Kali run requested 20 echoes. The stored terminal capture ends at sequence 15. Discover later showed **11 hits** filtered by `rule.groups:suricata` during 10:30–11:30 IST on December 9. Individual rows show source 10.39.148.10 and destination 10.39.148.1. These totals describe different stages. The December 12 Windows test used 10.39.148.140.

![December 9 Discover view showing Kali as the source](../screenshots/03-suricata/01-suricata-discover-preflight.png)

### Inspect malformed EVE records without changing evidence

An earlier full-file parse reported an invalid numeric literal near line 4714, column 375. Preserve the source before inspection. Treat the line number as specific to that file generation. A rotated file may differ. To inspect a retained copy, use the following read-only commands.

```bash
sudo sed -n '4714p' /var/log/suricata/eve.json | jq -e .
sudo jq -Rn 'inputs | input_line_number as $n |
  try (fromjson | empty) catch {line:$n,error:.}' /var/log/suricata/eve.json | head
sudo tail -n 2000 /var/log/suricata/eve.json | jq -Rr '
  fromjson? | .event_type // "unknown"' | sort | uniq -c
```

The last command counts successfully parsed rows only. Compare the failure list with rotation times and check whether newly completed lines parse. Avoid truncating EVE or assuming a single historical parse failure stopped all ingestion. [Suricata setup reference](https://docs.suricata.io/en/latest/quickstart.html)

[Recorded network setting](../configurations/suricata/suricata.yaml)

---

[Lab guide](../README.md#lab-guide) · [Previous](08-wazuh-agent-configuration.md) · [Next](10-sysmon-installation.md)
