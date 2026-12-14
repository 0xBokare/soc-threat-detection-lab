[Lab guide](../README.md#lab-guide) · [Previous](10-sysmon-installation.md) · [Next](12-detection-engineering.md)

# 11 · Log source integration

Back up each configuration outside watched rule directories. Work on one source at a time and record the baseline before adding custom rules.

```bash
backup="/root/soc-$(date -u +%Y%m%dT%H%M%SZ)"
sudo install -d -m 700 "$backup"
sudo cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/rules /etc/suricata "$backup/"
sudo grep -nE 'journald|auth.log|eve.json|directories' /var/ossec/etc/ossec.conf
```

## SSH source selection

The journal supplied the SOC-002 sample. SOC-005 used a file record. For a new deployment, start with the existing journal subscription and verify SSH coverage. Use the following alternative only when the file exists, receives fresh messages and its overlap with journald is understood.

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>
```

When both inputs are required, retain source locations and group matching records during analysis. Avoid disabling the entire journal subscription to address possible SSH overlap.

## Real-time integrity monitoring

In the existing `syscheck` section, keep monitoring enabled. Retain `scan_on_start` and `alert_new_files` set to `yes` and the 43,200-second scan interval. Replace the original combined directory entry with these entries. Preserve the separate boot and system paths and review existing exclusions.

```xml
<directories realtime="yes">/etc</directories>
<directories>/usr/bin,/usr/sbin</directories>
```

For a smaller test scope, use a dedicated existing lab directory and adjust the case query. Consult [FIM settings](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html).

## Validate and recover

```bash
sudo /var/ossec/bin/wazuh-logcollector -t &&
sudo /var/ossec/bin/wazuh-syscheckd -t &&
sudo /var/ossec/bin/wazuh-analysisd -t &&
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
sudo tail -n 50 /var/ossec/logs/ossec.log
```

Wait for the baseline scan and confirm that real-time monitoring is active. In a disposable lab, create the marker once with an exclusive open so an existing file cannot be overwritten.

```bash
sudo python3 - <<'END'
with open('/etc/soc-fim-new-test.txt', 'x') as marker:
    marker.write('SOC_FIM_NEW_FILE_001 - New file detection test\n')
END
```

Compare the resulting path, digest and mode with [Case 004](../investigations/04-file-integrity-monitoring/README.md). For rollback, preserve error logs, restore only the changed files from the timestamped backup and move newly added rules outside the loaded directories. Repeat the applicable native tests, restart only the affected service and confirm baseline event delivery.

## Evidence boundary

The [manager extract](../configurations/wazuh/manager-ossec.conf) includes both SSH collection paths because the editor shows both. Use one primary source where possible. Preserve a private copy of any pre-existing exclusions before adapting the FIM directory list. Compare the Windows [channel check](10-sysmon-installation.md) and the [network check](09-suricata-installation.md) before moving to the detection chapter.

---

[Lab guide](../README.md#lab-guide) · [Previous](10-sysmon-installation.md) · [Next](12-detection-engineering.md)
