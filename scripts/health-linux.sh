#!/usr/bin/env bash
# Read-only on the lab manager. No raw alert payloads or configuration output.
set -u
date -u '+%Y-%m-%dT%H:%M:%SZ'
status=0
for unit in wazuh-manager wazuh-indexer filebeat wazuh-dashboard suricata; do
  if state=$(systemctl is-active "$unit"); then
    printf '%s %s\n' "$unit" "$state"
  else
    printf '%s %s\n' "$unit" "${state:-unknown}"
    status=1
  fi
done
for path in /var/ossec/logs/alerts/alerts.json /var/log/suricata/eve.json; do
  stat --format='%n bytes=%s modified_epoch=%Y' "$path" || status=1
done
for path in /var/ossec/etc/ossec.conf /etc/suricata/suricata.yaml; do
  sha256sum -- "$path" || status=1
done
exit "$status"
