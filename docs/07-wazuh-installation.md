[Lab guide](../README.md#lab-guide) · [Previous](06-windows-installation.md) · [Next](08-wazuh-agent-configuration.md)

# 07 · Wazuh installation

### What happened on December 9

The operator consulted the [4.14 quickstart screenshot](../screenshots/02-wazuh/01-quickstart-414.png) and launched the all-in-one assistant with `-a -i`. The log explicitly says the OS was outside its recommended list and hardware checks were ignored. The rebuild command below omits the override. Resolve compatibility and capacity warnings before repeating the installation.

![Installation assistant 4.14.11 and its warnings](../screenshots/05-troubleshooting/01-installer-warnings.png)

| UTC | Installer evidence | Verification |
|---|---|---|
| 01:32:10 | Assistant starts and selects `/var/log/wazuh-install.log` | Record version and preserve a restricted copy of the log |
| 01:32:17 | Web interface port 443 selected | Check for conflicting listeners |
| 01:32:30–33 | Repository, certificates and `wazuh-install-files.tar` created | Protect the cluster key, private keys and passwords |
| 01:32:33–01:33:18 | Indexer installed and started | Check service status and indexer logs |
| 01:33:25 | Indexer security initialized and manager installation begins | The capture ends here. Later dashboard and endpoint records establish that the system subsequently worked |


On a supported Ubuntu release, use the vendor quickstart for the chosen release. For the 4.14 branch, download the installer from the release channel, verify its origin and review it before execution.

```bash
umask 077
curl -fSLo wazuh-install.sh https://packages.wazuh.com/4.14/wazuh-install.sh
less wazuh-install.sh
# On a fresh guest after review
sudo bash wazuh-install.sh -a
```

Store generated credentials and the installer archive privately. Restrict access to the dashboard, trust the correct certificate and sign in using the configured hostname. Verify the following services individually if any line reports a failure.

```bash
systemctl is-active wazuh-manager wazuh-indexer filebeat wazuh-dashboard
sudo /var/ossec/bin/wazuh-control info
sudo filebeat test output
sudo /var/ossec/bin/agent_control -l
```

Expect the local server as 000. If the dashboard is still initializing, check indexer health and `sudo journalctl -u wazuh-dashboard -u wazuh-indexer -n 60`. Confirm available disk and memory before restarting services.

## First access

Use the trusted dashboard hostname from Kali and confirm that the initial overview loads. The enrollment chapter shows the sign-in and empty inventory. An accessible login page alone cannot confirm indexing. Use a new endpoint event to test that path.

---

[Lab guide](../README.md#lab-guide) · [Previous](06-windows-installation.md) · [Next](08-wazuh-agent-configuration.md)
