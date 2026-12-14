[Lab guide](../README.md#lab-guide) · [Previous](03-virtual-machine-setup.md) · [Next](05-ubuntu-installation.md)

# 04 · Network configuration

![Network topology](../architecture/network-topology.png)

## Prove connectivity before installing agents

The captured Kali interface was `wlan0` at 10.39.148.10/24. Both guests were directly reachable. Windows replied twice at 10.39.148.140 and Ubuntu twice at 10.39.148.1 with zero loss. The notes identify 10.39.148.209 as the gateway. Confirm each lease locally. Never assume that the .1 address is the gateway.

| Check | Expected result | If it fails |
|---|---|---|
| VirtualBox adapter | Both guests use the intended network with cable connected | Check adapter type, selected physical NIC and guest link state |
| Guest routes | Local subnet is reachable directly | Check DHCP and subnet prefix. For changing leases use reservations on the controlled lab network |
| Kali to Ubuntu | Verified SSH host key and expected shell | Check the console, SSH unit and source-scoped access rules |
| Windows to Ubuntu after deployment | TCP 1515 for registration and TCP 1514 for event transport | Check manager listeners, routing and local firewall policy separately |
| Analyst to dashboard | TCP 443 and expected server certificate | Confirm dashboard health and the certificate’s DNS name |

A bridged Wi-Fi network may isolate clients. In that case move all three systems onto an authorized host-only segment and update the manager address, sensor interface, HOME_NET and SSH source condition together. Keep the guest firewall enabled.

Kali Linux runs on the physical workstation. VirtualBox hosts the Ubuntu SOC server and the Windows 10 guest. Both guests used bridged networking on the lab subnet. The server runs the manager, indexer, dashboard and Suricata. The endpoint sends Windows events to the manager. Analysts use the browser on Kali.

| System | Lab address | Role in the evidence |
|---|---|---|
| Kali Linux | 10.39.148.10 | Analyst console and known SSH client |
| Ubuntu-SOC-Server | 10.39.148.1 | Hostname `ubantu`, local agent 000, SSH server and sensor |
| Windows-10-SOC-Endpoint | 10.39.148.140 | Agent 004, Sysmon and ICMP source |
| Gateway | 10.39.148.209 | Recorded network setting, outside case scope |

## Sensor visibility

The manager processes local events as agent 000. This explains why an ICMP packet sent by Windows appears under Ubuntu while process creation appears under 004. A bridged sensor can inspect packets delivered to its interface. This test establishes visibility for traffic addressed to Ubuntu only.

A searchable document depends on collection, decoding, rule selection, forwarding, indexing and dashboard filters. The manager alert file separates detection from search problems. If a matching record exists there, verify forwarding and the date-specific index before changing detection logic.

## Operational constraints

The central services share CPU, memory and disk. One VM outage interrupts collection and review together. Retain evidence outside the VM before rebuilding it. Keep administration on a restricted lab network, validate TLS certificates and restrict indexer access to trusted services. For a new isolated build, change all addresses consistently.

[VirtualBox inventory](../screenshots/01-infrastructure/01-virtualbox-lab.png) · [Initial dashboard](../screenshots/02-wazuh/03-first-overview.png)


## What the inventory actually established

The initial drawing proposed a second Linux endpoint. The [manager listing](../investigations/04-file-integrity-monitoring/evidence/03-agent-inventory.png) shows 000 as Active/Local and 004 as Active. Ubuntu supplied Linux telemetry locally. A separate remote Linux agent is outside the demonstrated build. The browser runs on Kali while the dashboard service runs on Ubuntu.

| Initiator | Destination | Purpose | Evidence or test |
|---|---|---|---|
| Kali | Ubuntu TCP 22 | Administration | Successful shell and identity checks |
| Kali | Ubuntu TCP 443 | Browser searches | Installer setting and dashboard captures |
| Windows | Manager TCP 1515 | Default enrollment path | Check during enrollment only |
| Windows | Manager TCP 1514 | Default agent transport | Confirm current keepalive and an indexed marker |
| Windows or Kali | Ubuntu ICMP | Sensor tests | Different senders on December 9 and 12 |
| Dashboard | Manager API, typically TCP 55000 | Agent and management data | Local integration. Check dashboard logs on API errors |
| Filebeat and dashboard | Indexer HTTPS, typically TCP 9200 | Write and query events | Check Filebeat output and the target index |

The default ports are deployment guidance. Captures do not prove every firewall or bind setting. On Ubuntu inspect `sudo ss -lntp` and compare configured listeners against these roles. Keep internal APIs private. Do not expose the indexer to Windows merely to enroll the agent.

## Where to look for an event

1. Windows Event Viewer records Sysmon’s provider, record ID and process GUID. The endpoint agent forwards subscribed records. A green enrollment status alone cannot prove this channel is being read.
2. The Ubuntu sensor writes one JSON object per EVE record. Logcollector reads the configured path. A single EVE file can contain DNS, DHCP, flow and alert records. Match the event type before evaluating a signature.
3. The SSH service writes messages that may reach both the system journal and a text file. Syscheck instead reports state transitions against its baseline. Neither needs a separate remote agent here.
4. Analysis applies decoders and rules. The manager stores matching alerts locally. Filebeat forwards those alerts to the indexer. Search the alert index for the event date and expand the source document. Events outside the alert policy may exist only at the source.

[Wazuh architecture reference](https://documentation.wazuh.com/current/getting-started/architecture.html)

---

[Lab guide](../README.md#lab-guide) · [Previous](03-virtual-machine-setup.md) · [Next](05-ubuntu-installation.md)
