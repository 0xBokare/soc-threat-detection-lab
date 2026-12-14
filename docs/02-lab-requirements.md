[Lab guide](../README.md#lab-guide) · [Previous](01-project-overview.md) · [Next](03-virtual-machine-setup.md)

# 02 · Lab requirements

For a new build, use the [isolated deployment guide](../configurations/examples/README.md). The screenshots document the original hardware limits.

## Media and host preparation

1. Keep the physical Kali installation. No additional Kali VM is needed for the demonstrated topology. Record the host state before allocating guest memory.

```bash
cat /etc/os-release
lscpu | grep -Ei 'architecture|virtualization|cpu.s.'
free -h
df -h "$HOME"
VBoxManage --version
VBoxManage list hostinfo
```

2. If VirtualBox is absent, use the [Kali VirtualBox host guide](https://www.kali.org/docs/virtualization/install-virtualbox-host/). Confirm hardware virtualization is available in firmware. If the driver fails after a kernel update, compare `uname -r` with the installed kernel headers and verify `lsmod | grep vboxdrv` before troubleshooting guest networking.
3. Obtain licensed [Windows installation media](https://www.microsoft.com/en-in/software-download/windows10ISO) and the [Ubuntu Server AMD64 ISO](https://ubuntu.com/download/server). The December 9 inventory shows Windows 10 Home build 19045.2965. The [December 12 inventory](../investigations/03-powershell-execution/evidence/01-agent-summary.png) shows build 19045.6456. Standard Windows 10 support ended in October 2025. Keep that historical guest isolated for reproduction, or choose a maintained Windows release for a fresh deployment. Choose an Ubuntu LTS release listed by the Wazuh assistant, such as 24.04 LTS.
4. On Kali, compare each downloaded image with the publisher's verified SHA-256 value for the exact release, edition, language and architecture. Retain a record of the download URL, image name, digest and verification date. A locally computed hash by itself cannot establish authenticity. Follow [Ubuntu’s image verification procedure](https://ubuntu.com/tutorials/how-to-verify-ubuntu).

```bash
cd "$HOME/Downloads"
sha256sum -- *.iso
```

## Resource choices

| Item | Evidence | Rebuild decision |
|---|---|---|
| Ubuntu | Initial VM profile 2048 MB, 25 GB SATA VDI, VMSVGA | The [Wazuh quickstart](https://documentation.wazuh.com/current/quickstart.html) sizes 1–25 agents at 4 vCPU, 8 GiB and 50 GB for 90 days. Allow extra space for the OS and EVE logs. |
| Ubuntu root volume | SSH banner shows 48.1% of 11.21 GB used | Verify actual mounted capacity. Increasing the VDI alone may leave the filesystem unchanged. |
| Windows | Wazuh inventory reports one core and 2 GB | For an interactive lab, budget two virtual CPUs, 4 GB and a 64 GB virtual disk if available. Check the chosen release’s requirements. |
| Host | Kali ran both guests and the analyst browser | Reserve memory and disk for the host, snapshots and temporary updates. Avoid starting the stack if the host is already swapping heavily. |

---

[Lab guide](../README.md#lab-guide) · [Previous](01-project-overview.md) · [Next](03-virtual-machine-setup.md)
