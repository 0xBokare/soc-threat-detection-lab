[Lab guide](../README.md#lab-guide) · [Previous](02-lab-requirements.md) · [Next](04-network-configuration.md)

# 03 · Virtual machine setup

![Initial VirtualBox inventory and Ubuntu guest profile](../screenshots/01-infrastructure/01-virtualbox-lab.png)

VirtualBox labels the guest type Ubuntu 25.04. The login prompt and SSH banner report Ubuntu 26.10 with kernel 7.3.0-11-generic. The profile describes VM defaults. Use the running guest’s `/etc/os-release` when deciding package compatibility. The initial memory setting does not establish the final allocation.

## Build the two guests

1. In VirtualBox Manager, create Windows-10-SOC-Endpoint and Ubuntu-SOC-Server as separate 64-bit guests with independent virtual disks. Check the free space on the physical host first. Keep snapshots outside the repository.
2. Select the correct ISO under Storage for each machine. Keep the optical drive available during installation and verify the virtual disk before partitioning. The inventory above is a post-installation view with an empty optical drive.
3. Open Settings → Network → Adapter 1. The original build changed NAT to Bridged Adapter on the active host interface. For a rebuild of the historical Windows image use host-only networking with staged installers. Keep the virtual cable connected on both VMs.
4. Use the guest-specific chapters for the installers. After first boot remove the ISO, verify each machine can boot independently, and record the actual OS version. Save a powered-off baseline before changing monitoring policies.

```bash
VBoxManage list vms
VBoxManage showvminfo "Windows-10-SOC-Endpoint" --machinereadable
VBoxManage showvminfo "Ubuntu-SOC-Server" --machinereadable
```

Keep the output private because it includes identifiers and paths. Check memory, CPUs, disk attachment and the active NIC. A bridged guest needs its own lease. The host and guest must have distinct addresses. See [network verification](04-network-configuration.md).

---

[Lab guide](../README.md#lab-guide) · [Previous](02-lab-requirements.md) · [Next](04-network-configuration.md)
