[Lab guide](../README.md#lab-guide) · [Previous](05-ubuntu-installation.md) · [Next](07-wazuh-installation.md)

# 06 · Windows installation

1. In VirtualBox choose **New**. Name the VM `Windows-10-SOC-Endpoint`. Select the Windows x64 ISO and choose manual installation if you need to review the wizard. Set CPU and memory, create a new virtual disk and check its path before continuing.
2. Under **Settings → Storage**, verify the ISO is in the optical drive and the empty VDI is attached to the virtual storage controller. Under **Network**, select the lab adapter. The original notes describe changing NAT to Bridged. For a historical Windows guest, prefer an isolated host-only adapter with pre-staged installers.
3. Boot from the ISO. Select language, time and keyboard. Choose Install, supply the license information appropriate to the media and select the matching edition. Choose Custom installation. On a fresh VM, select only its empty virtual disk and allow Setup to create partitions. Leave any host or existing data disk untouched.
4. After the first restart boot from the virtual disk. Remove the ISO if the setup wizard repeats. Complete the region, keyboard, account and privacy screens. Use a dedicated lab identity. Check the clock, time zone, maintenance status and network profile before collecting evidence.
5. Open PowerShell and record the installed identity. The VM name, Windows computer name and agent name can differ. In the event sample the computer field reads `Windows-10-SOC-` and the Wazuh label is longer.

```powershell
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber
Get-CimInstance Win32_ComputerSystem | Select-Object Name,TotalPhysicalMemory
Get-NetIPConfiguration
Get-Date -Format o
Get-TimeZone
```

![Windows desktop after setup in VirtualBox](../screenshots/01-infrastructure/02-windows-first-desktop.png)

**Checkpoint.** The guest boots without the ISO, the interface has an address on the intended network and the clock agrees with Kali. Save a clean powered-off snapshot before installing monitoring software.

---

[Lab guide](../README.md#lab-guide) · [Previous](05-ubuntu-installation.md) · [Next](07-wazuh-installation.md)
