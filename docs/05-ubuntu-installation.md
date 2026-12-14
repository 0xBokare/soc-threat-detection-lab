[Lab guide](../README.md#lab-guide) · [Previous](04-network-configuration.md) · [Next](06-windows-installation.md)

# 05 · Ubuntu installation

1. Create `Ubuntu-SOC-Server` as a Linux 64-bit VM. Attach the AMD64 server ISO, a new SATA disk and an adapter on the same lab network as Windows. Select manual setup. Start the guest and choose the server installer.
2. Follow the [Ubuntu Server installation guide](https://ubuntu.com/server/docs/tutorial/basic-installation/). Choose language and keyboard, select the server installation, and confirm that the Ethernet interface receives a suitable address. Use a proxy only if required by the lab. Confirm the archive mirror is reachable.
3. Review guided storage on the new guest disk. If using LVM, check the size assigned to the root logical volume. Confirm the disk identity before accepting the partition plan. The captured root filesystem was considerably smaller than the virtual disk.
4. Create a non-root administrative account and hostname. In the screenshots both are spelled `ubantu`. Preserve this spelling when searching the recorded evidence. Enable OpenSSH in the installer for remote administration and import the analyst’s public key when available. The screenshots establish SSH access but do not show which installation method enabled it.
5. Finish installation, disconnect the ISO and reboot. Sign in at the text console. Check the installed kernel, disk layout, interface and host identity.

```bash
cat /etc/os-release
uname -r
whoami
hostname
lsblk -f
df -h /
ip -br addr
ip route
timedatectl
sudo systemctl status ssh --no-pager
```

If SSH is absent, install `openssh-server` using the Ubuntu package manager and start it with `sudo systemctl enable --now ssh`. Verify the server host key fingerprint from the guest console with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` before accepting a first connection.

[Ubuntu text console](../screenshots/01-infrastructure/03-ubuntu-tty.png)

![Custom login banner showing the transition from loopback to the guest address](../screenshots/01-infrastructure/04-ubuntu-issue-banner.png)

### The login banner and headless workflow

The original workflow backed up `/etc/issue` before adding an address display. Preserve the first backup. On a private lab console only, edit the file with `sudoedit /etc/issue` after running `sudo cp -n /etc/issue /etc/issue.backup`. The following version selects the interface explicitly. Substitute the actual guest NIC.

```text
UBUNTU SOC SERVER
Lab IPv4 address  \4{enp0s3}
```

The original banner included the username. Omit it on shared consoles. The earlier display showed 127.0.0.1. This points back to the local machine. Wait for DHCP and compare the displayed address with `ip -4 addr show enp0s3`. Restore the saved file if the banner is unhelpful. The console banner does not configure the SSH daemon.

```bash
# Kali, after a clean shutdown of the guest
VBoxManage list vms
VBoxManage list runningvms
VBoxManage showvminfo "Ubuntu-SOC-Server" | grep "NIC 1"
VBoxManage startvm "Ubuntu-SOC-Server" --type headless
ssh ubantu@10.39.148.1
```

Check that the shell now reports the expected user and hostname. Exit the session to return to Kali. For a planned shutdown use `VBoxManage controlvm "Ubuntu-SOC-Server" acpipowerbutton` and verify the running list. The notes record a failed ACPI request while paused. Resume a paused VM with `VBoxManage controlvm "Ubuntu-SOC-Server" resume` before requesting shutdown. A forced power cut can interrupt index writes.

---

[Lab guide](../README.md#lab-guide) · [Previous](04-network-configuration.md) · [Next](06-windows-installation.md)
