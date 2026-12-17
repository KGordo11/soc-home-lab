# 0. Building the lab

How I built the lab from scratch, in order, so I can rebuild it. It all runs on one Apple
Silicon Mac (32 GB RAM) in UTM 5 (QEMU, ARM64 guests). The credentials here are placeholders
and I keep the real ones outside the repo.

## 1. Network and VM layout
I put all the VMs on UTM's Shared Network (NAT), `192.168.64.0/24`. The Mac is the gateway
at `.1` and I use it as the attacker. I gave every VM a static IP so the detections and docs
stay stable across rebuilds.

| VM | OS | vCPU | RAM | Disk | IP |
|---|---|---|---|---|---|
| SIEM | Ubuntu Server 24.04.5 ARM64 | 4 | 8 GB | 80 GB | 192.168.64.2 |
| WIN11 | Windows 11 Pro ARM64 (26100) | 4 | 8 GB | 64 GB | 192.168.64.3 |
| LINUX-EP | Ubuntu Server 24.04.5 ARM64 | 2 | 2 GB | 20 GB | 192.168.64.4 |
| DATA (v2) | Ubuntu Server 24.04.5 ARM64 | 4 | 8 GB | 60 GB | 192.168.64.5 |

Wazuh's indexer needs the RAM. 8 GB on the SIEM is the practical minimum.

## 2. Unattended install for the Ubuntu VMs (SIEM and LINUX-EP)
Instead of clicking through the installer, each Ubuntu VM boots the server ISO plus a
small cloud-init "seed" ISO labelled `cidata`. Subiquity reads it and installs with
no prompts (except one "Continue with autoinstall?" confirmation).

`user-data` (one per VM, change `hostname` and the IP).
```yaml
#cloud-config
autoinstall:
  version: 1
  identity:
    hostname: siem
    username: <user>
    password: "<sha512-crypt hash from: openssl passwd -6>"
  ssh:
    install-server: true
    authorized-keys: ["<your ssh public key>"]
  network:
    version: 2
    ethernets:
      lan:
        match: {name: "en*"}
        addresses: [192.168.64.2/24]
        routes: [{to: default, via: 192.168.64.1}]
        nameservers: {addresses: [192.168.64.1, 1.1.1.1]}
  storage:
    layout: {name: lvm, sizing-policy: all}
  packages: [qemu-guest-agent]
  shutdown: poweroff
```
Build the seed ISO on macOS (the folder holds `user-data` and an `instance-id` line in
`meta-data`).
```bash
hdiutil makehybrid -iso -joliet -default-volume-name cidata -o seed-siem.iso seed-siem/
```
Attach both ISOs to the VM, boot, confirm autoinstall, and remove the ISOs after it powers
off.

## 3. SIEM with Wazuh all-in-one
```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a          # manager + indexer + dashboard on one host (~5 min)
```
Set a memorable admin password. It must contain upper and lower case letters, a number,
and one of `. * + ? -`.
```bash
sudo bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/wazuh-passwords-tool.sh -u admin -p '<password>'
```
Dashboard: `https://192.168.64.2` (self-signed certificate).

## 4. LINUX-EP with Suricata and the Wazuh agent
Suricata (network IDS) with the free Emerging Threats ruleset.
```bash
sudo apt-get install -y suricata
IF=$(ip -o -4 route show to default | awk '{print $5}')        # enp0s1
sudo sed -i "s/^\(\s*- interface:\s*\)eth0/\1$IF/" /etc/suricata/suricata.yaml
sudo sed -i 's|^\(\s*HOME_NET:\s*\).*|\1"[192.168.64.0/24]"|' /etc/suricata/suricata.yaml
sudo suricata-update                     # ~53,700 ET Open rules
sudo systemctl enable --now suricata
```
Wazuh agent (pin the version to match the manager).
```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring \
  --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo WAZUH_MANAGER=192.168.64.2 WAZUH_AGENT_NAME=LINUX-EP apt-get install -y wazuh-agent=4.14.11-1
sudo apt-mark hold wazuh-agent
```
Ship Suricata's alerts by adding this to `/var/ossec/etc/ossec.conf`, then start the agent.
```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```
SSH authentication logs are collected by the agent's default configuration.

## 5. WIN11 Windows endpoint
1. Create the VM with UTM's Windows wizard. Enable "Install drivers and SPICE tools",
   boot the Windows 11 ARM64 ISO, and choose Windows 11 Pro (needed for RDP).
2. At the Microsoft-account screen, press `Shift+F10` and run `start ms-cxh:localonly` to
   create a local account.
3. Install the UTM guest tools from the attached CD (VirtIO drivers + QEMU guest agent).
4. In an admin PowerShell, configure the endpoint.

```powershell
# Static IP
$if = Get-NetAdapter | ? Status -eq Up | select -First 1
Set-NetIPInterface -InterfaceIndex $if.ifIndex -Dhcp Disabled
New-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress 192.168.64.3 -PrefixLength 24 -DefaultGateway 192.168.64.1
Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses 192.168.64.1,1.1.1.1

# Sysmon (ARM64 build) with the SwiftOnSecurity config
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip; Expand-Archive Sysmon.zip
Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile sysmonconfig.xml
.\Sysmon\Sysmon64a.exe -accepteula -i sysmonconfig.xml

# Advanced audit policy (logons, account/group changes, scheduled tasks, process creation)
'Logon','Other Logon/Logoff Events','User Account Management','Other Object Access Events' |
  % { auditpol /set /subcategory:"$_" /success:enable /failure:enable }
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Process Creation" /success:enable

# PowerShell script-block logging (Event 4104)
New-Item -Force 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging 1

# Wazuh agent
Invoke-WebRequest https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi -OutFile wazuh-agent.msi
msiexec /i wazuh-agent.msi /q WAZUH_MANAGER=192.168.64.2 WAZUH_AGENT_NAME=WIN11

Rename-Computer -NewName WIN11 -Restart
```
Add the Sysmon and PowerShell channels to `C:\Program Files (x86)\ossec-agent\ossec.conf`
(the Security log is collected by default).
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

## 6. Custom rules (on the SIEM)
- Append the `<group name="local,custom_lab,">` block from
  [`../custom-rules/local_rules.xml`](../custom-rules/local_rules.xml) to
  `/var/ossec/etc/rules/local_rules.xml`.
- Validate and restart.
```bash
sudo /var/ossec/bin/wazuh-analysisd -t      # syntax check: no output means OK
sudo systemctl restart wazuh-manager
```

## 7. Verify
```bash
sudo /var/ossec/bin/agent_control -l        # on SIEM: LINUX-EP and WIN11 should be Active
```
In the dashboard, check that Threat Hunting shows `suricata` alerts from LINUX-EP and
`sysmon` / `windows` alerts from WIN11.

## 8. Snapshot
Snapshot each VM once it works (`utmctl snapshot create <VM> --name clean-baseline`).
SIEM and WIN11 need to be powered off to snapshot (live snapshots fail on the SIEM's
memory size and on WIN11's GPU acceleration). A broken lab is then a restore, not a rebuild.

## 9. Data pipeline (v2)
Build DATA the same way as the other Ubuntu VMs (section 2, IP `192.168.64.5`), then.
```bash
sudo apt-get install -y docker.io docker-compose-v2
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-opensearch.conf && sudo sysctl --system
```
Copy [`../data-pipeline/`](../data-pipeline/) to the VM and follow its README to start the
stack, load the index template and retention policy, add the firewall rule, and add the
`<syslog_output>` block on the Wazuh manager. Grafana provisions its data sources and both
dashboards from files on first start.

If a backup of `ossec.conf` is ever restored on the manager, run
`sudo chown root:wazuh /var/ossec/etc/ossec.conf` afterwards. The file must be readable by
the `wazuh` group, or the manager fails to start.
