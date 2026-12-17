# 6. RDP brute force and lateral movement to Windows

**MITRE:** T1110.001 Password Guessing (Credential Access), then T1021.001 Remote Desktop Protocol (Lateral Movement)  
**Target:** WIN11 (`192.168.64.3`)  
**Run from:** LINUX-EP (`192.168.64.4`), the host I compromised in #5

Now that I had a foothold on LINUX-EP, I used it to attack the Windows workstation next to
it. I brute-forced RDP from the compromised server and then logged in, so this is the
lateral-movement step of my chain.

## Setup (on WIN11)
```powershell
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
net accounts /lockoutthreshold:0                      # no lockout, so the attack runs to completion
net user labuser 'Password123!' /add
net localgroup "Remote Desktop Users" labuser /add
```

## What I ran (from LINUX-EP)
```bash
hydra -l labuser -P pass.txt -t 1 rdp://192.168.64.3          # same 20-entry list as #5
# then the cracked credential in a real RDP session
xvfb-run xfreerdp /v:192.168.64.3 /u:labuser /p:'Password123!' /cert:ignore
```
```
[3389][rdp] host: 192.168.64.3   login: labuser   password: Password123!
1 of 1 target successfully completed, 1 valid password found
```

## What happened (2026-12-17 20:08 UTC)
Alerts on WIN11 with source IP `192.168.64.4`.

| Time (UTC) | rule.id | level | count | Windows event | description |
|---|---|---|---|---|---|
| 20:08:25-47 | 60122 | 5 | 17 | 4625, logon type 3 | Logon failure: unknown user or bad password |
| 20:08:33, 20:08:43 | 60204 | 10 | 2 | 4625 | Multiple Windows logon failures |
| 20:08:48 | 92657 | 6 | 1 | 4624, logon type 3 | Successful remote logon: labuser, NTLM (Hydra's hit) |
| 20:09:05 | 92653 | 3 | 1 | 4624, logon type 10 | labuser logged on using Remote Desktop |
| 20:11:19 | 100100 | 10 | 1 | 4624, logon type 10 | my custom rule: successful RDP interactive logon by labuser from 192.168.64.4 |

19 failures from the wrong passwords, then a success, all in 25 seconds. Every 4625 carried
`subStatus 0xC000006A` (a bad password for a valid account) and `workstationName linux-ep`,
so my attacking host's name leaked into the victim's logs.

## Reading the Windows logon events
- 4625 / logon type 3 is a failed network logon. With Network Level Authentication, RDP
  checks the password before a desktop session exists, so the guesses showed up as type 3,
  not type 10.
- subStatus `0xC000006A` means the account exists but the password is wrong. `0xC0000064`
  would mean the account doesn't exist, so this told me I already had a valid username.
- 4624 / logon type 10 is the interactive Remote Desktop session, the point where I was on
  the desktop.
- `ipAddress` and `workstationName` pointed back at LINUX-EP, a server with no reason to
  RDP into a workstation, which is the lateral-movement signal.

## Why my custom rule didn't fire at first
My first version of rule `100100` was a child of the generic logon-success rule `60106` and
matched logon type 10. It never fired during the attack. Wazuh's built-in rule `92653` is
also a child of `60106` and matched the same event first, winning at level 3, which is easy
to miss in triage.

I fixed it by chaining my rule off `92653`, so it only runs after the built-in rule matches.
```xml
<rule id="100100" level="10">
  <if_sid>92653</if_sid>
  <field name="win.eventdata.logonType">^10$</field>
  <description>Lab: Successful RDP interactive logon by $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
  <mitre><id>T1021.001</id></mitre>
</rule>
```
After redeploying, my next RDP session raised `100100` at level 10. The lesson I took from
this is to test a custom rule against a real event and check which sibling rules can match
first.

## Network view
Suricata on LINUX-EP didn't alert on the outbound RDP brute force. Both hosts are inside
`HOME_NET`, and the ET ruleset mostly looks for inbound RDP scanning, so the Windows
Security log was my only source for this one.

## My response
- **Verdict:** true positive. Successful RDP brute force and interactive logon. With #5,
  this is lateral movement from a compromised Linux server to a workstation.
- **Contain:** disable `labuser`, log off its sessions (`logoff <id>`) and block
  `192.168.64.4` → `192.168.64.3:3389`. Treat LINUX-EP as attacker-controlled.
- **Scope:** review everything `labuser` did after 20:08:48 (process creation, Sysmon, new
  accounts, scheduled tasks) and check whether LINUX-EP touched any other hosts.
- **Harden:** restore account lockout, restrict RDP to an admin jump host, keep NLA on, add
  MFA and remove weak local accounts.
