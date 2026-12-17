# 10. Clearing event logs (covering tracks)

**MITRE:** T1070.001 Clear Windows Event Logs (Defense Evasion)  
**Target:** WIN11 (`192.168.64.3`)  
**Run as:** SYSTEM on WIN11

For the last step of my intrusion I wiped the Windows Security log to erase the evidence of
#6 to #9, the logons, the rogue admin and the scheduled task. I wanted to prove to myself
that central log forwarding beats this.

## What I ran
```powershell
wevtutil cl Security
```

## What happened (2026-12-17 20:24:07 UTC)
On WIN11 the Security log dropped from 3,902 records to 9. In the SIEM.

| Time (UTC) | rule.id | level | source | description |
|---|---|---|---|---|
| 20:24:07 | 63103 | 5 | Security 1102 | The audit log was cleared (subject: `SYSTEM`) |
| - | - | - | Sysmon 1 | `wevtutil.exe cl Security` process, logged on the host, no alert |

## Why the wipe didn't work
The logs were already forwarded. The Wazuh agent ships events within seconds, so clearing
the local log never touched the SIEM's copy. After the clear, the SIEM still held 917 WIN11
Security-log alerts from earlier in the session, including the evidence I was trying to
destroy.

| Event | Count | From |
|---|---|---|
| 4625 failed logon | 32 | RDP brute force (#6) |
| 4624 successful logon | 12 | RDP intrusion (#6) |
| 4720 / 4722 / 4738 account created / enabled / changed | 2 / 2 / 2 | `labuser` (#6 setup) and `hacker` (#7) |
| 4732 member added to local group | 4 | `hacker` → Administrators (#7), `labuser` → Remote Desktop Users |
| 4698 scheduled task created | 7 | persistence task (#9) plus rule-validation tasks |

The clear also generated its own 1102 event, so the cover-up logged itself.

## Why log clearing only rated level 5
Built-in rule 63103 rates a cleared Security log at level 5, the same as one failed login.
The `wevtutil` process raised nothing, and only the Security log writes 1102, so clearing
the System, Sysmon or PowerShell logs wouldn't trigger 63103 at all.

I wrote two custom rules (level 12).
```xml
<!-- Escalate the 1102 event itself -->
<rule id="100130" level="12">
  <if_sid>63103</if_sid>
  <description>Lab: Windows Security log cleared by $(win.logFileCleared.subjectUserName) (possible anti-forensics)</description>
  <mitre><id>T1070.001</id></mitre>
</rule>

<!-- Catch clearing of ANY log from the process side (Sysmon Event 1) -->
<rule id="100131" level="12">
  <if_sid>61603</if_sid>
  <field name="win.eventdata.image" type="pcre2">(?i)\\wevtutil\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)\s(cl|clear-log)\s</field>
  <description>Lab: Event log cleared with wevtutil: $(win.eventdata.commandLine)</description>
  <mitre><id>T1070.001</id></mitre>
</rule>
```
I validated them at 20:27:10 UTC.
```
20:27:36  100130  L12  Lab: Windows Security log cleared by SYSTEM (possible anti-forensics)
20:27:36  100131  L12  Lab: Event log cleared with wevtutil: "C:\WINDOWS\system32\wevtutil.exe" cl Security
```
The 1102 event stores the actor under `win.logFileCleared.*`, not `win.eventdata.*`. My
first version of the rule printed a blank username until I fixed that field.

## My response
- **Verdict:** true positive. Deliberate anti-forensics by a SYSTEM process, which confirms
  an active intruder.
- **Contain:** isolate WIN11 right away. In my chain this wipe was the attacker's last step,
  covering everything from #6 to #9.
- Investigate from the SIEM, not the host. I rebuilt the timeline from the forwarded events
  (logons, account changes, tasks, PowerShell script blocks). The host's own logs can't be
  trusted after this.
- **Harden:** forward logs centrally (done), alert on 1102/104 and `wevtutil cl` /
  `Clear-EventLog` at high severity, and restrict who can clear logs.
