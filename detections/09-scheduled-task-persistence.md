# 9. Scheduled-task persistence

**MITRE:** T1053.005 Scheduled Task (Persistence and Execution)  
**Target:** WIN11 (`192.168.64.3`)  
**Run as:** SYSTEM on WIN11

I wanted my code to survive a reboot, so I made a scheduled task that runs at every logon
as SYSTEM and hid it behind an innocent name, "UpdateCheck".

## What I ran
```powershell
schtasks /create /tn UpdateCheck /tr "powershell -w hidden -c calc.exe" /sc onlogon /ru System
```
I used `calc.exe` in place of a real payload. `-w hidden` hides the window, `/sc onlogon`
runs it at every logon and `/ru System` runs it with full privileges.

## What happened (2026-12-17 20:20:21 UTC)
| Time (UTC) | rule.id | level | Windows event | description |
|---|---|---|---|---|
| 20:20:21 | 60228 | 4 | 4698 | A scheduled task was created: `\UpdateCheck` |

That was the only alert. The 4698 event carries the full task definition in `taskContent`.
Relevant parts below, HTML-escaped by Windows.
```
<Command>powershell</Command>  <Arguments>-w hidden -c calc.exe</Arguments>
<UserId>S-1-5-18</UserId>                       (SYSTEM)
<LogonTrigger> ... </LogonTrigger>               (runs at every logon)
subjectUserName = WIN11$                        (created by a SYSTEM process)
```

## Why one rule covers every task the same way
Rule 60228 is level 4 for every task created, so a Windows update, an installer and my
backdoor all looked identical. The details that made mine malicious were all inside
`taskContent`, and no built-in rule reads them.

I wrote custom rule `100120` (level 12). It fires when the task's action is a script
interpreter (PowerShell, cmd, wscript, mshta, rundll32…) and the task either runs as SYSTEM
or hides/encodes its command.
```xml
<rule id="100120" level="12">
  <if_sid>60228</if_sid>
  <field name="win.eventdata.taskContent" type="pcre2">(?is)^(?=.*Command&gt;\s*(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?\s*&lt;)(?=.*(UserId&gt;S-1-5-18&lt;|-w(indowstyle)?\s+hidden|\s-e(nc|ncodedcommand)?\s|\biex\b|downloadstring)).*</field>
  <description>Lab: Suspicious scheduled task $(win.eventdata.taskName): script interpreter running as SYSTEM or hidden</description>
  <mitre><id>T1053.005</id></mitre>
</rule>
```

I validated it against both a malicious and a benign task.
| Test | Task | Result |
|---|---|---|
| Malicious (20:22:15 UTC) | `UpdateCheck`: `powershell -w hidden`, SYSTEM, at logon | 100120, level 12 ✅ |
| Benign (20:23:02 UTC) | `LabBenignTask`: `cleanmgr.exe /sagerun:1`, SYSTEM, daily | 60228, level 4 only ✅ (no false positive) |

The benign task also runs as SYSTEM, so running as SYSTEM alone doesn't trip the rule. It
takes a script interpreter as the action, which is what separates the two.

## What the sources gave me
- 4698 (task created), 4699 (deleted) and 4702 (updated) need the *Other Object Access
  Events* audit subcategory, which I enabled in the lab's audit policy. Without it this
  attack is invisible in the Security log.
- `taskContent` was my most useful field, with the command, arguments, trigger and run-as
  account in one event.
- `subjectUserName = WIN11$` again showed a SYSTEM process making the change, matching the
  same intrusion as #7 and #8.

## My response
- **Verdict:** true positive. Persistence established, running as SYSTEM at every logon.
- **Contain:** `schtasks /delete /tn UpdateCheck /f`, and check whether it already ran (Task
  Scheduler Operational log, events 200/201).
- **Scope:** list all non-Microsoft tasks (`schtasks /query /fo csv /v`) against a baseline
  and hunt for the same task name or command on other hosts.
- **Harden:** alert on task creation by SYSTEM-context processes and keep 4698 auditing on
  fleet-wide.
