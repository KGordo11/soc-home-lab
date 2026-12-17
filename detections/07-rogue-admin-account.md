# 7. Rogue local admin account

**MITRE:** T1136.001 Create Local Account (Persistence) and T1098 Account Manipulation (Privilege Escalation)  
**Target:** WIN11 (`192.168.64.3`)  
**Run as:** SYSTEM on WIN11, standing in for an attacker who already has admin code execution

With admin rights on WIN11, I created my own local admin account. This is persistence that
would survive a password reset of the account I first compromised. I ran it as SYSTEM to
match where the chain was after #6.

## What I ran
```powershell
net user hacker "Password123!" /add
net localgroup administrators hacker /add
```

## What happened (2026-12-17 20:13:05 UTC)
Both commands finished in about a second, and `hacker` landed in the local Administrators
group next to `Administrator` and `kaleb`. Alerts from the SIEM.

| Time (UTC) | rule.id | level | Windows event | description | key fields |
|---|---|---|---|---|---|
| 20:13:07 | 92033 / 92039 | 3 | Sysmon 1 | net.exe account command spawned by PowerShell | `net.exe user hacker Password123! /add` |
| 20:13:07 | 60109 | 8 | 4720 | User account created | targetUserName `hacker`, SID `…-1003` |
| 20:13:07 | 60109 | 8 | 4722 | User account enabled | `hacker` |
| 20:13:07 | 60110 | 8 | 4738 | User account changed | `hacker` |
| 20:13:07 | 60170 | 5 | 4732 | Users group changed | new account added to Users |
| 20:13:07 | 60154 | 12 | 4732 | Administrators group changed | group SID `S-1-5-32-544`, memberSid `…-1003` |

## How I tied the events together
- 4720 (account created) on its own is level 8, since admins make accounts routinely.
- 4732 on the Administrators group is level 12, because adding anyone to local admins is
  rare and high impact.
- The link is the SID. The `memberSid` added to Administrators (`S-1-5-21-…-1003`) matched
  the `targetSid` of the account created one second earlier. Same account, created and
  promoted back to back, which is the persistence pattern.
- Sysmon Event 1 gave me the exact command line, including the plaintext password I typed.
  Process logs capture credentials too, so I treat them as sensitive.
- `subjectUserName = WIN11$` (SYSTEM) showed the change came from a SYSTEM process, not a
  named admin. Legitimate account management usually shows a real admin as the subject.
- The process chain (PowerShell → net.exe → net1.exe) matched Wazuh's "discovery via
  PowerShell" rules (92033/92031).

## My response
- **Verdict:** true positive. Unauthorized local admin created, so persistence is
  established.
- **Contain:** disable and delete `hacker` (`net user hacker /active:no`, then `/delete`)
  and check for any logons by it (4624 with targetUserName `hacker`).
- **Scope:** find the process that ran `net.exe` (Sysmon parent process / 4688) and how it
  got SYSTEM. In my timeline that was the RDP intrusion in #6. Check for other persistence
  like services, scheduled tasks (#9) and run keys.
- **Harden:** alert on any change to the Administrators group, and use LAPS and
  least-privilege so the admin group stays small and audited.
