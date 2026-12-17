# 5. SSH brute force with a successful login

**MITRE:** T1110.001 Password Guessing (Credential Access), then T1078 Valid Accounts (Initial Access)  
**Target:** LINUX-EP (`192.168.64.4`)  
**Run from:** macOS host (`192.168.64.1`)

This is where my intrusion chain starts. I repeated #4, but this time against an account
with a weak password that was in my wordlist, so the brute force would succeed. I wanted
to see how the alerts change between an attempted attack and an actual compromise.

## Setup
I created a disposable account with a guessable password on LINUX-EP.
```bash
sudo useradd -m -s /bin/bash victim
echo 'victim:Password123!' | sudo chpasswd
```

## What I ran
```bash
# 20-entry wordlist of common passwords, Password123! is the last line
hydra -l victim -P pass.txt -t 4 ssh://192.168.64.4
```
```
[22][ssh] host: 192.168.64.4   login: victim   password: Password123!
1 of 1 target successfully completed, 1 valid password found
```
Then I logged in with the cracked password and ran basic discovery commands
(`whoami; id; uname -a; cat /etc/passwd`). I also tried `sudo -l` to look for privilege
escalation, which was denied.

## What happened (2026-12-17 19:54 UTC)
The whole thing took 23 seconds from the first guess to my interactive session. Alerts
from the SIEM.

| Time (UTC) | rule.id | level | count | description | key fields |
|---|---|---|---|---|---|
| 19:54:15-33 | 5760 | 5 | 18 | sshd: authentication failed | srcip 192.168.64.1, user victim |
| 19:54:15 | 5503 | 5 | 4 | PAM: user login failed | |
| 19:54:21 | 5763 | 10 | 1 | sshd: brute force trying to get access to the system | srcip 192.168.64.1 |
| 19:54:31 | 40112 | 12 | 1 | Multiple authentication failures followed by a success | Hydra's successful guess |
| 19:54:33 | 2502 | 10 | 3 | syslog: user missed the password more than one time | |
| 19:54:37 | 40112 | 12 | 1 | Multiple authentication failures followed by a success | my interactive login |
| 19:54:37 | 5406 | 5 | 1 | sudo: command not allowed | srcuser victim → root, `COMMAND=list` |

The raw log behind the highest-severity alert.
```
rule.id = 40112   level = 12   mitre = T1078, T1110
Dec 17 19:54:31 linux-ep sshd[6718]: Accepted password for victim from 192.168.64.1 port 50398 ssh2
```

## What changed from #4
- In #4 the top alert was level 10. This time Wazuh raised level 12 with rule `40112`, a
  correlation rule that fires when a login succeeds after multiple failures from the same
  source. It's the alert that answers whether the attacker got in.
- The success shows up as `Accepted password for victim from 192.168.64.1`. The same IP
  had 18 failed logins seconds earlier, so it wasn't a legitimate user.
- The second `40112` at 19:54:37 was me logging back in with the cracked password.
- `5406` caught my `sudo -l` right after logging in, which is the post-compromise
  discovery step.
- Suricata didn't fire this time. 20 attempts over 4 connections stayed under the ET SSH
  scan thresholds that the 120 attempts in #4 crossed. Only the host logs caught it.

## My response
- **Verdict:** true positive, account compromised. Password guessing, then a valid-account
  login and discovery.
- **Contain:** lock the account (`usermod -L victim`), kill its sessions
  (`pkill -KILL -u victim`) and block `192.168.64.1` at the host firewall.
- **Scope:** review everything `victim` did after 19:54:31 (shell history, `last`/`wtmp`,
  sudo attempts, new files or cron jobs) and check other hosts for logins from the same
  source.
- **Eradicate and recover:** reset the password, switch SSH to key-only auth and add
  fail2ban or a Wazuh active response on 5763/40112.
