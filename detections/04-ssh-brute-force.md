# 4. SSH brute force (all attempts fail)

**MITRE:** T1110.001 Password Guessing (Credential Access)  
**Target:** LINUX-EP (`192.168.64.4`)  
**Run from:** macOS host (`192.168.64.1`)

After finding SSH open in #2, I brute-forced it with Hydra using only wrong passwords. I
wanted to see how Wazuh handles a flood of failed logins and whether it could tell an
attack apart from normal noise.

## What I ran
```bash
# small wordlists (wrong passwords only, nothing real)
printf 'root\nadmin\nkaleb\nubuntu\ntest\nuser\n' > users.txt
printf 'password\n123456\nqwerty\nletmein\nadmin\nchangeme\n...\n' > pass.txt   # 20 common passwords
hydra -L users.txt -P pass.txt -t 4 ssh://192.168.64.4
```
That's 120 attempts (6 users × 20 passwords). Hydra reported `0 valid password found`.

## What happened (2026-12-09 15:31-15:33 UTC)
I got 176 SSH-related alerts in about 2 minutes. Counts from the SIEM.

| rule.id | level | count | meaning |
|---|---|---|---|
| 5710 | 5 | 106 | attempt to log in as a non-existent user |
| 5760 | 5 | 42 | sshd authentication failed |
| 5503 | 5 | 22 | PAM: user login failed |
| 5551 | 10 | 3 | PAM: multiple failed logins in a small period |
| 5712 | 10 | 2 | sshd: brute force trying to get access |
| 5763 | 10 | 1 | sshd: attempt from a persistent source |

One of the level-10 correlation alerts.
```
time   = 2026-12-09T15:32:37Z
agent  = LINUX-EP
rule.id= 5712   level=10   firedtimes=8
desc   = sshd: brute force trying to get access to the system. Non existent user.
mitre  = T1110 Brute Force
srcip  = 192.168.64.1   srcuser = test
```

## What I learned from the levels
Each single failure (5710, 5760, 5503) came in at level 5, the same as any one bad login.
Once enough failures came from one IP in a short window, the correlation rules (5712,
5551) fired at level 10. That jump from 5 to 10 is how Wazuh separated my attack from
ordinary failed logins.

The fields I used.
- `rule.level`. Filtering on `rule.level: >=10` cut straight to the brute-force alerts.
- `data.srcip`. All 176 alerts came from `192.168.64.1`, one source.
- `data.srcuser`. The accounts I targeted, like `test` and `root`.
- `rule.description`. The "brute force" headline.

## My response
- Verdict: SSH brute force from `192.168.64.1`, not compromised. I confirmed there was no
  `rule.id 5715` (sshd authentication success) from that IP during the attack. In #5 I ran
  the same attack with a password that works.
- Next step: block the source IP, disable password auth in favor of SSH keys, disable root
  SSH login and add fail2ban. Escalate if any success shows up.
