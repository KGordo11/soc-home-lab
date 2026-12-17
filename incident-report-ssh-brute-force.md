# Incident Report, SSH Brute Force against LINUX-EP

| Field | Value |
|---|---|
| Incident date | 2026-12-09 |
| Analyst | Kaleb Gordon |
| Severity | Medium (attempted credential access, no compromise) |
| Status | Closed: unsuccessful attempt |
| Affected host | LINUX-EP (192.168.64.4), sshd on TCP 22 |
| Source | 192.168.64.1 |
| MITRE ATT&CK | T1110.001 Brute Force: Password Guessing |

## Summary
On 2026-12-09 between 15:31 and 15:33 UTC, a single source (192.168.64.1) made about 120
SSH login attempts against LINUX-EP. The attempts cycled 6 usernames against 20 common
passwords. Wazuh raised level-10 brute-force correlation alerts within 10 seconds of the
first attempt. No successful authentication came from the source, and the host was not
compromised.

## Timeline (UTC)
| Time | Event | Evidence |
|---|---|---|
| 15:31:09 | Suricata flags SSH scanning from source | rule 86601, ET SCAN Potential SSH Scan |
| 15:31:13 | First failed SSH authentication | rule 5760 (L5) |
| 15:31:19 | First correlation alert: repeated failures from one source | rule 5763 (L10) |
| 15:31:31 | Logins attempted for non-existent users, PAM threshold crossed | 5710 (L5), 5551 (L10) |
| 15:31:33 | Brute force against non-existent users | rule 5712 (L10) |
| 15:33:07 | Last attempt | rules 5710 / 2502 |
| - | No authentication success from source | no rule 5715 from 192.168.64.1 in window |

## Alert volume
| rule.id | Level | Count | Description |
|---|---|---|---|
| 5710 | 5 | 106 | sshd: attempt to log in using a non-existent user |
| 5760 | 5 | 42 | sshd: authentication failed |
| 5503 | 5 | 22 | PAM: user login failed |
| 5551 | 10 | 3 | PAM: multiple failed logins in a small period |
| 5712 | 10 | 2 | sshd: brute force trying to get access (non-existent user) |
| 5763 | 10 | 1 | sshd: brute force trying to get access (authentication failed) |

## Indicators
- Source IP: `192.168.64.1`
- Targeted accounts: `root`, `admin`, `kaleb`, `ubuntu`, `test`, `user`
- Pattern: about 65 attempts/minute from random high source ports, which matches an
  automated tool (Hydra, 4 threads)

## Scope and verdict
- Checked LINUX-EP alerts for rule 5715 (sshd authentication success) and found none from
  the source during or after the attack.
- No alerts from the source appeared on LINUX-EP after 15:33:07. Later host activity was
  routine package maintenance (dpkg, APT).
- **Verdict:** true positive, attempted brute force, unsuccessful.

## Root cause
sshd accepts password authentication and is reachable from the network. Nothing rate-limits
or blocks repeated failures from one source.

## Recommendations
1. Disable password authentication (`PasswordAuthentication no`) and require SSH keys.
2. Disable root login over SSH (`PermitRootLogin no`).
3. Add rate limiting or automatic blocking (fail2ban, or a Wazuh active response on rule
   5712/5763 that calls `firewall-drop`).
4. If the source were external, block it at the perimeter and check other hosts for the
   same activity.
