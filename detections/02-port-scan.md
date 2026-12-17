# 2. Port scan

**MITRE:** T1046 Network Service Discovery (Discovery)  
**Target:** LINUX-EP (`192.168.64.4`)  
**Run from:** macOS host (`192.168.64.1`)

Next I scanned LINUX-EP for open services. This was my first test of Suricata, the network
IDS I installed on LINUX-EP, to see if it would flag a scan.

## What I ran
```bash
nmap -sT -sV -n -Pn -T4 --top-ports 1000 192.168.64.4
```
`-sT` is a TCP connect scan and `-sV` identifies service versions. I used `-Pn` to skip the
ping because LINUX-EP ignored pings in #1. `--top-ports 1000` covers the 1000 most common
ports.

## What happened (2026-12-09 15:25 UTC)
Nmap found one open port.
```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.20
```
Wazuh recorded 8 Suricata alerts for the scan. I pulled these from the SIEM.

| Time (UTC) | agent | rule.id | level | Suricata signature | SID | src → dst:port |
|---|---|---|---|---|---|---|
| 15:25:40 | LINUX-EP | 86601 | 3 | ET SCAN Potential SSH Scan | 2001219 | 192.168.64.1 → .4:22 |
| 15:25:54 | LINUX-EP | 86601 | 3 | ET SCAN Potential VNC Scan 5800-5820 | 2002910 | 192.168.64.1 → .4:5801 |
| 15:26:14 | LINUX-EP | 86601 | 3 | ET SCAN Potential SSH Scan OUTBOUND | 2003068 | 192.168.64.1 → .4:22 |

The rest were more of the same between those times.

## Reading the alerts
- Every Suricata hit comes into Wazuh through rule `86601`, so I filter on `rule.id:86601`
  or `rule.groups:suricata` to see all network IDS alerts.
- `data.alert.signature` holds the actual detection from the Emerging Threats ruleset. The
  `ET SCAN` prefix marks scanning.
- `data.alert.signature_id` is Suricata's own rule number. `2001219` and `2003068` are its
  SSH scan rules.
- `data.src_ip`, `data.dest_ip` and `data.dest_port` show my scan touched port 22 (SSH) and
  5801 (VNC), which is why those signatures fired.
- Level 3 is low. A scan on its own isn't a breach. A scan followed by a login attempt
  would be worth escalating.

## My response
- Verdict: reconnaissance against LINUX-EP's SSH service, no compromise yet.
- Next step: confirm only SSH (22) is exposed and watch `192.168.64.1` for brute-force
  attempts on port 22, which is what I did next in #4. If the source were external I would
  block it.
