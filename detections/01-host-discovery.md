# 1. Host discovery (ping sweep)

**MITRE:** T1018 Remote System Discovery (Reconnaissance)  
**Target:** the whole `192.168.64.0/24` network  
**Run from:** macOS host (`192.168.64.1`)

I started where a real attacker would, by finding out which machines were alive. I wanted
to see whether the quietest kind of recon would show up in the SIEM at all.

## What I ran
```bash
nmap -sn -n -T4 192.168.64.1-10
```
`-sn` does a ping scan with no port scan. `-n` skips DNS lookups.

## What happened (2026-12-09 10:25 EST)
```
Nmap scan report for 192.168.64.2
Host is up (0.00039s latency).
Nmap done: 10 IP addresses (1 host up) scanned in 2.93 seconds
```
Only the SIEM (.2) answered. WIN11 (.3) and LINUX-EP (.4) didn't respond to the default
probes, so the sweep didn't even reveal them.

## How I looked for it in Wazuh
1. Threat Hunting, time set to Last 15 minutes.
2. Filter `data.srcip: 192.168.64.1`.

## Result
The sweep produced little to nothing in Wazuh. I didn't attack a service, and Suricata on
LINUX-EP only sees traffic aimed at LINUX-EP. This recon was a blind spot in my lab. My
attacking IP only showed up at the next step, the port scan in #2.

## My response
- Verdict: reconnaissance, no compromise.
- Next step: note the source IP and watch it for a port scan or login attempt.
