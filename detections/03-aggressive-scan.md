# 3. Aggressive / script scan

**MITRE:** T1046 Network Service Discovery (Discovery)  
**Target:** LINUX-EP (`192.168.64.4`)  
**Run from:** macOS host (`192.168.64.1`)

I ran the same scan as #2 but louder, adding nmap's default scripts. I wanted to see how
much the way I scanned changed what the SIEM picked up.

## What I ran
```bash
nmap -sT -sV -sC -n -Pn -T4 --top-ports 200 192.168.64.4
```
`-sC` runs nmap's default scripts against each open port.

## What happened (2026-12-09 15:30 UTC)
The scripts talked to SSH and pulled its host keys.
```
22/tcp open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.20
| ssh-hostkey:
|   256 4c:f8:fc:16:...:cb:4a (ECDSA)
|_  256 e2:8c:7a:a8:...:61:c7 (ED25519)
```
Wazuh got more `ET SCAN` alerts (rule 86601) than in #2. Same signatures, higher volume,
because the scripts opened more connections.

## Result
The alert fields were the same as #2. The difference was volume. A burst of scan alerts
from one source in a few seconds told me more than a single hit did.

## My response
- Verdict: active, aggressive reconnaissance. Still no compromise, but the intent is
  clearer than in #2.
- Next step: raise the priority on the source IP and watch for brute force or
  exploitation.
