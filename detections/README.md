# Detections

One file per scenario, in the order I ran them. Each one has the command I ran, where I ran
it, how I found it in Wazuh, the alert data I got back and how I responded.

| # | File | Target | What it covers |
|---|---|---|---|
| 1 | 01-host-discovery.md | subnet | recon that barely registered |
| 2 | 02-port-scan.md | LINUX-EP | Suricata ET SCAN signatures |
| 3 | 03-aggressive-scan.md | LINUX-EP | scan volume as a signal |
| 4 | 04-ssh-brute-force.md | LINUX-EP | correlation taking level 5 to level 10 |
| 5 | 05-ssh-brute-success.md | LINUX-EP | the login that made it a compromise |
| 6 | 06-rdp-brute-force.md | WIN11 | Event 4625 and logon types |
| 7 | 07-rogue-admin-account.md | WIN11 | Events 4720 and 4732 |
| 8 | 08-powershell-download.md | WIN11 | Sysmon command-line capture |
| 9 | 09-scheduled-task-persistence.md | WIN11 | Event 4698 persistence |
| 10 | 10-clear-event-logs.md | WIN11 | Event 1102 anti-forensics |
