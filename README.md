# Home SOC Lab

I built a virtual Security Operations Center on my laptop to teach myself detection and
investigation. It watches a Windows and a Linux endpoint with Wazuh, Sysmon and Suricata. I
attacked my own machines step by step, found each attack in the SIEM, and wrote up what
fired, what the fields meant, whether the attack worked and how I'd respond. Where the
built-in rules missed something, I wrote my own.

Every number below comes from a real run. I pulled the rule IDs, alert counts and
timestamps from the Wazuh indexer. I didn't copy them from docs.

## Architecture

```mermaid
flowchart LR
    ATK["Attacker<br/>macOS host, 192.168.64.1<br/>Nmap, Hydra"]
    subgraph NET["UTM virtual network, 192.168.64.0/24"]
        SIEM["SIEM, 192.168.64.2<br/>Wazuh manager, indexer, dashboard<br/>Ubuntu Server 24.04"]
        WIN["WIN11, 192.168.64.3<br/>Windows 11, Sysmon<br/>Wazuh agent"]
        LIN["LINUX-EP, 192.168.64.4<br/>Ubuntu Server 24.04, OpenSSH<br/>Suricata IDS, Wazuh agent"]
        DATA["DATA, 192.168.64.5<br/>Docker: Logstash, OpenSearch hot/warm<br/>Grafana, Prometheus"]
    end
    ATK -- "scans / SSH brute force" --> LIN
    LIN -. "pivot: RDP brute force,<br/>payload hosting" .-> WIN
    WIN -- "agent logs, TCP 1514" --> SIEM
    LIN -- "agent logs, TCP 1514" --> SIEM
    SIEM -- "JSON alerts, UDP 5514" --> DATA
```

| Host | OS | Role | Telemetry |
|---|---|---|---|
| SIEM | Ubuntu Server 24.04 | Wazuh manager + indexer + dashboard | - |
| WIN11 | Windows 11 Pro (ARM) | Workstation endpoint | Windows Security log, Sysmon, PowerShell Operational |
| LINUX-EP | Ubuntu Server 24.04 | Server endpoint (SSH exposed) | auth.log / PAM, Suricata EVE |
| DATA | Ubuntu Server 24.04 + Docker | Log pipeline, tiered storage, dashboards (v2) | Wazuh alerts via Logstash |
| Attacker | macOS host | Nmap, Hydra | - |

**Build guide:** [`docs/00-build-the-lab.md`](docs/00-build-the-lab.md) covers every VM, install command
and config change, in order.

**Stack:** Wazuh 4.14, Sysmon (SwiftOnSecurity config), Suricata (ET Open, ~53k rules),
Windows advanced audit policy + PowerShell script-block logging, Logstash, OpenSearch
(hot/warm + ISM), Grafana, Prometheus, Docker, Nmap, Hydra, UTM (QEMU), MITRE ATT&CK

## Detections

I ran these as one attack chain, from reconnaissance through credential access, lateral
movement, execution, persistence and defense evasion. Scenarios 5-10 are a single
intrusion I ran end to end, from an SSH foothold on the Linux server to a wiped log on the
Windows workstation. I wrote it up as [an incident report](incident-report-intrusion-chain.md).

| # | Scenario | Target | MITRE ATT&CK | Key rules observed | Status |
|---|---|---|---|---|---|
| 1 | [Host discovery](detections/01-host-discovery.md) | subnet | T1018 Remote System Discovery | none (visibility gap) | ✅ Complete |
| 2 | [Port scan](detections/02-port-scan.md) | LINUX-EP | T1046 Network Service Discovery | 86601 (Suricata ET SCAN) | ✅ Complete |
| 3 | [Aggressive / script scan](detections/03-aggressive-scan.md) | LINUX-EP | T1046 | 86601 (higher volume) | ✅ Complete |
| 4 | [SSH brute force (failed)](detections/04-ssh-brute-force.md) | LINUX-EP | T1110.001 Password Guessing | 5710, 5760 → 5712, 5551, 5763 (L10) | ✅ Complete |
| 5 | [SSH brute force (successful)](detections/05-ssh-brute-success.md) | LINUX-EP | T1110.001 → T1078 Valid Accounts | 5763 (L10) → 40112 (L12), 5406 | ✅ Complete |
| 6 | [RDP brute force → lateral movement](detections/06-rdp-brute-force.md) | WIN11 | T1110.001 → T1021.001 RDP | 60122 → 60204 (L10), 92653, 100100 (custom, L10) | ✅ Complete |
| 7 | [Rogue local admin](detections/07-rogue-admin-account.md) | WIN11 | T1136.001 Create Local Account, T1098 | 60109 (4720), 60154 (L12, 4732 Administrators) | ✅ Complete |
| 8 | [PowerShell download cradle](detections/08-powershell-download.md) | WIN11 | T1059.001 PowerShell, T1105 | 91837 (4104, L4) → 100110 (custom, L12), Suricata 86601 | ✅ Complete |
| 9 | [Scheduled-task persistence](detections/09-scheduled-task-persistence.md) | WIN11 | T1053.005 Scheduled Task | 60228 (4698, L4) → 100120 (custom, L12) | ✅ Complete |
| 10 | [Event log clearing](detections/10-clear-event-logs.md) | WIN11 | T1070.001 Clear Windows Event Logs | 63103 (1102, L5) → 100130 / 100131 (custom, L12) | ✅ Complete |

### Findings

- 120 SSH guesses produced 170+ level-5 events (failed auth, unknown user). Wazuh's
  correlation rules raised that to level-10 "brute force" alerts within 10 seconds of the
  attack starting.
- When the weak password was guessed (#5), Wazuh escalated from level 10 to a level-12
  "authentication success after multiple failures" alert (rule 40112). The attacker went
  from first guess to an interactive shell in 23 seconds.
- The short, successful brute force stayed under Suricata's scan thresholds. Only the
  host's auth logs caught it.
- My first RDP rule never fired because a built-in rule matched the same event first. It
  only worked after I re-parented it.
- Sysmon recorded the malicious download cradle, but a built-in level-0 rule classified it
  as benign because the URL ended in `.ps1`. I traced the event through the ruleset to find
  the gap and closed it with a level-12 custom rule.
- Clearing WIN11's Security log wiped 3,902 local records, but the SIEM still held 917
  alerts from that log, including the evidence of the intrusion.
- I confirmed the failed brute force (#4) was unsuccessful by checking that no `5715`
  (authentication success) came from the source IP in the attack window.
- A ping sweep produced no alerts. Suricata only watches LINUX-EP's interface, so a scan
  of WIN11 isn't visible on the network side.

## Incident reports

| Report | Covers |
|---|---|
| [Multi-stage intrusion: LINUX-EP → WIN11](incident-report-intrusion-chain.md) | Detections #5-#10: full timeline, IOCs, detection gaps, root causes, response |
| [SSH brute force against LINUX-EP](incident-report-ssh-brute-force.md) | Detection #4: an attempted attack confirmed as not a compromise |

## Custom detection rules

[`custom-rules/local_rules.xml`](custom-rules/local_rules.xml). Each one closes a gap I hit while running the attacks, and I validated each against live
events.

| Rule | Level | Detects | Gap it closes |
|---|---|---|---|
| `100100` | 10 | Interactive RDP logon (4624, logon type 10) | Built-in rule rates it level 3. My first version never fired because a sibling rule matched first ([#6](detections/06-rdp-brute-force.md#why-my-custom-rule-didnt-fire-at-first)). |
| `100110` | 12 | PowerShell download cradle (`IEX` + download method) | The Sysmon event was swallowed by a built-in level-0 rule because the payload URL ended in `.ps1` ([#8](detections/08-powershell-download.md#why-the-sysmon-event-never-alerted)). |
| `100120` | 12 | Scheduled task running a script interpreter as SYSTEM or hidden | Built-in rule rates every task creation level 4. Tested against a benign SYSTEM task with no false positive ([#9](detections/09-scheduled-task-persistence.md#why-one-rule-covers-every-task-the-same-way)). |
| `100130` | 12 | Security log cleared (1102) | Built-in rule rates it level 5, the same as one failed login ([#10](detections/10-clear-event-logs.md#why-log-clearing-only-rated-level-5)). |
| `100131` | 12 | `wevtutil cl` against any log | Clearing System/Sysmon/PowerShell logs writes no 1102. This catches it from the process side. |

## Data pipeline (v2)

Version 2 adds a log pipeline, tiered storage and a retention policy. Wazuh sends every
alert to Logstash. Logstash adds a severity label (`low` to `critical`) and flags my custom
rules. The alerts are stored in a two-node OpenSearch cluster with a hot and a warm tier.
Grafana shows the dashboards and Prometheus monitors the stack. Configs and design notes
are in [`data-pipeline/`](data-pipeline/README.md).

- **Latency:** a test alert reached OpenSearch 1.2 seconds after Wazuh raised it.
- **Retention (ISM):** new data stays on the hot node for 7 days. Then it moves to the warm
  node, gets merged and becomes read-only. It is deleted at 30 days. I tested the full cycle
  with the same policy sped up to minutes.

  | Time (UTC) | Index age | What happened |
  |---|---|---|
  | 02:48:32 | 0 | Demo index created on os-hot with 79 real alerts |
  | 02:52:42 | 4 min | Moved to os-warm, all 79 documents intact |
  | 02:55:13 | 7 min | Force-merged from 2 segments to 1 |
  | 02:57:15 | 9 min | Set read-only |
  | 03:01:47 | 13 min | Deleted by the policy |

- **Hardening:** only Grafana is reachable from the network and it needs a login.
  OpenSearch, Prometheus and the Logstash API only listen locally. A firewall rule lets only
  the Wazuh manager send alerts. A fake alert sent from LINUX-EP was blocked.
- **Known limits:** alerts are sent over UDP, so one sent while OpenSearch is restarting can
  be lost. Wazuh still keeps its own copy. The OpenSearch security plugin is also off
  inside the stack. In production I would use an encrypted, authenticated connection with
  a queue.

## What I learned

The most useful part for me wasn't running the attacks. It was finding that four of the six
steps after the break-in either didn't alert or alerted so low I would have scrolled past
them. Default rules were only a starting point. I found each gap by replaying the attack and
checking which rule the event actually matched, and the fix was usually rule order rather
than the regex. I also got comfortable reading Windows logon events, the logon types,
`subStatus` codes and the SIDs that link two events together. And I saw central logging pay
off firsthand when my log wipe in #10 changed nothing, because the SIEM already had a copy.

## Repository layout

```
detections/        one write-up per attack scenario (command, alerts, analysis, response)
custom-rules/      Wazuh rules I wrote (deployed to /var/ossec/etc/rules/)
data-pipeline/     v2: Docker Compose stack, Logstash pipeline, retention policy, Grafana dashboards
docs/              build guide, lab operation, attack runbook
incident-report-*.md
```

All IPs are private, lab-only addresses. The repo contains no credentials. The only
password that appears is a throwaway value set on a disposable test account.
