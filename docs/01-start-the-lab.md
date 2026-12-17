# 1. Operating the lab

My own notes for bringing the lab up, checking it's healthy and doing the one-time prep
before the attack scenarios.

## Addressing

| Machine | IP | What it is |
|---|---|---|
| SIEM | `192.168.64.2` | Wazuh manager, indexer and dashboard |
| WIN11 | `192.168.64.3` | Windows victim |
| LINUX-EP | `192.168.64.4` | Linux victim |
| DATA | `192.168.64.5` | v2 data pipeline: Grafana at `http://192.168.64.5:3000` |
| Attacker (macOS host) | `192.168.64.1` | Where attacks come from |

Credentials are stored outside this repository.

## Boot order

I start the VMs in UTM in this order.
1. SIEM first, so it's up before the others send logs.
2. WIN11 and LINUX-EP, the two victims. I leave them running the whole session.
3. DATA only when I want the v2 pipeline or Grafana. Its containers start with the VM.

Wazuh takes 2-3 minutes on the SIEM before the dashboard loads. Each VM has snapshots
(`clean-baseline`, `all-10-scenarios`) I restore from. The Mac has 32 GB, and SIEM, WIN11
and DATA take 8 GB each with LINUX-EP at 2 GB, so I only run WIN11 for the Windows
scenarios when DATA is also on.

## Health check

From the Mac I ping each VM.

```bash
for ip in 192.168.64.2 192.168.64.3 192.168.64.4 192.168.64.5; do
  ping -c1 -t1 $ip >/dev/null 2>&1 && echo "$ip UP" || echo "$ip DOWN"
done
```

Every running VM should answer `UP`. A `DOWN` means it hasn't finished booting or isn't started.

## Dashboard

I open `https://192.168.64.2` and accept the self-signed certificate warning, then log in as
`admin`. The password is stored outside the repo.

## Agents

Under Agents management, WIN11 and LINUX-EP should both show Active. Disconnected or Never
connected means that endpoint isn't shipping logs, which I fix before attacking or nothing
shows up. I can also check from the SIEM over SSH.

```bash
ssh kaleb@192.168.64.2
sudo /var/ossec/bin/agent_control -l
```

## Running the scenarios

The scenarios are in [`../detections/`](../detections/), in order. Each file has the command
I ran, where I ran it and how I found the alert.

---

## One-time prep

I set these up once so the attacks behave the way the write-ups show.

I keep the wordlists on the attacker for the brute forces. The small password list ends
with the throwaway test-account password so a run can also succeed.

```bash
# on the attacker
sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz   # -k keeps the .gz too
# small demo lists
printf 'password\n123456\nadmin\nletmein\nPassword123!\n' > ~/pass.txt   # last entry = throwaway test-account password
printf 'root\nadmin\nkaleb\nubuntu\ntest\nuser\n' > ~/users.txt
```

For the RDP brute force I deal with account lockout. Windows 11 locks an account after a few
bad logins, which cuts the attack short. I can either leave it on and detect the lockout
(Event ID 4740) or turn it off so the brute force runs longer, in an admin PowerShell on
WIN11.
```powershell
net accounts /lockoutthreshold:0
```

I also turn on logon auditing so RDP failures and successes get logged, in an admin
PowerShell on WIN11.

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable
```

## Things that have broken on me

| Symptom | Fix |
|---|---|
| Mac can't reach `https://192.168.64.2` | Check the VM is on UTM's Shared Network and has its static IP (`ip -4 a` on the VM). Wazuh takes 2-3 minutes to start after boot. |
| VMs can't ping each other | All VMs must be on UTM's Shared Network (`192.168.64.0/24`). |
| Wazuh manager won't start after restoring a config backup | `sudo chown root:wazuh /var/ossec/etc/ossec.conf`, then `sudo systemctl restart wazuh-manager`. |
| Grafana shows no alerts | Is DATA running? On DATA: `docker compose ps` in `~/data-pipeline`. Alerts only flow while both SIEM and DATA are up. |
| Agent "Disconnected" / "Never connected" | Agent points at the wrong SIEM IP, or SIEM was down when it booted. Restart the agent. Agents use TCP 1514/1515. |
| An attack produces no alert | Confirm the agent is Active first (Step 4). No agent = no logs = no alert. |
