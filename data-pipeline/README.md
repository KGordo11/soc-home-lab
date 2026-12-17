# Data pipeline (v2)

For v2 I added my own log pipeline and storage tier on top of the original lab. The Wazuh
manager forwards every alert to Logstash, which parses and enriches it and writes it to a
two-node OpenSearch cluster with hot and warm tiers. I put Grafana on top for dashboards and
Prometheus to monitor the stack itself.

```mermaid
flowchart LR
    W["Wazuh manager<br/>(SIEM, .2)"] -- "JSON alerts<br/>syslog UDP 5514" --> L["Logstash<br/>parse, enrich"]
    subgraph DATA["DATA VM, 192.168.64.5, Docker"]
        L --> H[("OpenSearch hot<br/>new data")]
        H -. "ages out" .-> WM[("OpenSearch warm<br/>older data")]
        G["Grafana"] --> H
        P["Prometheus"] --> E["exporters:<br/>OpenSearch, VM"]
        G --> P
    end
```

| Service | Image | Purpose |
|---|---|---|
| os-hot | OpenSearch 2.19.9 | Cluster manager + data node for new indices (`temp=hot`) |
| os-warm | OpenSearch 2.19.9 | Data node for aged indices (`temp=warm`) |
| logstash | Logstash OSS 8.9 + OpenSearch output | Parses Wazuh JSON, uses the alert's own timestamp, adds `soc.severity` (low/medium/high/critical from rule level) and `soc.custom_rule` for the lab's 1001xx rules |
| grafana | Grafana OSS 13 | Dashboards over OpenSearch and Prometheus |
| prometheus | Prometheus 3.17 | Scrapes OpenSearch and VM metrics |
| opensearch-exporter, node-exporter | | Metrics for Prometheus |

All images are multi-arch and run natively on ARM64 (Apple Silicon).

## Deploy
On the DATA VM (Ubuntu 24.04, `docker.io` + `docker-compose-v2`, `vm.max_map_count=262144`).
```bash
cp .env.example .env            # set the Grafana admin password
docker compose up -d
curl -XPUT localhost:9200/_index_template/soc-alerts -H 'content-type: application/json' \
     -d @opensearch/index-template.json
curl -XPUT localhost:9200/_plugins/_ism/policies/soc-retention -H 'content-type: application/json' \
     -d @opensearch/ism-retention-policy.json
```
Only the Wazuh manager may send to the alert port. Docker bypasses host firewalls such as
ufw, so the rule goes in Docker's `DOCKER-USER` chain through a systemd drop-in
(`/etc/systemd/system/docker.service.d/siem-only-5514.conf`), which re-applies it every time
Docker starts.
```ini
[Service]
ExecStartPost=/bin/sh -c "iptables -C DOCKER-USER -p udp --dport 5514 ! -s 192.168.64.2 -j DROP 2>/dev/null || iptables -I DOCKER-USER -p udp --dport 5514 ! -s 192.168.64.2 -j DROP"
```
On the Wazuh manager, add inside `<ossec_config>` in `/var/ossec/etc/ossec.conf` and restart.
```xml
<syslog_output>
  <server>192.168.64.5</server>
  <port>5514</port>
  <format>json</format>
</syslog_output>
```

## Design notes
- **Attack surface:** OpenSearch (9200), Prometheus (9090) and the Logstash API (9600)
  listen on localhost only, and the containers reach each other over the compose network.
  Grafana (3000) is the only web UI exposed, and it requires a login.
- **No alert spoofing:** a forged alert sent to UDP 5514 from LINUX-EP was dropped by the
  firewall rule and never indexed. Real alerts from the manager reached OpenSearch about
  1.2 seconds after Wazuh raised them.
- **Known limitations:** the OpenSearch security plugin is off (no TLS, no auth inside the
  stack), which is acceptable only because nothing but Grafana is reachable from outside.
  Syslog over UDP has no delivery guarantee, so an alert sent while Logstash or OpenSearch
  is restarting is lost. Wazuh stays the system of record either way. Production would use
  TLS-authenticated transport (Filebeat or the Wazuh indexer connector) with a persistent
  queue.
- Wazuh stays on its own VM. The official Wazuh Docker images are amd64-only, so the
  existing native Wazuh install feeds this stack instead of being containerized.
- Unparseable events go to `soc-unparsed-*` instead of being dropped.
- Retention ([`opensearch/ism-retention-policy.json`](opensearch/ism-retention-policy.json))
  keeps data on the hot node for 7 days. Then it moves to the warm node, gets merged to 1
  segment and becomes read-only. It is deleted at 30 days. New `soc-alerts-*` indices pick the policy up automatically through its
  `ism_template`. [`ism-retention-demo.json`](opensearch/ism-retention-demo.json) is the same
  lifecycle in minutes (3 min to warm, 12 min to delete), used to verify it end to end.
- Dashboards are provisioned from [`grafana/provisioning/dashboards/json/`](grafana/provisioning/dashboards/json/).
  They are SOC Alerts (totals, severity over time, alerts by agent, top rules, latest
  high/critical alerts) and Pipeline Health (cluster status, unassigned shards,
  indexing rate, documents and shards per tier, JVM heap, VM CPU, memory and disk).

Inspired by [ChiefGyk3D/siem-docker-stack](https://github.com/ChiefGyk3D/siem-docker-stack)
(hot/warm OpenSearch with Logstash and Grafana), rebuilt and scaled down for an 8 GB ARM64 VM.
