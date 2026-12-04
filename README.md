# SOC & SIEM Detection Lab (Wazuh · Suricata · Python Alert Responder)

![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-Simulation-4EAA25?logo=gnubash&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

A hands-on **Security Operations Center (SOC)** detection engineering lab combining **Wazuh custom XML rules**, **Suricata IDS** configuration, a containerized **Python Alert Responder** (with burst deduplication and webhook forwarding), and safe **Bash event-simulation scripts**.

```mermaid
flowchart LR
  sim["Attack Simulator\n(Bash / logger)"] --> wazuh["Wazuh Manager\n(local_rules.xml)"]
  suricata["Suricata IDS\n(eve.json)"] --> wazuh
  wazuh -- "JSON webhook" --> resp["Python Alert Responder\n(Dedupe + Severity Filter)"]
  resp --> hooks["Slack / Telegram / Teams"]
  resp --> audit["Structured Audit Log"]
```

## What's Included

| Path | Description |
| :--- | :--- |
| `rules/local_rules.xml` | Custom Wazuh detection rules for SSH brute force, Cisco IOS config changes (`%SYS-5-CONFIG_I`), Windows AD failed logons (Event 4625), and high-severity Suricata alerts. |
| `responder/alert_responder.py` | Zero-dependency Python HTTP webhook receiver that filters alerts by severity, deduplicates alert storms, and dispatches formatted notifications to Slack/Teams/Telegram. |
| `responder/Dockerfile` | Multi-stage, non-root hardened container image with `HEALTHCHECK`. |
| `docker-compose.yml` | Runs the alert responder alongside a local Suricata log volume and test receiver. |
| `scripts/simulate_events.sh` | Safely sends synthetic security alerts (SSH brute force, Cisco config change, Windows 4625) to verify the responder pipeline end-to-end. |

## Quick Start

```bash
cp .env.example .env
docker compose up -d --build
./scripts/simulate_events.sh http://127.0.0.1:8088/webhook
docker compose logs -f alert-responder
```

## Deploying Rules to a Wazuh Manager

```bash
sudo cp rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-logtest -t
sudo systemctl restart wazuh-manager
```

## License

[MIT](./LICENSE)
