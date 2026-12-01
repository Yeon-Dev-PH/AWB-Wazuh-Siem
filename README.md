# Wazuh SIEM PoC — Achieve Without Borders, Inc.

A proof-of-concept Security Information and Event Management (SIEM) deployment
built on Wazuh (all-in-one: manager + indexer + dashboard), hardened across
two monitored endpoints, extended with a custom alerting/ticketing pipeline,
and validated through an internal VAPT engagement.

## Architecture Overview

| Node | Role |
|---|---|
| **Wazuh Manager** | All-in-one Wazuh server (manager, indexer, dashboard), GCP Compute instance |
| **Agent1** | Odoo 17 training/demo environment (Docker), the actual hardening practice ground |
| **Agent2** | Hosts Infisical (secrets manager) PoC, localhost-only, SSH-tunnel access |

Full network diagram and IP scheme: [`docs/architecture.md`](docs/architecture.md)

## What's Included

### SIEM Hardening (Wazuh Manager)
- Suricata network IDS, integrated and tuned
- File Integrity Monitoring (FIM), enabled and tuned
- VirusTotal integration, tuned
- Vulnerability Detection + Security Configuration Assessment (SCA)
- 30-day log retention with rotation
- Kernel patched and rebooted (old kernel removed)

### Custom Alerting & Ticketing Pipeline
- `custom-email.py` — real-time per-incident email for Critical/High alerts
- `send_summary.py` — periodic batch "Incident Report" summary when 5+
  qualifying alerts fire within a 15-minute window (grouped events, embedded
  Excel export, recommended-action guidance)
- `ack_server.py` — acknowledgment endpoint + ticket history logging
- `ticket_log.py` / `ticket_utils.py` — auto-generated ticket IDs
  (`AWB-YYYY-NNNN`), logs every sent/suppressed alert and batch

### Ticket Log History Dashboard (latest addition)
- Redesigned web front-end for browsing ticket history: filter by severity,
  agent, status, assignee; distinguishes batch reports from individual
  incidents
- Same underlying JSON/CSV ticket database — this was a front-end redesign
  only, data schema unchanged

### Reverse Proxy & Transport Security
- Ticket history/ack endpoint moved behind an nginx reverse proxy, HTTPS via
  Let's Encrypt (DNS-01), served on a dedicated port to avoid conflicting
  with the dashboard's own port

### Access Control (defense in depth — two layers)
- GCP firewall: SSH and dashboard access restricted to admin IP(s) only;
  unused rules (RDP, an unrelated app port) disabled
- UFW (host-level) firewall mirrors the same IP restrictions as a second,
  independent layer
- Odoo (Agent1) deliberately left public — it's the actual product being
  demoed/trained on, not a secured asset

### Secrets Management PoC (Agent2)
- Self-hosted Infisical via Docker, bound to localhost only, reached solely
  through an SSH tunnel — never exposed publicly
- Read-only machine identity, MFA enabled, public sign-up disabled
- Encryption key stored outside the VM (password manager), not on-disk

### Notifications
- **Email (primary)** — Brevo SMTP relay; per-incident Critical/High alerts
  and periodic batch summaries
- **Discord (secondary)** — two bots for real-time chat alerting, replacing
  an originally-planned Google Chat integration

### Infrastructure Automation (Ansible)
- Ansible control node on the Wazuh Manager, managing Agent1/Agent2
  configuration baseline via OS Login–based SSH access
- Demonstrated idempotent playbook runs (changed → unchanged)
- See [`docs/ansible-overview.md`](docs/ansible-overview.md)

### VAPT Engagement
- Internal penetration test completed against Agent1 (full scope) and the
  Wazuh Manager (passive/light checks)
- See [`docs/vapt-summary.md`](docs/vapt-summary.md) for sanitized findings
  and methodology — the full technical report is kept private

## Accepted Risk / Known Gaps
- A batch of critical Linux/GCP-image CVE findings currently have no
  upstream vendor fix — documented as accepted risk rather than remediated
- GCP audit log ingestion into Wazuh — not yet implemented
- HTTPS (Let's Encrypt) for the Wazuh dashboard itself — currently only the
  ack/ticket endpoint has it
- `send_summary.py` scheduling (cron vs. manual trigger) — to be confirmed
  and documented
