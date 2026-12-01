# Architecture

## Topology (sanitized)

```
                         Internet
                             │
                 ┌───────────┼────────────┐
                 │           │            │
          [Admin IP(s)] [Public users] [Public users]
                 │           │            │
        ┌────────▼───┐   ┌───▼─────────────────┐
        │ GCP Firewall│   │   GCP Firewall       │
        │ (dashboard, │   │  (Odoo public, 80)   │
        │  SSH: admin │   └───────────┬──────────┘
        │  IP only)   │               │
        └────────┬────┘               │
                 │                     │
      ┌──────────▼───────────┐  ┌──────▼─────────────┐
      │   Wazuh Manager       │  │      Agent1          │
      │ (internal: 10.x.x.2)  │  │ (internal: 10.x.x.4) │
      │ - Wazuh manager/      │  │ - Odoo 17 + Postgres │
      │   indexer/dashboard   │  │   (Docker)           │
      │ - Suricata, FIM,      │  │ - nginx (port 80)    │
      │   VirusTotal, SCA     │  │ - UFW host firewall  │
      │ - nginx reverse proxy │  │ - DuckDNS + Let's    │
      │   (ack/ticket API,    │  │   Encrypt TLS        │
      │   HTTPS, dedicated    │  └──────────────────────┘
      │   port)               │
      │ - custom-email.py,    │       ┌──────────────────────┐
      │   send_summary.py,    │       │       Agent2           │
      │   ack_server.py,      │◄─────►│ (internal: 10.x.x.5)   │
      │   ticket_log.py       │  SSH  │ - Infisical (Docker),  │
      │ - Ansible control     │ tunnel│   localhost-only       │
      │   node                │ only  │ - Not publicly exposed │
      └───────────────────────┘       └────────────────────────┘
```

## Public-facing endpoints (placeholders — real values redacted)
| Service | Domain | Notes |
|---|---|---|
| Odoo demo (Agent1) | `your-odoo-domain.duckdns.org` | Intentionally public |
| Wazuh Manager / dashboard | `your-wazuh-domain.duckdns.org` | Admin-IP restricted |
| Ticket/ack API | `your-ack-domain.duckdns.org:<port>` | Admin-IP restricted, HTTPS |

## Internal network
All inter-node traffic (Manager ↔ Agent1, Manager ↔ Agent2) uses internal
GCP VPC IPs, not public addresses — kept out of this repo.

## Defense-in-depth note
Both GCP firewall rules and host-level UFW rules enforce the same IP
allowlists independently. Both layers must agree for traffic to pass — this
is intentional, not redundant (it's what originally caused a dashboard
access issue during setup, since a single mismatched layer blocks silently).
