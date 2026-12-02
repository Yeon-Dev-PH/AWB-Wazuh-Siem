# Architecture

## Topology (sanitized)

```
                         INTERNET
                            |
             +--------------+--------------+
             |                             |
       ADMIN ACCESS                  PUBLIC ACCESS
       (Authorized IPs)              (HTTP/HTTPS)
             |                             |
       +-----v------+                +-----v------+
       | GCP        |                | GCP        |
       | Firewall   |                | Firewall   |
       |            |                | Port 80/443|
       | Restricted |                |            |
       | SSH Access |                | Odoo Access|
       +-----+------+                +-----+------+
             |                             |
             v                             v
+---------------------------+    +---------------------------+
|       WAZUH MANAGER       |    |          AGENT 1           |
|       10.x.x.2            |    |          10.x.x.4          |
|                           |    |                            |
|  SECURITY MONITORING      |    |  APPLICATION SERVER        |
|  - Wazuh Manager          |    |  - Odoo 17                 |
|  - Wazuh Indexer          |    |  - PostgreSQL              |
|  - Wazuh Dashboard        |    |  - Docker                  |
|  - Suricata IDS           |    |  - Nginx                   |
|  - File Integrity (FIM)   |    |  - UFW Firewall            |
|  - Security Assessment    |    |  - DuckDNS                 |
|  - VirusTotal Integration |    |  - Let's Encrypt TLS       |
|                           |    |                            |
|  CUSTOM INTEGRATIONS      |    +---------------------------+
|  - Email Alerting         |
|  - Alert Summaries        |
|  - Acknowledgment API     |
|  - Ticket Management      |
|  - Ticket Log History     |
|                           |
|  INFRASTRUCTURE MANAGEMENT|
|  - Ansible Control Node   |
|  - Nginx Reverse Proxy    |
|  - HTTPS API Endpoints    |
+-------------+-------------+
              |
              | SSH Tunnel
              | (Restricted)
              |
              v
+---------------------------+
|          AGENT 2          |
|          10.x.x.5         |
|                           |
|  SECRETS MANAGEMENT       |
|  - Infisical              |
|  - Docker Deployment      |
|  - Localhost-only Access  |
|                           |
|  SECURITY                 |
|  - No Public Exposure     |
|  - Restricted SSH Access  |
+---------------------------+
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
