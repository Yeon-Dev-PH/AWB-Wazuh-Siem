# Firewall / Network Access Control

Defense-in-depth: two independent layers must both allow traffic before it
reaches any service. This applies to SSH, the Wazuh dashboard, and the
ack/ticket-history endpoints alike.

## Layer 1 — GCP VPC Firewall Rules

| Rule | Purpose | Source |
|---|---|---|
| `allow-ssh-admin` | Direct SSH to Manager/Agents | Admin IP allowlist (see `.env`/deployment notes — not committed) |
| `allow-ssh-iap` | SSH via Identity-Aware Proxy tunnel | `35.235.240.0/20` (Google's fixed IAP range) |
| Dashboard/ack allowlist | HTTPS access to Wazuh dashboard and ack-server endpoints | Admin IP allowlist |

## Layer 2 — Host-level UFW

Each VM additionally runs UFW restricting the same ports to the same
admin IP ranges, independent of the GCP firewall. Both layers must agree
for traffic to pass — a rule opened only at the GCP level, or only at the
host level, still blocks the connection.

## IAP Tunneling Notes

- `--tunnel-through-iap` requires the `roles/iap.tunnelResourceAccessor`
  IAM role on the connecting account, in addition to the firewall rule
  above.
- GCP OS Login (when enabled) overrides local `~/.ssh/authorized_keys`
  entirely — manually editing that file has no effect while OS Login is
  active for an instance. Keys must be registered via
  `gcloud compute os-login ssh-keys add`, or OS Login disabled per-instance
  if local-key management is preferred.

## Reverse Proxy Layer (nginx)

Public-facing services (Wazuh dashboard, ack-server ticket export) sit
behind nginx terminating TLS (Let's Encrypt via DNS-01), proxying to a
loopback-only backend (`127.0.0.1:8001` for ack-server). See
`nginx/ack-proxy.conf.example`.

## Known gaps

- Admin IP allowlist is static; no VPN/Zero-Trust layer — acceptable for
  PoC scale, worth revisiting if the admin team grows or works from
  rotating IPs.
- No GCP Cloud Audit Log ingestion into Wazuh yet (see
  `docs/accepted-risk.md`) — firewall rule *changes themselves* aren't
  currently monitored by the SIEM.
