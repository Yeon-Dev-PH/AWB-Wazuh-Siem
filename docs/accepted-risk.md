# Accepted Risk / Known Gaps

This PoC was scoped and time-boxed for Achieve Without Borders, Inc. The items
below are known, accepted, or still in progress — listed here for transparency
rather than left undocumented.

## Accepted Risks

- **~105 unpatched CVEs on the underlying Linux/GCP base images.** These come
  from the OS image itself, not from Wazuh or the custom pipeline. Patching
  was deprioritized for this PoC in favor of detection/alerting coverage;
  flagged here as the next hardening pass for a production rollout.
- **No GCP Cloud Audit Log ingestion into Wazuh.** Wazuh currently covers
  host-level logs (auth, syscheck, Suricata, Odoo/PostgreSQL) but not GCP's
  own control-plane audit trail (IAM changes, firewall rule edits, instance
  starts/stops). A production deployment should forward these via a GCP
  logging sink.
- **Dashboard/ack-server access relies on IP allowlisting + nginx/TLS**,
  not application-level auth (no login wall in front of `/export`). Acceptable
  for a single-admin PoC behind a firewall; would need real authentication
  before wider rollout.

## In Progress

- **Ansible automation** — playbook exists and idempotency has been verified
  on both agents, but it required resolving a GCP OS Login / SSH key
  propagation issue first (manual `authorized_keys` edits are ignored while
  OS Login is active; keys must be registered via `gcloud compute os-login
  ssh-keys add` or OS Login disabled per-instance). Status: working, limited
  task coverage so far — not yet expanded to full configuration management
  of Wazuh/agent settings.
- **`send_summary.py` batch scheduling** — now managed via a systemd timer
  (see `deploy/`), running every 15 minutes; confirm it is enabled and
  active on the live server.

## Secrets Management (Agent2 / Infisical PoC)

- Self-hosted, loopback-only, SSH-tunnel access, MFA enabled — see
  `docs/infisical-secrets-manager.md`.
- **Known gap:** `ENCRYPTION_KEY` / `AUTH_SECRET` should be confirmed rotated
  away from template/default values before this is used beyond PoC scope.

## VAPT Findings (see `docs/vapt-summary.md`)

- F-01 (Critical) through F-07 (Info) identified; remediation status per
  finding should be tracked separately as fixes land — this repo reflects
  the state at the time of the engagement, not a guarantee all findings are
  closed.

## Out of Scope for This PoC

- Full production-grade high availability (single all-in-one Wazuh node).
- Automated patch management pipeline for the underlying OS.
- Formal SOC/24-7 monitoring — this is a detection and alerting PoC, not a
  staffed SOC.
