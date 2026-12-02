# Accepted Risk / Known Gaps

This PoC was scoped and time-boxed for Achieve Without Borders, Inc. The items
below are known, accepted, or still in progress — listed here for transparency
rather than left undocumented.

## Accepted Risks

- **~105 unpatched CVEs on the underlying Linux/GCP base images.** These come
  from the OS image itself, not from Wazuh or the custom pipeline. Patching
  was deprioritized for this PoC in favor of detection/alerting coverage;
  flagged here as the next hardening pass for a production rollout.
- **No GCP Cloud Audit Log ingestion into Wazuh yet.** Wazuh currently covers
  host-level logs (auth, syscheck, Suricata, Odoo/PostgreSQL) but not GCP's
  own control-plane audit trail (IAM changes, firewall rule edits, instance
  starts/stops). **Status: planned, to be added in a future iteration** —
  not implemented in this PoC.
- **Dashboard/ack-server access relies on IP allowlisting + nginx/TLS**,
  not application-level auth on every endpoint. Acceptable for a
  single-admin PoC behind a firewall; would need broader authentication
  review before wider rollout.

## In Progress

- **Ansible automation** — SSH connectivity is resolved and confirmed
  working: Ansible is installed on the Wazuh Manager (W. Server) and
  successfully connects to both Agent1 and Agent2. **Not yet integrated
  into actual Wazuh/agent configuration management** — currently limited
  to connectivity and an idempotency test playbook; full task coverage
  (managing real Wazuh/agent settings via playbook) is pending.
- **Odoo hardening checklist** (`docs/odoo-hardening.md`) — drafted based
  on the detection rules already in place; still to be verified line-by-line
  against the actual Odoo/Agent1 configuration.

## Known Gaps

- **Infisical `ENCRYPTION_KEY` / `AUTH_SECRET` have NOT been rotated** from
  their original values. This is an open action item — both should be
  regenerated and the service restarted before this PoC is considered
  hardened (see `docs/infisical-secrets-manager.md`).

## Resolved

- **Wazuh package versions** — `wazuh-manager`, `wazuh-indexer`, and
  `wazuh-dashboard` have all been upgraded to 4.14.11.
- **`send_summary.py` batch scheduling** — now managed via a systemd timer
  (see `deploy/`), running every 15 minutes.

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
- The ticket-log-history dashboard's own auth/session layer (`ack_ui.py`)
  — set aside for now, to be added once its source is reviewed.
