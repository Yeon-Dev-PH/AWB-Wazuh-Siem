# Ticket History Dashboard

A web-based incident tracking and reporting dashboard for the Wazuh SIEM
ticketing pipeline. Built on the same CSV-backed ticket store 
(`/var/log/wazuh-tickets.csv`) used by the email/Discord alerting scripts,
but presented as a full authenticated multi-page application rather than a
single export view.

> **Note:** This front-end is a separate codebase from `ack_server.py`
> (which serves the simpler `/export` ticket view used internally). The
> source for this dashboard is not yet included in this repo — see
> "Status" below.

## Pages

### Login
- Username/password authentication gate ("Authorised use only. Sign-in
  attempts are logged.")
- All sign-in/sign-out events are written to the audit log with source IP.

### Dashboard
- Date-range toggle (Last 7 / 14 / 30 days).
- Summary cards: alerts in range, Critical count, currently overdue,
  average time to acknowledge.
- "Alerts per day" stacked chart (Critical vs High).
- Breakdowns: by severity, top rules, top source IPs, top agents.

### Ticket History
- Full ticket list with stat cards (Batch reports, Individual incidents,
  Open, Overdue).
- Filters: date range, severity, agent, status, free-text search.
- Each row shows ticket ID, type (Batch/Individual), summary, alert count,
  severity, affected agent(s), source IP, assignee, and status
  (New / Investigating / Resolved / Overdue), with inline status updates
  and delete action.

### Reports
- "Generate report" action (batch, individual, or custom reports).
- History of generated reports with type, summary, severity, status, and
  a per-row download action.

### Audit Log
- Every status change, note, assignment, and deletion is logged with
  timestamp (UTC+8), operator name, source IP (via nginx), action type,
  affected ticket, and a plain-English detail string.
- Includes authentication events (login/logout) and admin actions (e.g.
  account creation).
- "Clean up log" maintenance action available.

## Access

Served behind the same reverse-proxy / firewall allowlist pattern as the
rest of the SIEM (see `docs/architecture.md`) — not exposed without the
admin IP allowlist and TLS termination at nginx.

## Status

- **Backend/data layer:** shared with the rest of the ticketing pipeline
  (`ticket_log.py`, `ticket_utils.py`, the same CSV store).
- **This UI's own source (auth, routing, dashboard rendering) is not yet
  in this repository** — to be added once pulled from wherever it's
  currently deployed. Until then, this README documents the feature set
  from the live deployment rather than from code.
