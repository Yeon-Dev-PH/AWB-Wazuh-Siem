# Email Alerts

Screenshots of the custom HTML email templates sent by `custom-email.py`
(per-incident) and `send_summary.py` (batch digest).

- `critical.png` — a Critical-severity (level 13+) per-incident alert,
  showing the red-themed template, MITRE ATT&CK badge, and
  Acknowledge/View-in-Dashboard buttons.
- `high.png` — a High-severity (level 11-12) per-incident alert, amber-
  themed.
- `batch-incident-report.png` — the 15-minute batch "Incident Report"
  digest email (purple-themed), showing multiple alerts grouped together
  with the embedded Excel export.

These confirm the ticketing pipeline's cooldown/dedup logic and HTML
rendering are working end-to-end, not just the underlying rule matches.
