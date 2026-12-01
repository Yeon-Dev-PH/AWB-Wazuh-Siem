# Integrations

- **VirusTotal** — scans files flagged by FIM/syscheck against VirusTotal; on
  a positive match, an active-response script (`remove-threat.sh`) quarantines
  the file automatically (rule 554 trigger).
- **Discord (3 channels)** — `wazuh` bot for general ops-level alerts (level
  8+), `odoo` bot for Odoo-specific alerts (level 8+), `ping` bot reserved for
  only the most severe events (level 13+, Critical). Each uses a separate
  webhook so different audiences can watch different channels.
- **custom-email** — routes level 10+ alerts into the custom ticketing
  pipeline (`custom-email.py`, `send_summary.py`) instead of Wazuh's built-in
  email integration, for ticket IDs, cooldown dedup, and the HTML incident
  report formatting.

Real webhook URLs and the VirusTotal API key are redacted in the
`.example` files — see `.env.example` / your own `ossec.conf` for the
actual values, never commit the real ones.
