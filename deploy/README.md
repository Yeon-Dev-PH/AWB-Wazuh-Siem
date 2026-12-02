# Deployment Files

Systemd units for running the custom alerting/ticketing pipeline as
managed services instead of ad-hoc manual runs.

- `wazuh-ack-server.service` — runs `ack_server.py` persistently on
  `127.0.0.1:8001`, restarts on crash.
- `wazuh-send-summary.service` + `wazuh-send-summary.timer` — runs
  `send_summary.py` every 15 minutes to match the batch alert window.

Both expect `/var/ossec/integrations/.env` to exist with the variables
listed in `.env.example` — see the top-level `README.md` for setup.

Adjust `User=`/`Group=` to whatever account should run these in your
environment; `wazuh` is used here since the Wazuh manager package
already creates that user.
