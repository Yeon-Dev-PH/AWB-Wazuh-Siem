# Discord Notifications

Screenshots of the Discord integration, which mirrors selected alerts
into dedicated channels as a secondary, faster-glance notification
path alongside email.

- `alert-notification.png` — an alert posted to one of the three
  Discord channels (general ops, Odoo-specific, or critical-only ping),
  showing the routed severity level and rule description.

Webhook URLs used to deliver these are never shown in the screenshots
and are excluded from the codebase (see `wazuh-config/integrations/discord.conf.example`).
