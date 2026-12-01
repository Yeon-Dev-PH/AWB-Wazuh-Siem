#!/usr/bin/env python3
import sys, os, json, smtplib
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from ticket_utils import get_next_ticket_id
import ticket_log

SMTP_SERVER = os.environ.get("SMTP_SERVER", "smtp-relay.brevo.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_LOGIN = os.environ["SMTP_LOGIN"]
SMTP_PASSWORD = os.environ["SMTP_PASSWORD"]
EMAIL_FROM = os.environ["EMAIL_FROM"]
EMAIL_TO = os.environ["EMAIL_TO"]
SENDER_NAME = os.environ.get("EMAIL_FROM_NAME", "AWB Wazuh Security Alerts")

COOLDOWN_FILE = "/var/ossec/integrations/.alert_cooldown.json"
COOLDOWN_MINUTES = 10
ACK_BASE = os.environ["ACK_BASE"]
DASHBOARD_BASE = os.environ["DASHBOARD_BASE"]


def human_ts(ts_str):
    if not ts_str:
        return "N/A"
    try:
        core = ts_str.split("+")[0].split(".")[0]
        dt = datetime.strptime(core, "%Y-%m-%dT%H:%M:%S")
        return dt.strftime("%b %d, %Y \u00b7 %I:%M %p") + " UTC"
    except Exception:
        return ts_str


def check_cooldown(key):
    now = datetime.now()
    data = {}
    if os.path.exists(COOLDOWN_FILE):
        try:
            with open(COOLDOWN_FILE) as f:
                data = json.load(f)
        except Exception:
            data = {}
    last = data.get(key)
    if last:
        try:
            last_dt = datetime.fromisoformat(last)
            if now - last_dt < timedelta(minutes=COOLDOWN_MINUTES):
                return True
        except Exception:
            pass
    data[key] = now.isoformat()
    with open(COOLDOWN_FILE, "w") as f:
        json.dump(data, f)
    return False


def log_ticket(alert, ticket_id, event="SENT"):
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    ticket_log.append_row({
        "Timestamp": datetime.utcnow().isoformat(),
        "Event": event,
        "Ticket_ID": ticket_id,
        "Rule_ID": rule.get("id", ""),
        "Level": rule.get("level", ""),
        "Description": rule.get("description", ""),
        "Agent": agent.get("name", ""),
        "Source_IP": alert.get("data", {}).get("srcip", ""),
        "Status": "",
        "Batch_ID": "",
    })


def row_html(label, value):
    return ('<tr><td style="color:#727780;padding:6px 0;width:150px;font-size:13px;">' + label + '</td>'
            '<td style="color:#1c1f24;font-weight:600;padding:6px 0;font-size:13px;">' + value + '</td></tr>')


def build_html(alert, ticket_id):
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    level = rule.get("level", 0)
    severity = "CRITICAL" if level >= 13 else "HIGH"
    color = "#D98888" if severity == "CRITICAL" else "#E8B166"
    bg = "#FBEDED"
    srcip = alert.get("data", {}).get("srcip", "N/A")
    rule_id = rule.get("id", "N/A")
    description = rule.get("description", "N/A")
    agent_name = agent.get("name", "N/A")
    agent_id = agent.get("id", "N/A")
    detected = human_ts(alert.get("timestamp"))
    full_log = alert.get("full_log", "N/A").replace("<", "&lt;").replace(">", "&gt;")
    mitre_ids = rule.get("mitre", {}).get("id", []) if isinstance(rule.get("mitre", {}), dict) else []
    ack_link = ACK_BASE + "?id=" + ticket_id + "&rule=" + str(rule_id)
    dashboard_link = DASHBOARD_BASE + "&_a=(filters:!(),query:(language:kuery,query:'rule.id:" + str(rule_id) + "'))&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-24h,to:now))"

    what_happened = ('Rule ' + str(rule_id) + ' fired at level ' + str(level) + ' on ' + agent_name + '. '
                      'This was flagged as &quot;' + description + '&quot; &mdash; it does not necessarily mean the attack '
                      'succeeded, but given the severity it should be checked right away.')

    tech_rows = row_html('Detected', detected)
    tech_rows += row_html('Affected system', agent_name + ' (' + str(agent_id) + ')')
    tech_rows += row_html('Source IP', srcip)
    tech_rows += row_html('Rule triggered', str(rule_id) + ' &middot; Level ' + str(level))
    if mitre_ids:
        mitre_value = ''.join(
            '<span style="display:inline-block;background:#F0E6F5;color:#8B5FA3;font-weight:700;font-size:11px;'
            'padding:2px 8px;border-radius:999px;margin-right:4px;">' + str(m) + '</span>' for m in mitre_ids
        )
    else:
        mitre_value = ('<span style="display:inline-block;background:#F0E6F5;color:#8B5FA3;font-weight:700;font-size:11px;'
                        'padding:2px 8px;border-radius:999px;">N/A</span>')
    tech_rows += row_html('MITRE ATT&amp;CK', mitre_value)

    action_items = [
        'Review this alert immediately and confirm whether it came from an authorized workflow.',
        'If unauthorized, isolate the affected host and begin the incident response runbook.',
        'Check for unexpected files, processes, or new accounts created around this timestamp.',
    ]
    actions_html = ''
    for i, text in enumerate(action_items, start=1):
        actions_html += (
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:8px;width:100%;"><tr>'
            '<td style="width:26px;vertical-align:top;padding-top:1px;">'
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="20" height="20" '
            'style="width:20px;height:20px;background:' + color + ';border-radius:50%;"><tr>'
            '<td align="center" valign="middle" width="20" height="20" '
            'style="width:20px;height:20px;color:#ffffff;font-size:11px;font-weight:700;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;line-height:20px;">'
            + str(i) + '</td></tr></table>'
            '</td>'
            '<td style="font-size:13px;color:#1c1f24;padding-top:1px;">' + text + '</td>'
            '</tr></table>'
        )

    html = '<html><body style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#eef0f3;padding:30px 0;margin:0;">'
    html += '<div style="max-width:600px;margin:0 auto;background:#ffffff;border-radius:8px;overflow:hidden;">'
    html += '<div style="background:' + color + ';padding:16px 24px;">'
    html += '<table width="100%" style="border-collapse:collapse;"><tr>'
    html += '<td style="color:#ffffff;font-size:14px;font-weight:700;">&#9679; ' + severity + ' INCIDENT REPORT</td>'
    html += '<td align="right" style="color:#ffffff;opacity:0.9;font-size:12px;font-family:Consolas,monospace;">TICKET #' + ticket_id + '</td>'
    html += '</tr></table>'
    html += '</div>'
    html += '<div style="padding:20px 24px 4px 24px;">'
    html += '<div style="font-size:11px;color:#8a8f98;font-weight:700;letter-spacing:1px;text-transform:uppercase;">WAZUH SIEM &middot; ACHIEVE WITHOUT BORDERS</div>'
    html += '<div style="font-size:18px;color:#1c1f24;font-weight:700;margin-top:4px;">' + description + '</div>'
    html += '</div>'
    html += '<div style="margin:12px 24px;padding:14px 16px;background:' + bg + ';border-radius:6px;">'
    html += '<div style="font-size:11px;font-weight:700;color:' + color + ';text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px;">WHAT HAPPENED:</div>'
    html += '<div style="font-size:13px;color:#1c1f24;line-height:1.5;">' + what_happened + '</div>'
    html += '</div>'
    html += '<div style="padding:4px 24px 16px 24px;">'
    html += '<div style="font-size:11px;font-weight:700;color:#8a8f98;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px;padding-bottom:6px;border-bottom:1px solid #eee;">TECHNICAL DETAILS</div>'
    html += '<table width="100%" style="border-collapse:collapse;">' + tech_rows + '</table>'
    html += '</div>'
    html += '<div style="padding:0 24px 16px 24px;">'
    html += '<div style="font-size:11px;font-weight:700;color:#8a8f98;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px;">RAW LOG EVIDENCE</div>'
    html += '<div style="background:#F6F7F9;color:#3a3f47;font-family:Consolas,monospace;font-size:12px;padding:12px;border-radius:6px;white-space:pre-wrap;word-break:break-all;">' + full_log + '</div>'
    html += '</div>'
    html += '<div style="padding:0 24px 20px 24px;">'
    html += '<div style="font-size:11px;font-weight:700;color:#8a8f98;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:10px;">RECOMMENDED ACTIONS</div>'
    html += actions_html
    html += '</div>'
    html += '<div style="padding:0 24px 20px 24px;">'
    html += '<a href="' + dashboard_link + '" style="display:inline-block;background:' + color + ';color:#ffffff;text-decoration:none;font-size:13px;font-weight:700;padding:10px 18px;border-radius:6px;margin-right:8px;">View in Dashboard</a>'
    html += '<a href="' + ack_link + '" style="display:inline-block;background:#ffffff;color:' + color + ';text-decoration:none;font-size:13px;font-weight:700;padding:10px 18px;border-radius:6px;border:1px solid ' + color + ';">Acknowledge</a>'
    html += '</div>'
    html += '<div style="padding:12px 24px;border-top:1px solid #eee;background:#F6F7F9;">'
    html += '<div style="font-size:11px;color:#9aa0a8;font-style:italic;text-align:center;">This is an automated alert from the Wazuh SIEM deployed for Achieve Without Borders, Inc.</div>'
    html += '</div>'
    html += '</div></body></html>'
    return html


def send_email(subject, html_body):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = formataddr((SENDER_NAME, EMAIL_FROM))
    msg["To"] = EMAIL_TO
    msg.attach(MIMEText(html_body, "html"))
    with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_LOGIN, SMTP_PASSWORD)
        server.sendmail(EMAIL_FROM, EMAIL_TO, msg.as_string())


def main():
    alert_file = sys.argv[1]
    with open(alert_file) as f:
        alert = json.load(f)

    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    level = rule.get("level", 0)
    if level < 11:
        return

    key = str(rule.get("id", "")) + "_" + str(agent.get("id", ""))
    ticket_id = get_next_ticket_id()

    if check_cooldown(key):
        log_ticket(alert, ticket_id, event="SUPPRESSED")
        return

    severity = "CRITICAL" if level >= 13 else "HIGH"
    html_body = build_html(alert, ticket_id)
    send_email("[Wazuh SIEM] " + severity + " Alert - Ticket #" + ticket_id, html_body)
    log_ticket(alert, ticket_id, event="SENT")


if __name__ == "__main__":
    main()
