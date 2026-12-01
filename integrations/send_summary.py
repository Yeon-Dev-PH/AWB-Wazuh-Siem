#!/var/ossec/framework/python/bin/python3
import json
import os
from ticket_utils import get_next_ticket_id
import ticket_log
import smtplib, io
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from email.utils import formataddr

import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

SMTP_SERVER = os.environ.get("SMTP_SERVER", "smtp-relay.brevo.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_LOGIN = os.environ["SMTP_LOGIN"]
SMTP_PASSWORD = os.environ["SMTP_PASSWORD"]
EMAIL_FROM = os.environ["EMAIL_FROM"]
EMAIL_FROM_NAME = os.environ.get("EMAIL_FROM_NAME", "AWB Wazuh Security Alerts")
EMAIL_TO = os.environ["EMAIL_TO"]

ALERTS_JSON = "/var/ossec/logs/alerts/alerts.json"
WINDOW_MINUTES = 15
MIN_ALERTS_TO_SEND = 5
DASHBOARD_BASE = os.environ["DASHBOARD_BASE"]  # e.g. https://your-wazuh-domain.duckdns.org/app/threat-hunting#/overview/?tab=general&tabView=events
ACK_BASE = os.environ["ACK_BASE"]              # e.g. https://your-ack-domain.duckdns.org:8443/ack
TZ_PH = timezone(timedelta(hours=8))


def load_recent_alerts():
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=WINDOW_MINUTES)
    alerts = []
    try:
        with open(ALERTS_JSON) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    a = json.loads(line)
                except json.JSONDecodeError:
                    continue
                try:
                    ts = datetime.strptime(a.get("timestamp", ""), "%Y-%m-%dT%H:%M:%S.%f%z")
                except ValueError:
                    continue
                if ts >= cutoff:
                    level = a.get("rule", {}).get("level", 0)
                    if level < 11:
                        continue
                    a["_ts_dt"] = ts
                    alerts.append(a)
    except FileNotFoundError:
        pass
    return alerts


def ts_utc8(ts_dt):
    return ts_dt.astimezone(TZ_PH).strftime("%H:%M:%S")


def human_ts(ts_dt):
    return ts_dt.astimezone(TZ_PH).strftime("%b %d, %Y \u00b7 %I:%M %p")


def group_alerts(alerts):
    """Collapse alerts that share the same rule + agent + description into
    one group, concatenating every timestamp instead of repeating rows."""
    groups = {}
    order = []
    for a in alerts:
        rule = a.get("rule", {})
        agent = a.get("agent", {})
        key = (str(rule.get("id", "N/A")), str(agent.get("name", "N/A")), str(rule.get("description", "N/A")))
        if key not in groups:
            groups[key] = {
                "rule_id": rule.get("id", "N/A"),
                "agent": agent.get("name", "N/A"),
                "description": rule.get("description", "N/A"),
                "level": rule.get("level", "?"),
                "times": [],
            }
            order.append(key)
        groups[key]["times"].append(a["_ts_dt"])
    for key in groups:
        groups[key]["times"].sort()
    return [groups[k] for k in order]


def row(g, color):
    latest = max(g["times"])
    times_str = human_ts(latest)
    count = len(g["times"])
    badge = (' <span style="background:#fff;color:' + color + ';font-weight:700;font-size:10px;'
              'padding:1px 5px;border-radius:3px;border:1px solid ' + color + ';">\u00d7' + str(count) + '</span>') if count > 1 else ""
    return (
        '<tr style="border-top:1px solid #eee;">'
        '<td style="padding:7px 10px;color:#3a3f47;font-family:Consolas,monospace;">' + times_str + '</td>'
        '<td style="padding:7px 10px;color:#3a3f47;">' + str(g["agent"]) + '</td>'
        '<td style="padding:7px 10px;color:#3a3f47;font-family:Consolas,monospace;">' + str(g["rule_id"]) + '</td>'
        '<td style="padding:7px 10px;color:#3a3f47;">' + str(g["description"]) + badge + '</td>'
        '<td style="padding:7px 10px;"><span style="background:' + color + ';color:#fff;font-weight:700;font-size:10px;padding:2px 6px;border-radius:3px;">' + str(g["level"]) + '</span></td>'
        '</tr>'
    )


def build_table(alerts, label, color, tint, header_color):
    groups = group_alerts(alerts)
    rows = "".join(row(g, color) for g in groups)
    event_count = len(alerts)
    header = (
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-radius:4px;overflow:hidden;">'
        '<tr><td style="background:' + header_color + ';padding:8px 12px;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
        '<td style="color:#ffffff;font-size:11px;font-weight:700;letter-spacing:0.4px;">' + label + '</td>'
        '<td align="right" style="color:#ffffff;font-size:11px;font-weight:700;">' + str(event_count) + ' Events</td>'
        '</tr></table></td></tr>'
        '<tr><td style="padding:0;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:11.5px;">'
        '<tr style="background:' + tint + ';">'
        '<td style="padding:7px 10px;color:#8a8f98;font-weight:700;font-size:10px;">TIME (UTC+8)</td>'
        '<td style="padding:7px 10px;color:#8a8f98;font-weight:700;font-size:10px;">AGENT</td>'
        '<td style="padding:7px 10px;color:#8a8f98;font-weight:700;font-size:10px;">RULE ID</td>'
        '<td style="padding:7px 10px;color:#8a8f98;font-weight:700;font-size:10px;">DESCRIPTION</td>'
        '<td style="padding:7px 10px;color:#8a8f98;font-weight:700;font-size:10px;">LVL</td></tr>'
    )
    footer = '</table></td></tr></table>'
    return header + rows + footer, len(groups)


def log_batch_to_ticket_log(alerts, batch_id, total, n_crit, n_high):
    """Retroactively tag the individual ticket-log rows that this batch covers
    (already created by custom-email.py) with this batch's Ticket #, and add
    one summary row representing the batch itself."""
    rows = ticket_log.read_rows()
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=WINDOW_MINUTES)).replace(tzinfo=None).isoformat()

    pairs = set()
    agent_names = set()
    for a in alerts:
        rid = str(a.get("rule", {}).get("id", ""))
        agent_name = a.get("agent", {}).get("name", "")
        pairs.add((rid, agent_name))
        if agent_name:
            agent_names.add(agent_name)

    tagged = 0
    for r in rows:
        if r.get("Batch_ID"):
            continue
        if r.get("Event") not in ("SENT", "SUPPRESSED"):
            continue
        key = (str(r.get("Rule_ID", "")), r.get("Agent", ""))
        if key not in pairs:
            continue
        if r.get("Timestamp", "") < cutoff:
            continue
        r["Batch_ID"] = batch_id
        tagged += 1

    rows.append({
        "Timestamp": datetime.utcnow().isoformat(),
        "Event": "BATCH_SENT",
        "Ticket_ID": batch_id,
        "Rule_ID": "BATCH",
        "Level": "",
        "Description": str(total) + " alerts (" + str(n_crit) + " critical, " + str(n_high) + " high) in " + str(WINDOW_MINUTES) + "-minute window",
        "Agent": ", ".join(sorted(agent_names)) if agent_names else "",
        "Source_IP": "",
        "Status": "",
        "Batch_ID": batch_id,
    })
    ticket_log.write_rows(rows)
    return tagged


def build_excel(critical, high, batch_id, window_minutes):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Batch Summary"
    FONT = "Arial"
    PURPLE, NAVY, GREY, GREY_LT, WHITE, BORDER_C = "6D28D9", "1C1F24", "727780", "F6F7F9", "FFFFFF", "E3E6EA"
    thin = Side(style="thin", color=BORDER_C)
    box = Border(left=thin, right=thin, top=thin, bottom=thin)
    ws.sheet_view.showGridLines = False
    widths = [12, 16, 10, 38, 7, 9]
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w

    def merge(rng, value, font=None, fill=None, align=None):
        ws.merge_cells(rng)
        c = ws[rng.split(":")[0]]
        c.value = value
        if font: c.font = font
        if fill: c.fill = fill
        if align: c.alignment = align
        return c

    for col in range(1, 7):
        ws.cell(row=1, column=col).fill = PatternFill("solid", fgColor=PURPLE)
    merge("A1:D1", "WAZUH SIEM \u00b7 BATCH SUMMARY", Font(name=FONT, size=14, bold=True, color=WHITE),
          PatternFill("solid", fgColor=PURPLE), Alignment(vertical="center"))
    merge("E1:F1", "BATCH #" + batch_id, Font(name=FONT, size=9, bold=True, color="E6D9FB"),
          PatternFill("solid", fgColor=PURPLE), Alignment(horizontal="right", vertical="center"))
    ws.row_dimensions[1].height = 24

    all_groups = group_alerts(critical) + group_alerts(high)
    sev_by_key = {}
    start = 4
    headers = ["Time (UTC+8)", "Agent", "Rule ID", "Description", "Level", "Severity"]
    for col, h in enumerate(headers, start=1):
        c = ws.cell(row=start, column=col, value=h)
        c.font = Font(name=FONT, size=9, bold=True, color=GREY)
        c.fill = PatternFill("solid", fgColor=GREY_LT)
        c.border = box
    r = start
    for group, sev in [(group_alerts(critical), "Critical"), (group_alerts(high), "High")]:
        for g in group:
            r += 1
            sev_color = "B42318" if sev == "Critical" else "B45309"
            sev_bg = "F4DADA" if sev == "Critical" else "F9E8C9"
            vals = [human_ts(max(g["times"])), g["agent"], g["rule_id"],
                    g["description"] + (f" (\u00d7{len(g['times'])})" if len(g["times"]) > 1 else ""),
                    g["level"], sev]
            for col, v in enumerate(vals, start=1):
                c = ws.cell(row=r, column=col, value=v)
                c.border = box
                c.font = Font(name=FONT, size=10)
                if col == 6:
                    c.font = Font(name=FONT, size=10, bold=True, color=sev_color)
                    c.fill = PatternFill("solid", fgColor=sev_bg)
    ws.freeze_panes = f"A{start+1}"
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf.read()


def main():
    alerts = load_recent_alerts()
    critical = [a for a in alerts if a.get("rule", {}).get("level", 0) >= 13]
    high = [a for a in alerts if 10 <= a.get("rule", {}).get("level", 0) < 13]
    total = len(critical) + len(high)

    if total < MIN_ALERTS_TO_SEND:
        print("Only " + str(total) + " alerts in last " + str(WINDOW_MINUTES) + "min, below threshold (" + str(MIN_ALERTS_TO_SEND) + "), skipping.")
        return

    batch_id = get_next_ticket_id()
    now_ph = datetime.now(TZ_PH)
    dashboard_link = DASHBOARD_BASE + "&_a=(filters:!(),query:(language:kuery,query:'rule.level%20%3E%3D%2010'))&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-" + str(WINDOW_MINUTES) + "m,to:now))"
    ack_link = ACK_BASE + "?id=" + batch_id + "&rule=batch"

    critical_table, crit_groups = build_table(critical, "\u26a0 CRITICAL ALERTS", "#b42318", "#fef6f5", "#b42318") if critical else ("", 0)
    high_table, high_groups = build_table(high, "\u26a0 HIGH ALERTS", "#b45309", "#fef9f0", "#b45309") if high else ("", 0)

    systems = sorted({a.get("agent", {}).get("name", "N/A") for a in alerts})
    repeated_note = ""
    all_groups_count = crit_groups + high_groups
    if all_groups_count and all_groups_count < total:
        repeated_note = " At least one rule fired more than once on the same host in this window \u2014 those are shown as a single row with a \u00d7 count rather than repeated separately."
    what_happened = (
        str(total) + " separate alerts fired in the last " + str(WINDOW_MINUTES) + " minutes across "
        + str(len(systems)) + " monitored system(s) \u2014 " + str(len(critical)) + " of them critical. "
        "This usually means either a single coordinated issue touching multiple systems, or several unrelated "
        "issues happening at once. Either way, this volume needs a human look, not just the individual tickets."
        + repeated_note
    )

    parts = []
    parts.append('<div style="width:680px;background:#eef0f3;padding:32px 0;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">')
    parts.append('<table role="presentation" width="620" align="center" cellpadding="0" cellspacing="0" style="margin:0 auto;background:#ffffff;border:1px solid #e3e6ea;border-radius:6px;overflow:hidden;">')
    parts.append('<tr><td style="background:#8B5FA3;padding:14px 24px;">')
    parts.append('<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>')
    parts.append('<td style="color:#ffffff;font-size:13px;font-weight:700;letter-spacing:0.5px;">INCIDENT REPORT</td>')
    parts.append('<td align="right" style="color:#e6d9fb;font-size:12px;font-family:Consolas,monospace;">BATCH #' + batch_id + '</td>')
    parts.append('</tr></table></td></tr>')
    parts.append('<tr><td style="padding:24px 24px 8px 24px;">')
    parts.append('<div style="font-size:11px;color:#727780;font-weight:700;letter-spacing:1px;text-transform:uppercase;margin-bottom:4px;">Wazuh SIEM &middot; Achieve Without Borders</div>')
    parts.append('<div style="font-size:20px;color:#1c1f24;font-weight:700;">MULTIPLE ALERTS DETECTED IN THIS WINDOW</div>')
    parts.append('<div style="font-size:12px;color:#4a4f58;font-weight:700;margin-top:4px;">Last ' + str(WINDOW_MINUTES) + ' minutes &middot; ' + now_ph.strftime('%b %d, %Y %H:%M') + ' (UTC+8)</div>')
    parts.append('</td></tr>')
    parts.append('<tr><td style="padding:8px 24px 20px 24px;">')
    parts.append('<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F0E6F5;border-left:4px solid #8B5FA3;border-radius:4px;"><tr><td style="padding:14px 16px;">')
    parts.append('<div style="font-size:12px;font-weight:700;color:#8B5FA3;text-transform:uppercase;letter-spacing:0.4px;margin-bottom:6px;">WHAT HAPPENED:</div>')
    parts.append('<div style="font-size:14px;color:#3a3f47;line-height:1.55;text-align:justify;">' + what_happened + '</div>')
    parts.append('</td></tr></table></td></tr>')
    parts.append('<tr><td style="padding:0 24px 20px 24px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>')
    parts.append('<td width="33%" style="padding-right:8px;background:#F4DADA;border-radius:4px;"><div style="padding:12px 14px;"><div style="font-size:10px;color:#b42318;font-weight:700;text-transform:uppercase;">\u25b2 Critical</div><div style="font-size:30px;color:#b42318;font-weight:700;">' + str(len(critical)) + '</div></div></td>')
    parts.append('<td width="33%" style="padding-right:8px;background:#F9E8C9;border-radius:4px;"><div style="padding:12px 14px;"><div style="font-size:10px;color:#b45309;font-weight:700;text-transform:uppercase;">\u25b2 High</div><div style="font-size:30px;color:#b45309;font-weight:700;">' + str(len(high)) + '</div></div></td>')
    parts.append('<td width="33%" style="background:#E3EAF5;border-radius:4px;"><div style="padding:12px 14px;"><div style="font-size:10px;color:#3a3fa0;font-weight:700;text-transform:uppercase;">TOTAL</div><div style="font-size:30px;color:#3a3fa0;font-weight:700;">' + str(total) + '</div></div></td>')
    parts.append('</tr></table></td></tr>')
    if critical_table:
        parts.append('<tr><td style="padding:0 24px 8px 24px;">' + critical_table + '</td></tr>')
    if high_table:
        parts.append('<tr><td style="padding:8px 24px 8px 24px;">' + high_table + '</td></tr>')
    parts.append('<tr><td style="padding:16px 24px 4px 24px;">')
    parts.append('<div style="font-size:11px;font-weight:700;color:#727780;text-transform:uppercase;letter-spacing:0.4px;margin-bottom:10px;">RECOMMENDED ACTIONS</div>')
    parts.append('<table role="presentation" width="100%" cellpadding="0" cellspacing="0">')
    recs = [
        "Triage Critical alerts first, especially any host appearing in more than one group above.",
        "A rule that fired multiple times (\u00d7N badge) on the same host is escalating, not duplicate noise \u2014 treat it as higher priority than a one-off.",
        "Check whether the affected systems share a common entry point (same subnet, account, or time window) before assuming these are unrelated.",
        "Acknowledge only after Critical items are confirmed contained.",
    ]
    for i, text in enumerate(recs):
        parts.append('<tr><td width="24" valign="top" style="padding:6px 0;"><span style="display:inline-block;width:18px;height:18px;background:#8B5FA3;color:#fff;font-size:11px;font-weight:700;text-align:center;line-height:18px;border-radius:50%;">' + str(i+1) + '</span></td>')
        parts.append('<td style="font-size:12.5px;color:#3a3f47;padding:6px 0 6px 10px;line-height:1.55;">' + text + '</td></tr>')
    parts.append('</table></td></tr>')
    parts.append('<tr><td style="padding:20px 24px 24px 24px;">')
    parts.append('<a href="' + dashboard_link + '" style="display:inline-block;background:#8B5FA3;color:#ffffff;text-decoration:none;font-size:13px;font-weight:600;padding:10px 18px;border-radius:4px;margin-right:10px;">View Full Dashboard</a>')
    parts.append('<a href="' + ack_link + '" style="display:inline-block;color:#3a3f47;text-decoration:none;font-size:13px;font-weight:600;padding:10px 18px;border-radius:4px;border:1px solid #d7dae0;background-color:#F6F7F9;">Acknowledge All</a>')
    parts.append('</td></tr>')
    parts.append('<tr><td style="padding:16px 24px;background:#f7f8fa;border-top:1px solid #edeef1;text-align:center;font-size:11px;color:#9aa0a8;"><i>Automated batch summary from the Wazuh SIEM deployed for Achieve Without Borders, Inc.</i></td></tr>')
    parts.append('</table></div>')
    html = "".join(parts)

    msg = MIMEMultipart("mixed")
    msg["Subject"] = "[Wazuh] Security Summary - " + str(total) + " alerts (" + str(len(critical)) + " critical, " + str(len(high)) + " high)"
    msg["From"] = formataddr((EMAIL_FROM_NAME, EMAIL_FROM))
    msg["To"] = EMAIL_TO
    alt = MIMEMultipart("alternative")
    alt.attach(MIMEText(html, "html"))
    msg.attach(alt)

    try:
        xlsx_bytes = build_excel(critical, high, batch_id, WINDOW_MINUTES)
        attachment = MIMEApplication(xlsx_bytes, _subtype="xlsx")
        attachment.add_header("Content-Disposition", "attachment", filename=batch_id + ".xlsx")
        msg.attach(attachment)
    except Exception as e:
        print("Excel attachment failed, sending without it: " + str(e))

    with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_LOGIN, SMTP_PASSWORD)
        server.sendmail(EMAIL_FROM, EMAIL_TO, msg.as_string())
    print("Summary sent: " + str(total) + " alerts (" + str(len(critical)) + " critical, " + str(len(high)) + " high)")

    try:
        tagged = log_batch_to_ticket_log(critical + high, batch_id, total, len(critical), len(high))
        print("Tagged " + str(tagged) + " ticket row(s) with batch " + batch_id)
    except Exception as e:
        print("Batch ticket-log tagging failed (email already sent OK): " + str(e))


if __name__ == "__main__":
    main()
