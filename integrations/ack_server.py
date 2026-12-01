#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timezone, timedelta
import csv, os, io, shutil

LOG_FILE = "/var/log/wazuh-ack.log"
TICKET_LOG = "/var/log/wazuh-tickets.csv"
TZ_PH = timezone(timedelta(hours=8))
FIELDNAMES = ["Timestamp", "Event", "Ticket_ID", "Rule_ID", "Level", "Description", "Agent", "Source_IP", "Status", "Batch_ID"]
PAGE_SIZE_OPTIONS = ["10", "25", "50", "100", "all"]
DEFAULT_PAGE_SIZE = "25"

DELETE_TOKEN = os.environ["ACK_DELETE_TOKEN"]

SEV_COLORS = {
    "Critical": ("#B42318", "#F4DADA"),
    "High":     ("#B45309", "#F9E8C9"),
    "Medium":   ("#946800", "#FBF3D0"),
    "Low":      ("#3A6B35", "#E3F0DF"),
    "Unknown":  ("#5B6472", "#ECEEF1"),
}
EVENT_COLORS = {
    "SENT":         ("#1E7A3E", "#DDF3E4"),
    "SUPPRESSED":   ("#5B6472", "#ECEEF1"),
    "ACKNOWLEDGED": ("#3A3FA0", "#E3EAF5"),
}
STATUS_COLORS = {
    "":              ("#8a8f98", "#F6F7F9"),
    "Investigating": ("#B45309", "#F9E8C9"),
    "Resolved":      ("#1E7A3E", "#DDF3E4"),
    "False Positive":("#5B6472", "#ECEEF1"),
}
STATUS_OPTIONS = ["", "Investigating", "Resolved", "False Positive"]

DOWNLOAD_ICON = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" style="vertical-align:-2px;margin-right:5px;"><path d="M12 3v12m0 0l-4.5-4.5M12 15l4.5-4.5M4 21h16"/></svg>'
TRASH_ICON = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" style="vertical-align:-2px;margin-right:5px;"><path d="M3 6h18M8 6V4a1 1 0 011-1h6a1 1 0 011 1v2m2 0l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6h14z"/></svg>'
SAVE_ICON = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.2"><path d="M20 6L9 17l-5-5"/></svg>'
SYNC_ICON = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="vertical-align:-2px;margin-right:4px;"><path d="M21 12a9 9 0 11-3-6.7M21 4v5h-5"/></svg>'

PAGE_CSS = """
<style>
  * { box-sizing: border-box; }
  body { margin:0; background:#eef0f3; font-family:'Inter',-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif; }
  table { border-collapse: collapse; }
  .pill { display:inline-block; font-weight:700; font-size:10.5px; padding:3px 9px; border-radius:999px; letter-spacing:0.3px; }
  .row-hover:hover td { background:#f7f5fd !important; }
  select, input[type=text], input[type=date], input[type=password] { font-family:'Inter',-apple-system,sans-serif; }
  .btn { display:inline-flex; align-items:center; border-radius:6px; font-size:12.5px; font-weight:700; padding:8px 14px; text-decoration:none; cursor:pointer; border:1px solid transparent; transition:opacity .15s; }
  .btn:hover { opacity:0.85; }
</style>
"""


def severity_of(level):
    try:
        lvl = int(level)
    except (TypeError, ValueError):
        return "Unknown"
    if lvl >= 13: return "Critical"
    if lvl >= 10: return "High"
    if lvl >= 7:  return "Medium"
    return "Low"


def parse_date(ts_str):
    if not ts_str:
        return None
    ts_str = ts_str.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts_str, fmt).date()
        except ValueError:
            continue
    try:
        return datetime.strptime(ts_str[:10], "%Y-%m-%d").date()
    except Exception:
        return None


def format_ts(ts_str):
    if not ts_str:
        return "\u2014"
    ts_str = ts_str.strip()
    dt = None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(ts_str, fmt)
            break
        except ValueError:
            continue
    if dt is None:
        return ts_str
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(TZ_PH)
    return dt.strftime("%b %d, %Y") + '<br><span style="color:#8a8f98;font-size:11px;">' + dt.strftime("%I:%M %p") + ' (UTC+8)</span>'


def read_rows():
    if not os.path.exists(TICKET_LOG):
        return []
    with open(TICKET_LOG, newline="") as f:
        return list(csv.DictReader(f))


def write_rows(rows):
    with open(TICKET_LOG, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k, "") for k in FIELDNAMES})


def backup_ticket_log():
    if not os.path.exists(TICKET_LOG):
        return None
    stamp = datetime.now(TZ_PH).strftime("%Y%m%d-%H%M%S")
    backup_path = TICKET_LOG + ".bak-" + stamp
    shutil.copy2(TICKET_LOG, backup_path)
    return backup_path


def in_date_range(row, from_date, to_date):
    d = parse_date(row.get("Timestamp"))
    if d is None:
        return True
    if from_date and d < from_date:
        return False
    if to_date and d > to_date:
        return False
    return True


def matches_filters(row, from_date, to_date, rule, agent, severity, q, event=None):
    if not in_date_range(row, from_date, to_date):
        return False
    if rule and rule.lower() not in str(row.get("Rule_ID", "")).lower():
        return False
    if agent and agent != row.get("Agent", ""):
        return False
    if severity and severity_of(row.get("Level")) != severity:
        return False
    if event and row.get("Event", "") != event:
        return False
    if q:
        hay = " ".join([str(row.get(k, "")) for k in FIELDNAMES]).lower()
        if q.lower() not in hay:
            return False
    return True


def enrich_from_ticket(ticket_id, all_rows):
    for r in all_rows:
        if r.get("Ticket_ID") == ticket_id and r.get("Event") in ("SENT", "SUPPRESSED") and r.get("Level"):
            return r.get("Rule_ID", ""), r.get("Level", ""), r.get("Description", ""), r.get("Agent", ""), r.get("Source_IP", "")
    return "", "", "", "", ""


def already_acknowledged(ticket_id):
    for row in read_rows():
        if row.get("Event") == "ACKNOWLEDGED" and row.get("Ticket_ID") == ticket_id:
            return row.get("Timestamp")
    return None


def esc(v):
    v = v if v else ""
    return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def dash(v):
    return v if v else "\u2014"


def rows_to_csv_bytes(rows):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=FIELDNAMES)
    writer.writeheader()
    for r in rows:
        writer.writerow({k: r.get(k, "") for k in FIELDNAMES})
    return buf.getvalue().encode()


def rows_to_xlsx_bytes(rows):
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Ticket History Log"
    FONT = "Arial"
    PURPLE, GREY, GREY_LT, WHITE, BORDER_C = "6D28D9", "727780", "F6F7F9", "FFFFFF", "E3E6EA"
    thin = Side(style="thin", color=BORDER_C)
    box = Border(left=thin, right=thin, top=thin, bottom=thin)
    ws.sheet_view.showGridLines = False
    widths = [20, 14, 14, 11, 34, 14, 7, 11, 14, 15, 18]
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
    for col in range(1, len(widths) + 1):
        ws.cell(row=1, column=col).fill = PatternFill("solid", fgColor=PURPLE)
    ws.merge_cells("A1:K1")
    c = ws["A1"]
    c.value = "WAZUH SIEM \u00b7 TICKET HISTORY LOG"
    c.font = Font(name=FONT, size=14, bold=True, color=WHITE)
    c.alignment = Alignment(vertical="center")
    ws.row_dimensions[1].height = 24

    headers = ["Timestamp", "Event", "Ticket #", "Rule ID", "Description", "Agent", "Level", "Severity", "Source IP", "Status", "Batch #"]
    for col, h in enumerate(headers, start=1):
        cc = ws.cell(row=3, column=col, value=h)
        cc.font = Font(name=FONT, size=9, bold=True, color=GREY)
        cc.fill = PatternFill("solid", fgColor=GREY_LT)
        cc.border = box
    for i, r in enumerate(rows):
        row_i = 4 + i
        sev = severity_of(r.get("Level"))
        vals = [r.get("Timestamp", ""), r.get("Event", ""), r.get("Ticket_ID", ""), r.get("Rule_ID", ""),
                r.get("Description", ""), r.get("Agent", ""), r.get("Level", ""), sev, r.get("Source_IP", ""), r.get("Status", ""), r.get("Batch_ID", "")]
        for col, v in enumerate(vals, start=1):
            cc = ws.cell(row=row_i, column=col, value=v)
            cc.border = box
            cc.font = Font(name=FONT, size=10)
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf.read()


def sort_rows(rows, sort_key, direction):
    def keyfn(r):
        if sort_key == "severity":
            order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4}
            return order.get(severity_of(r.get("Level")), 9)
        return str(r.get(sort_key, "")).lower()
    try:
        rows = sorted(rows, key=keyfn, reverse=(direction == "desc"))
    except Exception:
        pass
    return rows


def sort_link(current_params, col, label):
    cur_sort = current_params.get("sort", [""])[0]
    cur_dir = current_params.get("dir", ["asc"])[0]
    new_dir = "desc" if (cur_sort == col and cur_dir == "asc") else "asc"
    qs = dict((k, v[0]) for k, v in current_params.items() if k not in ("sort", "dir", "page"))
    qs["sort"] = col
    qs["dir"] = new_dir
    query = "&".join(k + "=" + esc(v) for k, v in qs.items())
    arrow = ""
    if cur_sort == col:
        arrow = " &uarr;" if cur_dir == "asc" else " &darr;"
    return '<a href="/export?' + query + '" style="color:#727780;text-decoration:none;">' + label + arrow + '</a>'


def render_export_html(params, msg=None):
    from_str = params.get("from", [""])[0]
    to_str = params.get("to", [""])[0]
    rule_f = params.get("rule", [""])[0]
    agent_f = params.get("agent", [""])[0]
    sev_f = params.get("severity", [""])[0]
    q_f = params.get("q", [""])[0]
    event_f = params.get("event", [""])[0]
    sort_key = params.get("sort", ["Timestamp"])[0]
    direction = params.get("dir", ["desc"])[0]
    live = params.get("live", ["1"])[0]
    page_size_str = params.get("page_size", [DEFAULT_PAGE_SIZE])[0]
    try:
        page = max(1, int(params.get("page", ["1"])[0]))
    except ValueError:
        page = 1

    all_rows = read_rows()
    agent_options = sorted({r.get("Agent", "") for r in all_rows if r.get("Agent")})

    from_date = datetime.strptime(from_str, "%Y-%m-%d").date() if from_str else None
    to_date = datetime.strptime(to_str, "%Y-%m-%d").date() if to_str else None
    rows = [r for r in all_rows if matches_filters(r, from_date, to_date, rule_f, agent_f, sev_f, q_f)]
    rows = sort_rows(rows, sort_key, direction)

    total = len(rows)
    sent = sum(1 for r in rows if r.get("Event") == "SENT")
    suppressed = sum(1 for r in rows if r.get("Event") == "SUPPRESSED")
    acked = sum(1 for r in rows if r.get("Event") == "ACKNOWLEDGED")
    unknown_count = sum(1 for r in rows if severity_of(r.get("Level")) == "Unknown")

    if page_size_str == "all":
        page_size = max(total, 1)
    else:
        try:
            page_size = int(page_size_str)
        except ValueError:
            page_size = int(DEFAULT_PAGE_SIZE)

    total_pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, total_pages)
    page_rows = rows[(page - 1) * page_size: page * page_size]

    def event_toggle_qs(event_value):
        qs = dict((k, v[0]) for k, v in params.items() if k not in ("format", "page"))
        if event_value is None or qs.get("event") == event_value:
            qs.pop("event", None)
        else:
            qs["event"] = event_value
        return "&".join(k + "=" + esc(v) for k, v in qs.items())

    def stat_card(label, value, color, bg, event_value):
        href = "/export?" + event_toggle_qs(event_value)
        is_active = (event_f == event_value) if event_value else (not event_f)
        border = "2px solid " + color if is_active else "2px solid transparent"
        return ('<td style="width:25%;padding:0 6px;"><a href="' + href + '" style="text-decoration:none;display:block;">'
                '<div style="background:' + bg + ';border-radius:6px;padding:12px 14px;border:' + border + ';">'
                '<div style="font-size:10px;color:' + color + ';font-weight:700;text-transform:uppercase;letter-spacing:0.4px;">' + label + '</div>'
                '<div style="font-size:26px;color:' + color + ';font-weight:700;margin-top:3px;">' + str(value) + '</div></div></a></td>')

    stats_html = ('<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
                  + stat_card("Sent", sent, "#1E7A3E", "#DDF3E4", "SENT")
                  + stat_card("Suppressed", suppressed, "#5B6472", "#ECEEF1", "SUPPRESSED")
                  + stat_card("Acknowledged", acked, "#3A3FA0", "#E3EAF5", "ACKNOWLEDGED")
                  + stat_card("Shown / Total", str(total) + " / " + str(len(all_rows)), "#6d28d9", "#F1EEFC", None)
                  + '</tr></table>')

    body_rows = []
    for r in page_rows:
        sev = severity_of(r.get("Level"))
        sev_color, sev_bg = SEV_COLORS[sev]
        sev_label = sev.upper() if sev in ("Critical", "High") else sev
        event = r.get("Event", "")
        evt_color, evt_bg = EVENT_COLORS.get(event, ("#5B6472", "#ECEEF1"))
        status = r.get("Status", "") or ""
        stat_color, stat_bg = STATUS_COLORS.get(status, STATUS_COLORS[""])
        ts_val = r.get("Timestamp", "")
        tid_val = r.get("Ticket_ID", "")

        options_html = "".join(
            '<option value="' + esc(opt) + '"' + (' selected' if opt == status else '') + '>' + (opt if opt else "(none)") + '</option>'
            for opt in STATUS_OPTIONS
        )
        status_form = (
            '<form method="POST" action="/status" style="display:flex;gap:6px;align-items:center;margin:0;">'
            '<input type="hidden" name="ts" value="' + esc(ts_val) + '">'
            '<input type="hidden" name="ticket_id" value="' + esc(tid_val) + '">'
            '<select name="status" class="pill" style="border:1px solid ' + stat_color + '33;background:' + stat_bg + ';color:' + stat_color + ';padding:4px 8px;">' + options_html + '</select>'
            '<button type="submit" title="Save status" style="width:24px;height:24px;border-radius:50%;background:#6d28d9;color:#fff;border:none;cursor:pointer;display:flex;align-items:center;justify-content:center;">' + SAVE_ICON + '</button>'
            '</form>'
        )

        body_rows.append(
            '<tr class="row-hover" style="border-top:1px solid #edeef1;">'
            '<td style="padding:10px 10px;color:#3a3f47;font-size:12px;line-height:1.4;">' + format_ts(ts_val) + '</td>'
            '<td style="padding:10px 10px;"><span class="pill" style="background:' + evt_bg + ';color:' + evt_color + ';">' + esc(event) + '</span></td>'
            '<td style="padding:10px 10px;color:#3a3f47;font-size:12px;">' + esc(dash(tid_val)) + '</td>'
            '<td style="padding:10px 10px;color:#3a3f47;font-family:Consolas,monospace;font-size:12px;">' + esc(dash(r.get("Rule_ID"))) + '</td>'
            '<td style="padding:10px 10px;color:#3a3f47;font-size:12px;">' + esc(dash(r.get("Description"))) + '</td>'
            '<td style="padding:10px 10px;color:#3a3f47;font-size:12px;">' + esc(dash(r.get("Agent"))) + '</td>'
            '<td style="padding:10px 10px;"><span class="pill" style="background:' + sev_bg + ';color:' + sev_color + ';">' + sev_label + '</span></td>'
            '<td style="padding:10px 10px;color:#3a3f47;font-family:Consolas,monospace;font-size:12px;">' + esc(dash(r.get("Source_IP"))) + '</td>'
            '<td style="padding:10px 10px;">' + status_form + '</td>'
            '</tr>'
        )

    table_html = (
        '<table width="100%" cellpadding="0" cellspacing="0" style="font-size:12px;">'
        '<tr style="background:#f6f7f9;">'
        '<td style="padding:9px 10px;font-weight:700;font-size:10px;text-transform:uppercase;">' + sort_link(params, "Timestamp", "Date &amp; Time") + '</td>'
        '<td style="padding:9px 10px;font-weight:700;font-size:10px;text-transform:uppercase;">' + sort_link(params, "Event", "Event") + '</td>'
        '<td style="padding:9px 10px;color:#8a8f98;font-weight:700;font-size:10px;text-transform:uppercase;">Ticket #</td>'
        '<td style="padding:9px 10px;font-weight:700;font-size:10px;text-transform:uppercase;">' + sort_link(params, "Rule_ID", "Rule ID") + '</td>'
        '<td style="padding:9px 10px;color:#8a8f98;font-weight:700;font-size:10px;text-transform:uppercase;">Description</td>'
        '<td style="padding:9px 10px;font-weight:700;font-size:10px;text-transform:uppercase;">' + sort_link(params, "Agent", "Agent") + '</td>'
        '<td style="padding:9px 10px;font-weight:700;font-size:10px;text-transform:uppercase;">' + sort_link(params, "severity", "Severity") + '</td>'
        '<td style="padding:9px 10px;color:#8a8f98;font-weight:700;font-size:10px;text-transform:uppercase;">Source IP</td>'
        '<td style="padding:9px 10px;font-weight:700;font-size:10px;text-transform:uppercase;">' + sort_link(params, "Status", "Status") + '</td>'
        '</tr>' + "".join(body_rows) + '</table>'
    )

    pager = ""
    if total_pages > 1:
        links = []
        for p in range(1, total_pages + 1):
            qs = dict((k, v[0]) for k, v in params.items() if k != "page")
            qs["page"] = str(p)
            query = "&".join(k + "=" + esc(v) for k, v in qs.items())
            style = "font-weight:700;color:#6d28d9;" if p == page else "color:#727780;"
            links.append('<a href="/export?' + query + '" style="' + style + 'text-decoration:none;padding:4px 8px;">' + str(p) + '</a>')
        pager = '<div style="padding:12px 24px;font-size:12px;">Page: ' + " ".join(links) + '</div>'

    now_str = datetime.now(TZ_PH).strftime("%b %d, %Y %H:%M") + " (UTC+8)"
    base_qs = "&".join(k + "=" + esc(v[0]) for k, v in params.items() if k not in ("format", "page"))
    msg_html = ('<div style="padding:10px 24px;background:#DDF3E4;color:#1E7A3E;font-size:12px;font-weight:700;">' + esc(msg) + '</div>') if msg else ""
    unknown_note = ('<div style="padding:8px 24px;background:#FBF3D0;color:#946800;font-size:11.5px;">' + str(unknown_count) + ' row(s) show "Unknown" severity (old acknowledgments logged before severity was tracked). <a href="/migrate" style="color:#6d28d9;font-weight:700;">Backfill these &rarr;</a></div>') if unknown_count else ""

    refresh_tag = ""
    live_link = ""
    if live == "1":
        refresh_qs = base_qs + "&page=" + str(page) + "&page_size=" + page_size_str + "&live=1"
        refresh_tag = '<meta http-equiv="refresh" content="20;url=/export?' + refresh_qs + '">'
        pause_qs = base_qs + "&page=" + str(page) + "&page_size=" + page_size_str + "&live=0"
        live_link = '<a href="/export?' + pause_qs + '" style="color:#1E7A3E;font-weight:700;text-decoration:none;">' + SYNC_ICON + 'Live (refreshes 20s) &middot; pause</a>'
    else:
        resume_qs = base_qs + "&page=" + str(page) + "&page_size=" + page_size_str + "&live=1"
        live_link = '<a href="/export?' + resume_qs + '" style="color:#8a8f98;font-weight:700;text-decoration:none;">Paused &middot; resume live</a>'

    agent_opts_html = '<option value="">All agents</option>' + "".join(
        '<option value="' + esc(a) + '"' + (' selected' if a == agent_f else '') + '>' + esc(a) + '</option>' for a in agent_options
    )
    page_size_opts_html = "".join(
        '<option value="' + ps + '"' + (' selected' if ps == page_size_str else '') + '>' + (ps.capitalize() if ps == "all" else ps + " / page") + '</option>'
        for ps in PAGE_SIZE_OPTIONS
    )

    html = (
        '<!doctype html><html><head><meta charset="utf-8"><title>Wazuh Ticket History</title>'
        + refresh_tag +
        '<link rel="preconnect" href="https://fonts.googleapis.com">'
        '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">'
        + PAGE_CSS +
        '</head>'
        '<body>'
        '<div style="max-width:1140px;margin:0 auto;padding:32px 16px;">'
        '<div style="background:#ffffff;border:1px solid #e3e6ea;border-radius:8px;overflow:hidden;">'
        '<div style="background:#6d28d9;padding:16px 24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">'
        '<div><div style="color:#ffffff;font-size:17px;font-weight:700;">WAZUH SIEM &middot; TICKET HISTORY LOG</div>'
        '<div style="color:#e6d9fb;font-size:11px;font-weight:700;margin-top:2px;">Wazuh SIEM &middot; Achieve Without Borders, Inc.</div></div>'
        '<div style="font-size:12px;">' + live_link + '</div>'
        '</div>' + msg_html + unknown_note +
        '<div style="padding:16px 24px 0 24px;color:#8a8f98;font-size:11px;">Exported ' + now_str + '</div>'
        '<form method="GET" action="/export" style="padding:12px 24px 0 24px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;">'
        '<div style="display:flex;align-items:center;border:1px solid #d7dae0;border-radius:6px;padding:4px 8px;background:#fafbfc;">'
        '<span style="font-size:10px;color:#8a8f98;font-weight:700;margin-right:6px;">RANGE</span>'
        '<input type="date" name="from" value="' + esc(from_str) + '" style="border:none;background:transparent;font-size:12px;padding:3px;">'
        '<span style="color:#b7bcc4;margin:0 4px;">&rarr;</span>'
        '<input type="date" name="to" value="' + esc(to_str) + '" style="border:none;background:transparent;font-size:12px;padding:3px;">'
        '</div>'
        '<input type="text" name="rule" placeholder="Rule ID" value="' + esc(rule_f) + '" style="font-size:12px;padding:7px;border:1px solid #d7dae0;border-radius:6px;width:90px;">'
        '<select name="agent" style="font-size:12px;padding:7px;border:1px solid #d7dae0;border-radius:6px;">' + agent_opts_html + '</select>'
        '<select name="severity" style="font-size:12px;padding:7px;border:1px solid #d7dae0;border-radius:6px;">'
        + "".join('<option value="' + s + '"' + (' selected' if s == sev_f else '') + '>' + (s if s else "Any severity") + '</option>' for s in ["", "Critical", "High", "Medium", "Low", "Unknown"])
        + '</select>'
        '<input type="text" name="q" placeholder="Search..." value="' + esc(q_f) + '" style="font-size:12px;padding:7px;border:1px solid #d7dae0;border-radius:6px;width:150px;">'
        '<select name="page_size" style="font-size:12px;padding:7px;border:1px solid #d7dae0;border-radius:6px;">' + page_size_opts_html + '</select>'
        '<button type="submit" class="btn" style="background:#6d28d9;color:#fff;">Filter</button>'
        '<a href="/export?' + base_qs + '&format=csv" class="btn" style="background:#F6F7F9;color:#3a3f47;border-color:#d7dae0;">' + DOWNLOAD_ICON + 'CSV</a>'
        '<a href="/export?' + base_qs + '&format=xlsx" class="btn" style="background:#F6F7F9;color:#3a3f47;border-color:#d7dae0;">' + DOWNLOAD_ICON + 'Excel</a>'
        '<a href="/delete?' + base_qs + '" class="btn" style="background:#F4DADA;color:#B42318;border-color:#f6c6c1;">' + TRASH_ICON + 'Delete</a>'
        '</form>'
        '<div style="padding:16px 24px 16px 24px;">' + stats_html + '</div>'
        '<div style="padding:0 24px 0 24px;overflow-x:auto;">' + table_html + '</div>'
        + pager +
        '<div style="height:16px;"></div>'
        '</div></div></body></html>'
    )
    return html.encode()


def render_delete_form(params, error=None):
    from_str = params.get("from", [""])[0]
    to_str = params.get("to", [""])[0]
    err_html = ('<div style="padding:10px 24px;background:#F4DADA;color:#B42318;font-size:12px;font-weight:700;">' + esc(error) + '</div>') if error else ""
    range_label = (from_str or "(earliest)") + " &rarr; " + (to_str or "(latest)")
    return (
        '<!doctype html><html><head><meta charset="utf-8"><title>Delete Tickets</title>'
        '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">' + PAGE_CSS + '</head>'
        '<body><div style="max-width:520px;margin:60px auto;background:#ffffff;border:1px solid #e3e6ea;border-radius:8px;overflow:hidden;">'
        '<div style="background:#B42318;padding:14px 24px;color:#ffffff;font-size:14px;font-weight:700;">' + TRASH_ICON + 'DELETE TICKET HISTORY</div>'
        + err_html +
        '<form method="POST" action="/delete" style="padding:24px;">'
        '<div style="font-size:13px;color:#3a3f47;margin-bottom:16px;">Date range: <b>' + range_label + '</b> (inclusive). This cannot be undone; a backup copy is made first.</div>'
        '<input type="hidden" name="from" value="' + esc(from_str) + '">'
        '<input type="hidden" name="to" value="' + esc(to_str) + '">'
        '<label style="display:block;font-size:11px;color:#727780;font-weight:700;margin-bottom:6px;">SECRET TOKEN</label>'
        '<input type="password" name="token" required style="width:100%;padding:8px;border:1px solid #d7dae0;border-radius:6px;margin-bottom:16px;">'
        '<label style="display:block;font-size:11px;color:#727780;font-weight:700;margin-bottom:6px;">TYPE <code>DELETE</code> TO CONFIRM</label>'
        '<input type="text" name="confirm" required style="width:100%;padding:8px;border:1px solid #d7dae0;border-radius:6px;margin-bottom:16px;">'
        '<label style="display:block;font-size:11px;color:#727780;font-weight:700;margin-bottom:10px;"><input type="checkbox" name="wipe_all" value="yes"> Instead, wipe the ENTIRE history</label>'
        '<button type="submit" class="btn" style="background:#B42318;color:#fff;">' + TRASH_ICON + 'Delete</button>'
        ' <a href="/export" style="margin-left:10px;font-size:13px;color:#3a3f47;">Cancel</a>'
        '</form></div></body></html>'
    ).encode()


def render_migrate_form(error=None):
    err_html = ('<div style="padding:10px 24px;background:#F4DADA;color:#B42318;font-size:12px;font-weight:700;">' + esc(error) + '</div>') if error else ""
    return (
        '<!doctype html><html><head><meta charset="utf-8"><title>Backfill Severities</title>'
        '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">' + PAGE_CSS + '</head>'
        '<body><div style="max-width:520px;margin:60px auto;background:#ffffff;border:1px solid #e3e6ea;border-radius:8px;overflow:hidden;">'
        '<div style="background:#6d28d9;padding:14px 24px;color:#ffffff;font-size:14px;font-weight:700;">BACKFILL MISSING SEVERITIES</div>'
        + err_html +
        '<form method="POST" action="/migrate" style="padding:24px;">'
        '<div style="font-size:13px;color:#3a3f47;margin-bottom:16px;">Fills in Rule ID / Level / Description / Agent / Source IP on old ACKNOWLEDGED rows by matching their Ticket ID against the original alert. A backup is made first.</div>'
        '<label style="display:block;font-size:11px;color:#727780;font-weight:700;margin-bottom:6px;">SECRET TOKEN</label>'
        '<input type="password" name="token" required style="width:100%;padding:8px;border:1px solid #d7dae0;border-radius:6px;margin-bottom:16px;">'
        '<button type="submit" class="btn" style="background:#6d28d9;color:#fff;">Run Backfill</button>'
        ' <a href="/export" style="margin-left:10px;font-size:13px;color:#3a3f47;">Cancel</a>'
        '</form></div></body></html>'
    ).encode()


class AckHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/export":
            fmt = params.get("format", [""])[0]
            if fmt in ("csv", "xlsx"):
                from_str = params.get("from", [""])[0]
                to_str = params.get("to", [""])[0]
                rule_f = params.get("rule", [""])[0]
                agent_f = params.get("agent", [""])[0]
                sev_f = params.get("severity", [""])[0]
                q_f = params.get("q", [""])[0]
                event_f = params.get("event", [""])[0]
                from_date = datetime.strptime(from_str, "%Y-%m-%d").date() if from_str else None
                to_date = datetime.strptime(to_str, "%Y-%m-%d").date() if to_str else None
                rows = [r for r in read_rows() if matches_filters(r, from_date, to_date, rule_f, agent_f, sev_f, q_f, event_f)]
                if fmt == "csv":
                    data = rows_to_csv_bytes(rows)
                    ctype, ext = "text/csv", "csv"
                else:
                    data = rows_to_xlsx_bytes(rows)
                    ctype, ext = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"
                self.send_response(200)
                self.send_header("Content-type", ctype)
                self.send_header("Content-Disposition", "attachment; filename=wazuh-tickets." + ext)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            html = render_export_html(params)
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/delete":
            html = render_delete_form(params)
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/migrate":
            html = render_migrate_form()
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path != "/ack":
            self.send_response(404)
            self.end_headers()
            return

        alert_id = params.get("id", ["unknown"])[0]
        rule_id = params.get("rule", ["unknown"])[0]
        ts = datetime.now(timezone.utc).isoformat()
        existing_ts = already_acknowledged(alert_id)

        if existing_ts:
            body = (
                '<html><body style="font-family:-apple-system,Arial,sans-serif;background:#eef0f3;padding:60px 0;text-align:center;">'
                '<div style="max-width:420px;margin:0 auto;background:#ffffff;border-radius:8px;padding:32px;box-shadow:0 1px 3px rgba(0,0,0,0.1);">'
                '<div style="font-size:40px;color:#E8B166;">&#9888;</div>'
                '<div style="font-size:18px;color:#1c1f24;font-weight:700;margin-top:10px;">Already Acknowledged</div>'
                '<div style="font-size:13px;color:#8a8f98;margin-top:6px;">Rule ' + rule_id + ' &middot; Ticket #' + alert_id + '</div>'
                '<div style="font-size:12px;color:#9aa0a8;margin-top:16px;">First acknowledged at ' + existing_ts + '</div>'
                '</div></body></html>'
            )
            self.send_response(200)
            self.send_header("Content-type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode())
            return

        with open(LOG_FILE, "a") as f:
            f.write(ts + " | alert_id=" + alert_id + " | rule_id=" + rule_id + " | acknowledged\n")

        all_rows = read_rows()
        enriched_rule, enriched_level, enriched_desc, enriched_agent, enriched_ip = enrich_from_ticket(alert_id, all_rows)
        if not enriched_rule:
            enriched_rule = rule_id

        new_file = not os.path.exists(TICKET_LOG)
        with open(TICKET_LOG, "a", newline="") as f:
            writer = csv.writer(f)
            if new_file:
                writer.writerow(FIELDNAMES)
            writer.writerow([ts, "ACKNOWLEDGED", alert_id, enriched_rule, enriched_level, enriched_desc, enriched_agent, enriched_ip, ""])

        body = (
            '<html><body style="font-family:-apple-system,Arial,sans-serif;background:#eef0f3;padding:60px 0;text-align:center;">'
            '<div style="max-width:420px;margin:0 auto;background:#ffffff;border-radius:8px;padding:32px;box-shadow:0 1px 3px rgba(0,0,0,0.1);">'
            '<div style="font-size:40px;color:#4C9A6A;">&#10003;</div>'
            '<div style="font-size:18px;color:#1c1f24;font-weight:700;margin-top:10px;">Alert Acknowledged</div>'
            '<div style="font-size:13px;color:#8a8f98;margin-top:6px;">Rule ' + rule_id + ' &middot; Ticket #' + alert_id + '</div>'
            '<div style="font-size:12px;color:#9aa0a8;margin-top:16px;">Logged at ' + ts + ' UTC</div>'
            '</div></body></html>'
        )
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode()
        fields = parse_qs(body)

        if parsed.path == "/status":
            ts = fields.get("ts", [""])[0]
            ticket_id = fields.get("ticket_id", [""])[0]
            new_status = fields.get("status", [""])[0]
            rows = read_rows()
            for r in rows:
                if r.get("Timestamp") == ts and r.get("Ticket_ID") == ticket_id:
                    r["Status"] = new_status
            write_rows(rows)
            html = render_export_html(parse_qs(""), msg="Status updated.")
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/migrate":
            token = fields.get("token", [""])[0]
            if token != DELETE_TOKEN:
                html = render_migrate_form(error="Wrong secret token.")
                self.send_response(403)
                self.send_header("Content-type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return
            backup_ticket_log()
            rows = read_rows()
            fixed = 0
            for r in rows:
                if r.get("Event") == "ACKNOWLEDGED" and not r.get("Level"):
                    rule, level, desc, agent, ip = enrich_from_ticket(r.get("Ticket_ID", ""), rows)
                    if level:
                        r["Rule_ID"], r["Level"], r["Description"], r["Agent"], r["Source_IP"] = rule, level, desc, agent, ip
                        fixed += 1
            write_rows(rows)
            html = render_export_html(parse_qs(""), msg="Backfilled " + str(fixed) + " row(s). A backup was saved on disk.")
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path != "/delete":
            self.send_response(404)
            self.end_headers()
            return

        from_str = fields.get("from", [""])[0]
        to_str = fields.get("to", [""])[0]
        confirm = fields.get("confirm", [""])[0]
        token = fields.get("token", [""])[0]
        wipe_all = fields.get("wipe_all", [""])[0] == "yes"

        if token != DELETE_TOKEN:
            html = render_delete_form(parse_qs("from=" + from_str + "&to=" + to_str), error="Wrong secret token.")
            self.send_response(403)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if confirm != "DELETE":
            html = render_delete_form(parse_qs("from=" + from_str + "&to=" + to_str), error="You must type DELETE exactly to confirm.")
            self.send_response(400)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        backup_ticket_log()
        all_rows = read_rows()
        if wipe_all:
            kept = []
            removed = len(all_rows)
        else:
            from_date = datetime.strptime(from_str, "%Y-%m-%d").date() if from_str else None
            to_date = datetime.strptime(to_str, "%Y-%m-%d").date() if to_str else None
            kept = [r for r in all_rows if not in_date_range(r, from_date, to_date)]
            removed = len(all_rows) - len(kept)
        write_rows(kept)

        html = render_export_html(parse_qs(""), msg=str(removed) + " ticket row(s) deleted. A backup was saved on disk.")
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8001), AckHandler).serve_forever()
