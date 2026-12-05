#!/usr/bin/env python3
# AWB | Wazuh SIEM - Dashboard, Ticket History, Reports, Audit. Runs on 127.0.0.1:8002.
import csv, io, os, json, hmac, shutil, threading
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# ---- EASY TO EDIT SETTINGS -------------------------------------------------
TICKET_LOG = "/var/log/wazuh-tickets.csv"
PASS_FILE = "/var/ossec/integrations/.ack_delete_pass"   # one line: the delete passphrase
META_FILE = "/var/ossec/integrations/ack_meta.json"      # notes, assignee, ack times, history
AUDIT_LOG = "/var/log/wazuh-ui-audit.log"                # one JSON object per line
ALERTS_JSON = "/var/ossec/logs/alerts/alerts.json"       # used to show the raw log in the drawer
RAW_SCAN_BYTES = 40 * 1024 * 1024                        # how much of alerts.json to search
PORT = 8002
STATUSES = ["New", "Acknowledged", "Investigating", "Resolved", "Closed"]
CLOSED = {"Resolved", "Closed"}                           # these do not count as Open
SEVERITY = [(13, "Critical"), (0, "High")]  # level 13+ is Critical, the rest High (matches the email)
SLA_MIN = {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440}      # minutes before a "New" ticket is overdue
FIELDS = ["Timestamp", "Event", "Ticket_ID", "Rule_ID", "Level", "Description", "Agent", "Source_IP", "Status", "Batch_ID"]
# Colors live in the :root / [data-theme=dark] blocks at the top of PAGE below.
# ---------------------------------------------------------------------------
LOCK = threading.Lock()


def sev_of(level):
    try: l = int(level)
    except (TypeError, ValueError): return "High"
    return next(n for m, n in SEVERITY if l >= m)

def iso(ts):
    try:
        d = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
        if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc).isoformat()
    except Exception: return ts

def pdt(ts):
    try:
        d = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception: return None

def now_iso(): return datetime.now(timezone.utc).isoformat()

def read_rows():
    if not os.path.exists(TICKET_LOG): return []
    with open(TICKET_LOG, newline="") as f: return list(csv.DictReader(f))

def write_rows(rows):
    with open(TICKET_LOG, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader()
        for r in rows: w.writerow({k: r.get(k, "") for k in FIELDS})

def load_meta():
    try:
        with open(META_FILE) as f: return json.load(f)
    except (OSError, ValueError): return {}

def save_meta(m):
    tmp = META_FILE + ".tmp"
    with open(tmp, "w") as f: json.dump(m, f)
    os.replace(tmp, META_FILE)

def audit(actor, ip, action, target, detail=""):
    line = json.dumps({"ts": now_iso(), "actor": actor, "ip": ip, "action": action, "target": target, "detail": detail})
    try:
        with LOCK, open(AUDIT_LOG, "a") as f: f.write(line + "\n")
    except OSError: pass

def read_audit(page=1, size=25):
    try: size = max(1, min(int(size), 200))
    except (TypeError, ValueError): size = 25
    try: page = max(1, int(page))
    except (TypeError, ValueError): page = 1
    try:
        with open(AUDIT_LOG) as f: lines = [l for l in f.read().splitlines() if l.strip()]
        nbytes = os.path.getsize(AUDIT_LOG)
    except OSError:
        lines, nbytes = [], 0
    total = len(lines); pages = max(1, (total + size - 1) // size); page = min(page, pages)
    lines.reverse(); rows = []
    for l in lines[(page - 1) * size: page * size]:
        try: rows.append(json.loads(l))
        except ValueError: pass
    return {"rows": rows, "total": total, "page": page, "pages": pages, "size": size, "bytes": nbytes}

def clear_audit(mode, days):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    with LOCK:
        try:
            with open(AUDIT_LOG) as f: lines = [l for l in f.read().splitlines() if l.strip()]
        except OSError:
            return 0, ""
        keep, drop = [], []
        for l in lines:
            if mode == "all": drop.append(l); continue
            try: d = pdt(json.loads(l).get("ts", ""))
            except ValueError: d = None
            (drop if d and d < cutoff else keep).append(l)
        if not drop: return 0, ""
        bak = AUDIT_LOG + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S")
        with open(bak, "w") as f: f.write("\n".join(drop) + "\n")
        with open(AUDIT_LOG, "w") as f: f.write(("\n".join(keep) + "\n") if keep else "")
    return len(drop), bak

BATCH_ALERTS_FILE = "/var/ossec/integrations/batch_alerts.json"

def load_batch_alerts():
    try:
        with open(BATCH_ALERTS_FILE) as f: return json.load(f)
    except (OSError, ValueError): return {}

def link_batch_alerts(by):
    # Gives every batch its own alert list, links matching individual tickets to it, and fixes its severity.
    import re
    saved = load_batch_alerts(); now = datetime.now(timezone.utc)
    for t in sorted((x for x in by.values() if x["kind"] == "batch"), key=lambda x: x["ts"]):
        t["alerts"] = []
        s = saved.get(t["id"]) or {}
        if s.get("alerts"):
            pool = [k for k in by.values() if k["kind"] == "incident" and k["batch"] in ("", t["id"])]
            used, rows = set(), []
            for a in s["alerts"]:
                at = pdt(a.get("ts", "")); best, gap = None, 301.0
                for k in pool:
                    if k["id"] in used or str(k["rule"]) != str(a.get("rule", "")): continue
                    if k["agent"] and a.get("agent") and k["agent"] != a["agent"]: continue
                    kt = pdt(k["ts"])
                    if not (kt and at): continue
                    g = abs((kt - at).total_seconds())
                    if g < gap: best, gap = k, g
                if best is not None: used.add(best["id"])
                try: lvl = int(a.get("level") or 0)
                except (TypeError, ValueError): lvl = 0
                rows.append({"ts": a.get("ts", ""), "rule": str(a.get("rule", "")), "level": lvl, "sev": sev_of(lvl), "agent": a.get("agent", ""),
                             "ip": a.get("ip", ""), "desc": a.get("desc", ""), "ticket": best["id"] if best is not None else ""})
            for k in pool:
                if k["id"] in used:
                    k["batch"] = t["id"]
                    if k["id"] not in t["children"]: t["children"].append(k["id"])
            t["alerts"] = rows
            t["level"] = str(max(r["level"] for r in rows))
        elif not t["level"]:
            m = re.search(r"\((\d+) critical", t["desc"] or "")
            t["level"] = "13" if (m and int(m.group(1))) else "10"
        t["sev"] = sev_of(t["level"])
        s0 = pdt(t["ts"])
        t["overdue"] = bool(s0 and not pdt(t["ack_ts"]) and t["status"] == "New" and (now - s0).total_seconds() > SLA_MIN[t["sev"]] * 60)

def build():
    meta = load_meta(); by = {}
    for r in read_rows():
        tid = r.get("Ticket_ID") or ""
        if not tid: continue
        t = by.setdefault(tid, dict(id=tid, ts="", kind="incident", rule="", level="", desc="", agent="", ip="", status="", batch="", acked=False, ack_ts=""))
        ev = r.get("Event", "")
        if ev == "BATCH_SENT": t["kind"] = "batch"
        if ev == "ACKNOWLEDGED": t["acked"] = True; t["ack_ts"] = iso(r.get("Timestamp", ""))
        if ev not in ("ACKNOWLEDGED", "BATCHED") or not t["ts"]: t["ts"] = iso(r.get("Timestamp", ""))
        for k, c in (("rule", "Rule_ID"), ("level", "Level"), ("desc", "Description"), ("agent", "Agent"), ("ip", "Source_IP"), ("batch", "Batch_ID")):
            if r.get(c): t[k] = r[c]
        if r.get("Status"): t["status"] = r["Status"]
    kids = {}
    for t in by.values():
        if t["batch"] and t["batch"] in by and t["kind"] == "incident": kids.setdefault(t["batch"], []).append(t["id"])
    now = datetime.now(timezone.utc)
    for t in by.values():
        t["status"] = t["status"] or ("Acknowledged" if t["acked"] else "New")
        t["children"] = kids.get(t["id"], [])
        if t["kind"] == "batch" and t["children"]:
            t["level"] = max(int(by[c]["level"] or 0) for c in t["children"])
            t["desc"] = t["desc"] or "%d alerts in monitoring window" % len(t["children"])
        t["sev"] = sev_of(t["level"])
        m = meta.get(t["id"], {})
        t["assignee"] = m.get("assignee", ""); t["has_note"] = bool(m.get("notes"))
        cands = [x for x in (t["ack_ts"], m.get("ack_ts", "")) if pdt(x)]
        t["ack_ts"] = min(cands, key=pdt) if cands else ""
        a, s0 = pdt(t["ack_ts"]), pdt(t["ts"])
        t["tta"] = max(0, int((a - s0).total_seconds())) if a and s0 else None
        t["overdue"] = bool(s0 and not a and t["status"] == "New" and (now - s0).total_seconds() > SLA_MIN[t["sev"]] * 60)
    link_batch_alerts(by)
    return sorted(by.values(), key=lambda t: t["ts"], reverse=True)

def find_raw(t):
    if t["kind"] != "incident" or not t["rule"]: return None
    want = pdt(t["ts"])
    if not want: return None
    key = ('"id":"%s"' % t["rule"]).encode()
    try:
        size = os.path.getsize(ALERTS_JSON)
        with open(ALERTS_JSON, "rb") as f:
            f.seek(max(0, size - RAW_SCAN_BYTES)); data = f.read()
    except OSError: return None
    best = None
    for line in data.split(b"\n"):
        if key not in line: continue
        try: a = json.loads(line)
        except ValueError: continue
        if str(a.get("rule", {}).get("id")) != str(t["rule"]): continue
        if t["agent"] and a.get("agent", {}).get("name") not in (t["agent"], None): continue
        at = pdt(a.get("timestamp", ""))
        if not at: continue
        gap = abs((at - want).total_seconds())
        if gap <= 600 and (best is None or gap < best[0]): best = (gap, a)
    return json.dumps(best[1], indent=2) if best else None
def ticket_detail(tid):
    data = build(); by = {t["id"]: t for t in data}; t = by.get(tid)
    if not t: return None
    m = load_meta().get(tid, {}); ev = []
    for r in read_rows():
        if r.get("Ticket_ID") == tid:
            ev.append({"ts": iso(r.get("Timestamp", "")), "what": (r.get("Event", "") or "Event").replace("_", " ").title(), "actor": ""})
    for h in m.get("history", []): ev.append({"ts": h.get("ts", ""), "what": h.get("what", ""), "actor": h.get("actor", "")})
    ev.sort(key=lambda e: e["ts"])
    return {"ticket": t, "notes": m.get("notes", ""), "events": ev, "raw": find_raw(t), "children": [by[c] for c in t["children"]]}

def set_status(ids, status, actor, ip):
    cur = {t["id"]: t["status"] for t in build()}
    rows = read_rows(); hit = set()
    for r in rows:
        if r.get("Ticket_ID") in ids: r["Status"] = status; hit.add(r["Ticket_ID"])
    if not hit: return 0
    write_rows(rows)
    now = now_iso()
    with LOCK:
        meta = load_meta()
        for i in hit:
            m = meta.setdefault(i, {}); old = cur.get(i, "")
            if old == "New" and status != "New" and not m.get("ack_ts"): m["ack_ts"] = now
            m.setdefault("history", []).append({"ts": now, "actor": actor, "what": "Status: %s -> %s" % (old, status)})
            m["history"] = m["history"][-100:]
        save_meta(meta)
    for i in hit: audit(actor, ip, "status", i, "%s -> %s" % (cur.get(i, ""), status))
    return len(hit)
def pick(q):
    data = build(); by = {t["id"]: t for t in data}
    if q.get("id"):
        t = by.get(q["id"][0]); return ([t] + [by[c] for c in t["children"]]) if t else []
    kind = q.get("kind", ["custom"])[0]; fr = q.get("from", [""])[0]; to = q.get("to", [""])[0]; sv = q.get("sev", [""])[0]
    out = []
    for t in data:
        if kind == "batch" and t["kind"] != "batch": continue
        if kind == "incident" and t["kind"] != "incident": continue
        x = pdt(t["ts"]); d = x.astimezone(timezone(timedelta(hours=8))).strftime("%Y-%m-%d") if x else t["ts"][:10]
        if (fr and d < fr) or (to and d > to) or (sv and t["sev"] != sv): continue
        out.append(t)
    return out

COLS = ["Date (UTC)", "Ticket", "Type", "Rule", "Level", "Severity", "Description", "Agent", "Source IP", "Status"]
def row_vals(t): return [t["ts"][:19].replace("T", " "), t["id"], t["kind"], t["rule"], t["level"], t["sev"], t["desc"], t["agent"], t["ip"], t["status"]]

def make_xlsx(items):
    import openpyxl
    from openpyxl.styles import Font, PatternFill
    wb = openpyxl.Workbook(); ws = wb.active; ws.title = "Report"; ws.append(COLS)
    for c in ws[1]: c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="4F3BD9")
    for t in items:
        ws.append(row_vals(t))
        for c in ws[ws.max_row]:
            if isinstance(c.value, str) and c.value[:1] in ("=", "+", "-", "@"): c.data_type = "s"
    for i, w in enumerate([20, 18, 10, 9, 7, 10, 44, 12, 15, 14], 1): ws.column_dimensions[chr(64 + i)].width = w
    b = io.BytesIO(); wb.save(b); return b.getvalue()
def _pdf_fonts():
    import os
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    for d in ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/share/fonts/TTF", "/usr/share/fonts/dejavu-sans-fonts"):
        r, b = d + "/DejaVuSans.ttf", d + "/DejaVuSans-Bold.ttf"
        if os.path.exists(r) and os.path.exists(b):
            try:
                pdfmetrics.registerFont(TTFont("AWB", r)); pdfmetrics.registerFont(TTFont("AWB-B", b))
                return "AWB", "AWB-B"
            except Exception:
                pass
    return "Helvetica", "Helvetica-Bold"

PDF_ROWS_PER_PAGE = 9   # records per page

def make_pdf(items):
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import landscape, A4
    from reportlab.lib.colors import HexColor, white
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfbase.pdfmetrics import stringWidth
    R, B = _pdf_fonts()
    W, H = landscape(A4); M = 24; ROW = 32.0; TOP = 189.7; HEAD = 23.5
    NAVY, TXT, GREY, RULE, GRID, MUTE = [HexColor(x) for x in ("#263a50", "#222b34", "#66717d", "#c9d0d7", "#e1e5e9", "#a3aab1")]
    SEVC = {"Critical": HexColor("#8d3434"), "High": HexColor("#8b5b20")}
    cols = [("Event Time (UTC)", 103, "l"), ("Ticket ID", 110, "l"), ("Type", 57, "l"), ("Rule ID", 53, "l"), ("Level", 36, "c"),
            ("Severity", 65, "l"), ("Description", 180, "l"), ("Agent", 50, "l"), ("Source IP", 75, "l"), ("Status", 65, "l")]
    k = (W - 2 * M) / float(sum(c[1] for c in cols))
    xs = [M]
    for c_ in cols: xs.append(xs[-1] + c_[1] * k)
    total = len(items)
    summary = [("Total", total), ("Critical", sum(1 for t in items if t["sev"] == "Critical")), ("High", sum(1 for t in items if t["sev"] == "High"))]
    summary += [(s, n) for s, n in ((s, sum(1 for t in items if t["status"] == s)) for s in STATUSES) if n]
    pages = [items[i:i + PDF_ROWS_PER_PAGE] for i in range(0, total, PDF_ROWS_PER_PAGE)] or [[]]
    gen = datetime.now(timezone(timedelta(hours=8))).strftime("Generated %b %d, %Y at %I:%M %p (UTC+8)")
    buf = io.BytesIO(); c = canvas.Canvas(buf, pagesize=(W, H)); c.setTitle("AWB | Wazuh SIEM - Ticket Log History"); c.setAuthor("AWB | Wazuh SIEM")

    def T(x, yc, s, font, size, color, a="l"):
        c.setFont(font, size); c.setFillColor(color); y = H - yc - size * 0.35
        (c.drawString if a == "l" else c.drawRightString if a == "r" else c.drawCentredString)(x, y, s)

    def fit(s, font, size, width):
        s = str(s)
        if stringWidth(s, font, size) <= width: return s
        while s and stringWidth(s + "...", font, size) > width: s = s[:-1]
        return s + "..."

    for pno, chunk in enumerate(pages, 1):
        first = (pno - 1) * PDF_ROWS_PER_PAGE
        T(M, 24.2, "AWB  |  Wazuh SIEM", B, 9.5, NAVY); T(W - M, 24.2, "GENERATED REPORT", B, 7.2, GREY, "r")
        T(M, 58.9, "Ticket Log History", B, 20, TXT)
        T(M, 80.5, gen, R, 8.2, GREY)
        T(W - M, 80.5, "Records %02d-%02d of %d" % (first + 1 if chunk else 0, first + len(chunk), total), R, 8.2, GREY, "r")
        T(M, 113.2, "SUMMARY", B, 7, NAVY)
        x = M + 63.5
        for label, n in summary:
            s = "%s: %d" % (label, n); T(x, 113.2, s, R, 8, TXT); x += stringWidth(s, R, 8) + 12.5
        c.setStrokeColor(RULE); c.setLineWidth(0.6); c.line(M, H - 131.5, W - M, H - 131.5)
        T(M, 147.2, "Ticket Records" + (" (continued)" if pno > 1 else ""), B, 9, TXT); T(W - M, 147.2, "Newest first", R, 7.2, GREY, "r")
        c.setFillColor(NAVY); c.rect(M, H - TOP, W - 2 * M, HEAD, stroke=0, fill=1)
        hy = TOP - HEAD / 2.0
        for i, (name, _, al) in enumerate(cols):
            T((xs[i] + xs[i + 1]) / 2 if al == "c" else xs[i] + 5, hy, name, B, 6.5, white, "c" if al == "c" else "l")
        c.setFillColor(NAVY)
        bottom = TOP + ROW * max(len(chunk), 1)
        c.setStrokeColor(GRID); c.setLineWidth(0.5)
        for i, t in enumerate(chunk):
            top = TOP + i * ROW; mid = top + ROW / 2.0
            if i: c.line(M, H - top, W - M, H - top)
            for j in range(1, len(cols)): c.line(xs[j], H - (top + 3), xs[j], H - (top + ROW - 3))
            batch = t["kind"] == "batch"
            vals = [t["ts"][:19].replace("T", " "), t["id"], "Batch" if batch else "Incident", "Batch" if batch else (t["rule"] or "-"),
                    str(t["level"] or "-"), t["sev"], t["desc"] or "-", t["agent"] or "-", t["ip"] or "-", t["status"]]
            T(xs[0] + 5, mid, vals[0], R, 6.7, GREY)
            T(xs[1] + 5, mid, vals[1], B, 7, TXT)
            T(xs[2] + 5, mid, vals[2], R, 7, TXT)
            T(xs[3] + 5, mid, vals[3], R, 7, TXT)
            T((xs[4] + xs[5]) / 2, mid, vals[4], B, 7, TXT, "c")
            T(xs[5] + 5, mid, vals[5], B, 7, SEVC.get(vals[5], TXT))
            lines = simpleSplit(vals[6], R, 7, xs[7] - xs[6] - 10)
            if len(lines) > 2: lines = lines[:2]; lines[1] = fit(lines[1] + " ...", R, 7, xs[7] - xs[6] - 10)
            for n_, ln in enumerate(lines): T(xs[6] + 5, mid + (n_ - (len(lines) - 1) / 2.0) * 9, ln, R, 7, TXT)
            T(xs[7] + 5, mid, fit(vals[7], R, 7, xs[8] - xs[7] - 8), R, 7, MUTE)
            T(xs[8] + 5, mid, fit(vals[8], R, 7, xs[9] - xs[8] - 8), R, 7, MUTE)
            T(xs[9] + 5, mid, fit(vals[9], R, 7, xs[10] - xs[9] - 8), R, 7, TXT)
        if not chunk: T(W / 2, TOP + ROW / 2.0, "No records match this report.", R, 8, GREY, "c")
        c.setStrokeColor(RULE); c.setLineWidth(0.6); c.rect(M, H - bottom, W - 2 * M, bottom - TOP, stroke=1, fill=0)
        c.line(M, H - 566.5, W - M, H - 566.5)
        T(M, 576.3, "AWB | Wazuh SIEM - Ticket Log History", R, 7, GREY); T(W - M, 576.3, "Page %d of %d" % (pno, len(pages)), R, 7, GREY, "r")
        c.showPage()
    c.save(); return buf.getvalue()

def delete_password():
    try: return open(PASS_FILE).read().strip()
    except OSError: return ""

# status: (light text, light bg, dark text, dark bg). Edit freely.
STATUS_COLORS = {
    "New":           ("#1d4ed8", "#dbeafe", "#8ab4ff", "#1e2f5c"),
    "Acknowledged":  ("#6d28d9", "#ede9fe", "#c4b5fd", "#33275f"),
    "Investigating": ("#b45309", "#fef3c7", "#fbbf24", "#4a3414"),
    "Resolved":      ("#15803d", "#dcfce7", "#86efac", "#173a24"),
    "Closed":        ("#4b5563", "#e5e7eb", "#cbd5e1", "#2f3441"),
}
def status_css():
    o = []
    for k, (lf, lb, df, db) in STATUS_COLORS.items():
        o.append('select.st[data-v="%s"]{color:%s;background:%s}[data-theme=dark] select.st[data-v="%s"]{color:%s;background:%s}' % (k, lf, lb, k, df, db))
    return "".join(o)

import hashlib, re, secrets, sys, time

ADMIN_FILE = "/var/ossec/integrations/.ui_admin.json"       # the single admin account (password stored as a PBKDF2 hash, mode 600)
SESSION_FILE = "/var/ossec/integrations/.ui_sessions.json"  # signed-in sessions (only a hash of each token is stored)
SESSION_IDLE = 2 * 3600        # sign out after 2 hours without activity
SESSION_MAX = 12 * 3600        # and never keep a session longer than 12 hours
COOKIE = "__Host-awb"
PBKDF2_ITER = 600000
LOGIN_MAX_FAILS = 5            # failed sign-ins per address ...
LOGIN_WINDOW = 15 * 60         # ... within this many seconds locks that address out until the window passes
SESS_LOCK = threading.Lock()
TICKET_LOCK = threading.Lock()
FAILS = {}
GLOBAL_FAILS = []
SESSIONS = None


def _hash_pw(password, salt, iters):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)


def load_admin():
    try:
        with open(ADMIN_FILE) as f: d = json.load(f)
        return {"user": d["user"], "salt": bytes.fromhex(d["salt"]), "hash": bytes.fromhex(d["hash"]), "iter": int(d["iter"]), "updated": d.get("updated", "")}
    except (OSError, ValueError, KeyError):
        return None


def save_admin(user, password):
    if not (3 <= len(user) <= 32 and all(c.isalnum() or c in "._-" for c in user)):
        raise ValueError("Username must be 3-32 characters: letters, digits, dot, dash or underscore.")
    if not (12 <= len(password) <= 256):
        raise ValueError("Password must be 12 to 256 characters.")
    if password.lower() == user.lower():
        raise ValueError("The password must not be the same as the username.")
    salt = secrets.token_bytes(16)
    d = {"user": user, "algo": "pbkdf2_sha256", "iter": PBKDF2_ITER, "salt": salt.hex(), "hash": _hash_pw(password, salt, PBKDF2_ITER).hex(), "updated": now_iso()}
    tmp = ADMIN_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump(d, f)
    os.replace(tmp, ADMIN_FILE)


def set_admin_cli():
    import getpass
    if hasattr(os, "geteuid") and os.geteuid() != 0: sys.exit("Run this with sudo.")
    cur = load_admin(); default = cur["user"] if cur else "admin"
    user = input("Admin username [%s]: " % default).strip() or default
    p1 = getpass.getpass("New password (12 or more characters): ")
    if p1 != getpass.getpass("Repeat password: "): sys.exit("Passwords do not match. Nothing changed.")
    try: save_admin(user, p1)
    except ValueError as e: sys.exit(str(e) + " Nothing changed.")
    audit("cli", "local", "admin_set", user, "admin account saved")
    print("Admin account saved. Anyone signed in before this is signed out. No restart needed.")


def check_login(user, password):
    a = load_admin()
    if not a:
        sys.stderr.write("No admin account yet. Run: sudo python3 %s --set-admin\n" % os.path.abspath(__file__))
        return False
    cand = _hash_pw(password, a["salt"], a["iter"])          # always computed, so a wrong username costs the same time
    return hmac.compare_digest(cand, a["hash"]) & hmac.compare_digest(user.encode(), a["user"].encode())


def _sess_load():
    global SESSIONS
    if SESSIONS is None:
        try:
            with open(SESSION_FILE) as f: SESSIONS = json.load(f)
        except (OSError, ValueError): SESSIONS = {}
    return SESSIONS


def _sess_save():
    tmp = SESSION_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump(SESSIONS, f)
    os.replace(tmp, SESSION_FILE)


def session_new(user, ip):
    tok = secrets.token_urlsafe(32); now = time.time(); a = load_admin()
    with SESS_LOCK:
        s = _sess_load()
        for k in [k for k, v in s.items() if now - v["last"] > SESSION_IDLE or now - v["created"] > SESSION_MAX]: del s[k]
        s[hashlib.sha256(tok.encode()).hexdigest()] = {"user": user, "created": now, "last": now, "ip": ip, "gen": a["updated"] if a else ""}
        _sess_save()
    return tok


def session_get(tok):
    if not tok or len(tok) > 100: return None
    key = hashlib.sha256(tok.encode()).hexdigest(); now = time.time(); a = load_admin()
    with SESS_LOCK:
        s = _sess_load(); v = s.get(key)
        if not v: return None
        if not a or v.get("gen") != a["updated"] or now - v["last"] > SESSION_IDLE or now - v["created"] > SESSION_MAX:
            del s[key]; _sess_save(); return None
        v["last"] = now
        return v["user"]


def session_drop(tok):
    if not tok: return
    with SESS_LOCK:
        s = _sess_load()
        if s.pop(hashlib.sha256(tok.encode()).hexdigest(), None) is not None: _sess_save()


def login_locked(ip):
    now = time.time()
    with SESS_LOCK:
        v = [t for t in FAILS.get(ip, []) if now - t < LOGIN_WINDOW]
        if v: FAILS[ip] = v
        else: FAILS.pop(ip, None)
        return int(LOGIN_WINDOW - (now - v[-LOGIN_MAX_FAILS])) + 1 if len(v) >= LOGIN_MAX_FAILS else 0


def login_fail(ip):
    now = time.time()
    with SESS_LOCK:
        v = FAILS.setdefault(ip, []); v.append(now)
        GLOBAL_FAILS.append(now)
        while GLOBAL_FAILS and now - GLOBAL_FAILS[0] > 600: GLOBAL_FAILS.pop(0)
        if len(FAILS) > 5000:
            for k in [k for k, x in FAILS.items() if now - x[-1] > LOGIN_WINDOW]: del FAILS[k]
        return len(v), len(GLOBAL_FAILS)


LOGIN_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>Sign in | AWB Wazuh SIEM</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light;--bg:#f4f5f9;--card:#fff;--tx:#1d2030;--mut:#6b7186;--bd:#e4e6ee;--pri:#4f3bd9;--pri2:#ece9fc;--crit:#b42318;--critbg:#fde3e1}
[data-theme=dark]{color-scheme:dark;--bg:#12121b;--card:#1b1c28;--tx:#e9eaf3;--mut:#9a9eb3;--bd:#2c2e3f;--pri:#8b7cf6;--pri2:#2a2750;--crit:#ff8a80;--critbg:#4a1f1d}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.6 Inter,"Segoe UI",system-ui,sans-serif;display:grid;place-items:center;padding:20px;-webkit-font-smoothing:antialiased}
.box{width:min(400px,100%);background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:34px 32px 30px;box-shadow:0 12px 40px rgba(0,0,0,.14)}
.brand{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:6px;text-align:center}
.brand svg{width:60px;height:50px;fill:var(--pri)}
h1{margin:0;font-size:21px;font-weight:700;letter-spacing:-.01em}
p.sub{margin:0 0 8px;color:var(--mut);font-size:14px;text-align:center}
label{display:block;font-size:13px;font-weight:600;color:var(--mut);margin:16px 0 6px}
.field{position:relative}
input{width:100%;font:inherit;color:var(--tx);background:var(--bg);border:1px solid var(--bd);border-radius:10px;padding:11px 12px}
input:focus{outline:2px solid var(--pri);outline-offset:1px;border-color:transparent}
#pw{padding-right:46px}
.eye{all:unset;position:absolute;right:6px;top:50%;transform:translateY(-50%);cursor:pointer;color:var(--mut);width:34px;height:34px;display:grid;place-items:center;border-radius:8px}
.eye:hover{color:var(--tx)}.eye:focus-visible{outline:2px solid var(--pri)}
.eye svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.err{min-height:22px;margin:14px 0 0;color:var(--crit);font-size:14px;text-align:center}
.go{all:unset;box-sizing:border-box;display:block;width:100%;text-align:center;cursor:pointer;background:var(--pri);color:#fff;border-radius:10px;padding:12px 16px;font-weight:600;margin-top:6px}
.go:focus-visible{outline:2px solid var(--tx);outline-offset:2px}.go[disabled]{opacity:.6;cursor:default}
.foot{margin-top:18px;text-align:center;color:var(--mut);font-size:12.5px}
</style></head><body>
<main class="box">
<div class="brand"><svg viewBox="0 0 474 388" aria-hidden="true"><path d="M447 351 442 340 332 347ZM440 334 433 323 326 330ZM432 317 428 307 319 313ZM130 371 456 369 451 358 321 369 290 298 162 298ZM269 20 333 119 289 20ZM239 20 304 128 260 20ZM209 20 274 129 230 20ZM179 20 244 129 200 20ZM19 364 74 285 82 287 48 364 103 285 109 285 110 288 77 363 132 285 138 285 105 363 162 284 225 148 311 300 424 301 349 148 224 147 172 20 164 20Z"/></svg><h1>AWB | Wazuh SIEM</h1></div>
<p class="sub">Sign in to continue</p>
<form id="f" autocomplete="on" novalidate>
<label for="u">Username</label><input id="u" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64" required autofocus>
<label for="pw">Password</label><div class="field"><input id="pw" name="password" type="password" autocomplete="current-password" maxlength="256" required>
<button class="eye" id="eye" type="button" aria-label="Show password"><svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div>
<div class="err" id="err" role="alert" aria-live="polite"></div>
<button class="go" id="go" type="submit">Sign in</button>
</form>
<div class="foot">Authorised use only. Sign-in attempts are logged.</div>
</main>
<script>
(function(){
 var $=function(s){return document.querySelector(s)};
 try{document.documentElement.dataset.theme=localStorage.getItem('awb-theme')||'light'}catch(e){}
 $('#eye').onclick=function(){var p=$('#pw'),show=p.type==='password';p.type=show?'text':'password';$('#eye').setAttribute('aria-label',show?'Hide password':'Show password')};
 $('#f').onsubmit=async function(e){
  e.preventDefault();var b=$('#go');$('#err').textContent='';
  if(!$('#u').value.trim()||!$('#pw').value){$('#err').textContent='Enter your username and password.';return}
  b.disabled=true;b.textContent='Signing in...';
  try{
   var r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-AWB':'1'},body:JSON.stringify({user:$('#u').value.trim(),password:$('#pw').value})});
   var j=await r.json().catch(function(){return {}});
   if(r.ok){location.replace('/');return}
   $('#err').textContent=j.error||'Sign in failed.';$('#pw').value='';$('#pw').focus();
  }catch(x){$('#err').textContent='Cannot reach the server. Try again.'}
  b.disabled=false;b.textContent='Sign in';
 };
})();
</script></body></html>
"""


def next_ticket_id():
    import ticket_utils
    tid = str(ticket_utils.get_next_ticket_id())
    if not re.match(r"^AWB-\d{4}-\d{3,}$", tid): raise ValueError("unexpected ticket number: " + tid[:40])
    return tid


def append_csv_row(row):
    new = not os.path.exists(TICKET_LOG)
    with open(TICKET_LOG, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new: w.writeheader()
        w.writerow({k: row.get(k, "") for k in FIELDS})


def create_tickets(batch_id, index, expect_rule, actor, ip):
    # index None = one ticket for every alert in the batch that has none. Returns (new ticket ids, error text).
    made = []
    with TICKET_LOCK:
        by = {t["id"]: t for t in build()}; b = by.get(batch_id)
        if not b or b["kind"] != "batch" or not b.get("alerts"): return [], "That batch has no saved alerts."
        picks = [i for i, a in enumerate(b["alerts"]) if not a["ticket"]] if index is None else [index]
        if len(picks) > 100: return [], "Too many alerts at once (limit 100)."
        for i in picks:
            if not (0 <= i < len(b["alerts"])): return made, "That alert no longer exists. Refresh the page."
            a = b["alerts"][i]
            if index is not None and (expect_rule is None or str(a["rule"]) != str(expect_rule)): return made, "The alert list changed. Refresh the page."
            if a["ticket"]: return made, "That alert already has a ticket."
            tid = next_ticket_id()
            if tid in by: return made, "Ticket number " + tid + " is already in use. Check ticket_utils.py."
            d = pdt(a["ts"]) or datetime.now(timezone.utc)
            append_csv_row({"Timestamp": d.astimezone(timezone.utc).replace(tzinfo=None).isoformat(), "Event": "MANUAL", "Ticket_ID": tid, "Rule_ID": a["rule"],
                            "Level": str(a["level"]), "Description": a["desc"], "Agent": a["agent"], "Source_IP": a["ip"], "Status": "New", "Batch_ID": batch_id})
            by[tid] = {"id": tid}; made.append((tid, a))
    for tid, a in made: audit(actor, ip, "ticket_create", tid, "from alert %s in batch %s" % (a["rule"], batch_id))
    return [t for t, _ in made], ""


def batch_status(batch_id, status, actor, ip):
    by = {t["id"]: t for t in build()}; b = by.get(batch_id)
    if not b or b["kind"] != "batch": return 0
    return set_status({batch_id} | set(b["children"]), status, actor, ip)


class H(BaseHTTPRequestHandler):
    timeout = 20
    def out(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)): body = json.dumps(body)
        if isinstance(body, str): body = body.encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("X-Frame-Options", "DENY"); self.send_header("Referrer-Policy", "no-referrer"); self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def who(self, b):
        typed = "".join(c for c in str((b or {}).get("actor") or "") if c.isprintable()).strip()[:40]
        u = getattr(self, "user", "") or "unknown"
        return "%s (%s)" % (u, typed) if typed else u

    def ip(self):
        v = (self.headers.get("X-Real-IP") or "").strip()[:45]
        return v if v and all(c in "0123456789abcdefABCDEF:." for c in v) else self.client_address[0]

    def cookie_token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE: return v
        return ""

    def session_user(self):
        return session_get(self.cookie_token())

    def cookie_hdr(self, tok, max_age):
        return "%s=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Lax" % (COOKIE, tok, max_age)

    def page(self, html):
        nonce = secrets.token_urlsafe(16)
        html = html.replace("<script>", '<script nonce="%s">' % nonce, 1)
        csp = ("default-src 'none'; script-src 'nonce-%s'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
               "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'") % nonce
        return self.out(200, html, "text/html; charset=utf-8", {"Content-Security-Policy": csp})

    def deny(self, code, msg):
        self.close_connection = True
        return self.out(code, {"error": msg})

    def api_login(self, b):
        ip = self.ip(); wait = login_locked(ip)
        if wait: return self.out(429, {"error": "Too many attempts. Try again in %d minutes." % (wait // 60 + 1)}, extra={"Retry-After": str(wait)})
        user = b.get("user") if isinstance(b.get("user"), str) else ""; pw = b.get("password") if isinstance(b.get("password"), str) else ""
        if len(user) > 64 or len(pw) > 256: user = pw = ""
        if user and pw and check_login(user, pw):
            tok = session_new(user, ip)
            audit(user, ip, "login", "-", "signed in")
            return self.out(200, {"ok": True}, extra={"Set-Cookie": self.cookie_hdr(tok, SESSION_MAX)})
        n, g = login_fail(ip)
        time.sleep(2.0 if g >= 30 else 0.5)
        audit("".join(c for c in user if c.isprintable())[:40] or "-", ip, "login_failed", "-", "wrong username or password")
        if n == LOGIN_MAX_FAILS: audit("-", ip, "login_locked", "-", "locked after %d failed attempts" % n)
        return self.out(401, {"error": "Invalid username or password."})

    def api_logout(self):
        session_drop(self.cookie_token()); audit(self.user, self.ip(), "logout", "-", "signed out")
        return self.out(200, {"ok": True}, extra={"Set-Cookie": "%s=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax" % COOKIE})

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/login":
            if self.session_user(): return self.out(302, b"", "text/plain", {"Location": "/"})
            return self.page(LOGIN_HTML)
        user = self.session_user()
        if not user:
            if u.path.startswith("/api/"): return self.out(401, {"error": "auth"})
            return self.out(302, b"", "text/plain", {"Location": "/login"})
        self.user = user
        return self._do_GET()

    def _do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path in ("/", "/index.html"): return self.page(PAGE.replace("/*STATUS_CSS*/", status_css()))
        if u.path == "/api/tickets": return self.out(200, {"tickets": build(), "statuses": STATUSES, "closed": sorted(CLOSED), "sla": SLA_MIN, "me": getattr(self, "user", "")})
        if u.path == "/api/ticket":
            d = ticket_detail((q.get("id") or [""])[0])
            return self.out(200, d) if d else self.out(404, {"error": "not found"})
        if u.path == "/api/audit": return self.out(200, read_audit((q.get("page") or ["1"])[0], (q.get("size") or ["25"])[0]))
        if u.path == "/api/report":
            items = pick(q); fmt = q.get("fmt", ["xlsx"])[0]; name = "awb-wazuh-report-" + datetime.now().strftime("%Y%m%d-%H%M")
            try:
                if fmt == "pdf": return self.out(200, make_pdf(items), "application/pdf", {"Content-Disposition": "attachment; filename=%s.pdf" % name})
                return self.out(200, make_xlsx(items), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", {"Content-Disposition": "attachment; filename=%s.xlsx" % name})
            except ImportError as e:
                return self.out(501, "Missing library: %s. Install with: pip install --break-system-packages reportlab openpyxl" % e, "text/plain")
        self.out(404, {"error": "not found"})
    def do_POST(self):
        p = urlparse(self.path).path
        try: n = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError: return self.deny(400, "bad request")
        if n < 0 or n > 65536: return self.deny(413, "request too large")
        if self.headers.get("X-AWB") != "1": return self.deny(403, "forbidden")
        org = self.headers.get("Origin")
        if org and (urlparse(org).hostname or "") != (self.headers.get("Host") or "").split(":")[0].lower(): return self.deny(403, "forbidden")
        try: b = json.loads(self.rfile.read(n) or b"{}")
        except ValueError: return self.out(400, {"error": "bad json"})
        if not isinstance(b, dict): return self.out(400, {"error": "bad json"})
        if p == "/api/login": return self.api_login(b)
        user = self.session_user()
        if not user: return self.out(401, {"error": "auth"})
        self.user = user
        if p == "/api/logout": return self.api_logout()
        try: self.post(p, b)
        except Exception as e:
            sys.stderr.write("ui error on %s: %r\n" % (p, e)); self.out(500, {"error": "server error"})

    def post(self, p, b):
        actor, ip = self.who(b), self.ip()
        if p == "/api/status":
            if b.get("status") not in STATUSES: return self.out(400, {"error": "invalid status"})
            n = set_status({b.get("id")}, b["status"], actor, ip)
            return self.out(200 if n else 404, {"ok": bool(n), "rows": n})
        if p == "/api/batch/status":
            if b.get("status") not in STATUSES: return self.out(400, {"error": "invalid status"})
            n = batch_status(str(b.get("id", "")), b["status"], actor, ip)
            return self.out(200 if n else 404, {"ok": bool(n), "changed": n})
        if p == "/api/batch/ticket":
            idx = None
            if not b.get("all"):
                try: idx = int(b.get("index"))
                except (TypeError, ValueError): return self.out(400, {"error": "bad request"})
            made, err = create_tickets(str(b.get("id", "")), idx, b.get("rule"), actor, ip)
            if err: return self.out(409, {"error": err, "created": made})
            return self.out(200, {"ok": True, "created": made})
        if p == "/api/bulk":
            ids = set(b.get("ids") or [])
            if not ids or b.get("status") not in STATUSES: return self.out(400, {"error": "need ids and a valid status"})
            return self.out(200, {"ok": True, "changed": set_status(ids, b["status"], actor, ip)})
        if p == "/api/meta":
            tid = b.get("id")
            if tid not in {t["id"] for t in build()}: return self.out(404, {"error": "unknown ticket"})
            asg = str(b.get("assignee", "")).strip()[:60]; notes = str(b.get("notes", "")).strip()[:4000]
            ev = []; now = now_iso()
            with LOCK:
                meta = load_meta(); m = meta.setdefault(tid, {})
                if m.get("assignee", "") != asg: ev.append(("assign", "%s -> %s" % (m.get("assignee") or "unassigned", asg or "unassigned")))
                if m.get("notes", "") != notes: ev.append(("note", "notes edited"))
                m["assignee"], m["notes"] = asg, notes
                for a, d in ev: m.setdefault("history", []).append({"ts": now, "actor": actor, "what": ("Assigned: " if a == "assign" else "Note: ") + d})
                m["history"] = m.get("history", [])[-100:]
                save_meta(meta)
            for a, d in ev: audit(actor, ip, a, tid, d)
            return self.out(200, {"ok": True})
        if p == "/api/audit/clear":
            real = delete_password()
            if not real: return self.out(403, {"error": "Cleanup is disabled: create " + PASS_FILE})
            if not hmac.compare_digest(str(b.get("password", "")), real):
                audit(actor, ip, "audit_cleanup_denied", "audit log", "wrong password")
                return self.out(403, {"error": "Wrong password."})
            mode = "all" if b.get("mode") == "all" else "older"
            try: days = max(1, min(int(b.get("days", 30)), 3650))
            except (TypeError, ValueError): days = 30
            n, bak = clear_audit(mode, days)
            audit(actor, ip, "audit_cleanup", "audit log", "removed %d entries (%s)%s" % (n, "all" if mode == "all" else "older than %d days" % days, ", backup: " + bak if bak else ""))
            return self.out(200, {"ok": True, "removed": n})
        if p == "/api/delete":
            real = delete_password()
            ids = set(b.get("ids") or ([b["id"]] if b.get("id") else []))
            if not real: return self.out(403, {"error": "Delete is disabled: create " + PASS_FILE})
            if not ids: return self.out(400, {"error": "nothing selected"})
            if not hmac.compare_digest(str(b.get("password", "")), real):
                audit(actor, ip, "delete_denied", ", ".join(sorted(ids))[:200], "wrong password")
                return self.out(403, {"error": "Wrong password."})
            if b.get("with_children"):
                data = build(); ids |= {c for t in data if t["id"] in ids for c in t["children"]}
            rows = read_rows(); shutil.copy2(TICKET_LOG, TICKET_LOG + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
            keep = [r for r in rows if r.get("Ticket_ID") not in ids]; write_rows(keep)
            with LOCK:
                meta = load_meta()
                for i in ids: meta.pop(i, None)
                save_meta(meta)
            for i in sorted(ids): audit(actor, ip, "delete", i, "with linked tickets" if b.get("with_children") else "")
            return self.out(200, {"ok": True, "removed": len(rows) - len(keep)})
        self.out(404, {"error": "not found"})

    def log_message(self, *a): pass

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AWB | Wazuh SIEM</title><link id="fav" rel="icon">
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
/* ===== COLORS: edit these two blocks to restyle everything. Status colors: STATUS_COLORS in the Python part ===== */
:root{--bg:#f4f5f9;--card:#fff;--tx:#1d2030;--mut:#6b7186;--bd:#e4e6ee;--pri:#4f3bd9;--pri2:#ece9fc;--side:#1d1a4a;--sidetx:#c9c6ee;
--crit:#b42318;--critbg:#fde3e1;--high:#b45309;--highbg:#fbe9cf;--med:#8a6400;--medbg:#fbf3d0;--low:#2f6b3a;--lowbg:#e3f0df;--live:#1e9e56}
[data-theme=dark]{--bg:#12121b;--card:#1b1c28;--tx:#e9eaf3;--mut:#9a9eb3;--bd:#2c2e3f;--pri:#8b7cf6;--pri2:#2a2750;--side:#0c0c16;--sidetx:#a7a9c4;
--crit:#ff8a80;--critbg:#4a1f1d;--high:#ffb454;--highbg:#4a3414;--med:#f0d062;--medbg:#44390f;--low:#7fd18b;--lowbg:#1c3a22;--live:#4cd98a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.6 Inter,"Segoe UI",system-ui,sans-serif;letter-spacing:.005em;-webkit-font-smoothing:antialiased}
svg.i{stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
aside{position:fixed;inset:0 auto 0 0;width:68px;display:flex;flex-direction:column;background:var(--side);transition:width .2s ease;overflow:hidden;z-index:5;padding:14px 0}
aside:hover,aside.pin{width:224px}
.logo{display:flex;align-items:center;height:50px;margin-bottom:16px;color:#fff}.logo svg{flex:0 0 68px;width:68px;height:28px;fill:currentColor}.logo b{font-size:16px;white-space:nowrap}
.nav{all:unset;display:flex;align-items:center;height:48px;width:100%;color:var(--sidetx);cursor:pointer;white-space:nowrap}
.nav svg{flex:0 0 68px;width:68px;height:22px}.nav:hover{background:rgba(255,255,255,.07)}.nav.on{background:rgba(255,255,255,.13);color:#fff}
.lb{opacity:0;transition:opacity .15s}aside:hover .lb,aside.pin .lb{opacity:1}.sp{flex:1}#pinb.on{color:#fff}
main{margin-left:68px;padding:0 32px 48px}
header{display:flex;align-items:center;justify-content:space-between;padding:18px 0;border-bottom:1px solid var(--bd);position:sticky;top:0;background:var(--bg);z-index:4}
header b{font-size:17px;font-weight:700}header .sub{color:var(--mut);margin-left:12px}
.live{display:flex;align-items:center;gap:9px;color:var(--mut);font-size:13.5px}.dot{width:9px;height:9px;border-radius:50%;background:var(--live);animation:pulse 1.4s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 var(--live)}70%{box-shadow:0 0 0 8px transparent}100%{box-shadow:0 0 0 0 transparent}}
@media(prefers-reduced-motion:reduce){.dot{animation:none}aside{transition:none}.drawer{transition:none}}
.ib{all:unset;cursor:pointer;width:38px;height:38px;display:grid;place-items:center;border:1px solid var(--bd);border-radius:10px;background:var(--card);color:var(--tx)}.ib svg{width:20px;height:20px}
.ib.txt{width:auto;padding:0 14px;font-size:13.5px;height:34px}.ib.txt:hover{border-color:var(--crit);color:var(--crit)}
.ib.txt.nm{height:38px}.ib.txt.nm:hover{border-color:var(--pri);color:var(--pri)}
h2{margin:28px 0 4px;font-size:24px;font-weight:700;letter-spacing:-.01em}p.d{margin:0 0 20px;color:var(--mut)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:16px;margin:18px 0}
.stat{all:unset;cursor:pointer;background:var(--card);border:2px solid var(--bd);border-radius:14px;padding:18px 20px}.stat.on{border-color:var(--pri);background:var(--pri2)}
.stat small{color:var(--mut);display:block;font-size:13.5px}.stat b{font-size:30px;font-weight:700}
.bar{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:14px 0}
input,select,textarea{font:inherit;color:var(--tx);background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:9px 12px}
textarea{resize:vertical}
.btn{all:unset;cursor:pointer;background:var(--pri);color:#fff;border-radius:10px;padding:10px 16px;font-weight:600}.btn.ghost{background:var(--card);color:var(--tx);border:1px solid var(--bd);padding:8px 14px}.btn.red{background:var(--crit);color:#fff}
.btn[disabled]{opacity:.4;cursor:default}
.tabs{display:flex;gap:28px;border-bottom:1px solid var(--bd);margin:10px 0 18px}.tabs button{all:unset;cursor:pointer;padding:10px 2px;color:var(--mut)}.tabs button.on{color:var(--pri);border-bottom:2px solid var(--pri);font-weight:600}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;overflow-x:auto}
table{width:100%;border-collapse:collapse}th{text-align:left;color:var(--mut);font-weight:600;font-size:13px;padding:14px 18px;border-bottom:1px solid var(--bd);white-space:nowrap}
td{padding:16px 18px;border-bottom:1px solid var(--bd);vertical-align:middle}tr:last-child td{border-bottom:0}tr.kid td{background:var(--bg)}tr.kid td:nth-child(2){padding-left:40px}
td.c1,th.c1{width:44px;padding-right:0}
.chk{width:18px;height:18px;accent-color:var(--pri);cursor:pointer;padding:0}
tr[data-row]{cursor:pointer}tr[data-row]:hover td{background:var(--pri2)}
tr.over td{background:rgba(220,60,50,.07)}tr.over td:first-child{box-shadow:inset 3px 0 0 var(--crit)}
.nw{white-space:nowrap}.sm{min-width:240px;max-width:360px}.mu{color:var(--mut);font-size:13px}.id{font-weight:600;font-variant-numeric:tabular-nums}
.pill{display:inline-block;border-radius:99px;padding:3px 12px;font-weight:600;font-size:13px}
.Critical{background:var(--critbg);color:var(--crit)}.High{background:var(--highbg);color:var(--high)}.Medium{background:var(--medbg);color:var(--med)}.Low{background:var(--lowbg);color:var(--low)}
.tag{background:var(--pri2);color:var(--pri);border-radius:6px;padding:2px 8px;font-size:12px;margin-left:8px;font-weight:600}
.late{background:var(--critbg);color:var(--crit);border-radius:6px;padding:2px 8px;font-size:12px;margin-left:8px;font-weight:600}
.arrow{all:unset;cursor:pointer;display:inline-block;width:22px;transition:transform .15s}.arrow.open{transform:rotate(90deg)}
.dd{position:relative;display:inline-block}.dd summary{list-style:none;cursor:pointer}.dd summary::-webkit-details-marker{display:none}
.menu{position:absolute;right:0;top:110%;background:var(--card);border:1px solid var(--bd);border-radius:10px;min-width:130px;box-shadow:0 8px 24px rgba(0,0,0,.2);z-index:6;overflow:hidden}
.menu a{display:block;padding:11px 16px;color:var(--tx);text-decoration:none}.menu a:hover{background:var(--pri2)}
select.st{border-radius:99px;padding:5px 12px;font-size:13.5px;font-weight:600;border:1px solid transparent;cursor:pointer}
/*STATUS_CSS*/
.bulk{display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:var(--pri2);border:1px solid var(--pri);border-radius:12px;padding:10px 14px;margin:0 0 14px}
.pager{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-top:14px}
.mask{position:fixed;inset:0;background:rgba(0,0,0,.5);display:none;align-items:center;justify-content:center;z-index:9}.mask.on{display:flex}
.modal{background:var(--card);border-radius:14px;padding:26px;width:min(440px,92vw)}.modal h3{margin:0 0 8px;font-size:19px}.err{color:var(--crit);min-height:22px;margin:6px 0}
.empty{padding:40px;text-align:center;color:var(--mut)}
.dmask{position:fixed;inset:0;background:rgba(0,0,0,.35);display:none;z-index:7}.dmask.on{display:block}
.drawer{position:fixed;top:0;right:0;bottom:0;width:min(540px,100vw);background:var(--card);border-left:1px solid var(--bd);transform:translateX(102%);transition:transform .2s ease;z-index:8;overflow-y:auto;padding:22px 24px 40px;box-shadow:-12px 0 32px rgba(0,0,0,.18)}.drawer.on{transform:none}
.dh{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px}.dh b{font-size:19px}
.kv{display:flex;justify-content:space-between;gap:16px;padding:9px 0;border-bottom:1px solid var(--bd)}.kv span{color:var(--mut);flex:0 0 auto}.kv b{font-weight:500;text-align:right;word-break:break-word}
.h3{margin:24px 0 8px;font-size:12.5px;color:var(--mut);text-transform:uppercase;letter-spacing:.07em;font-weight:600}
.tl{list-style:none;margin:0;padding:0 0 0 18px;border-left:2px solid var(--bd)}.tl li{margin:0 0 14px;position:relative}.tl li:before{content:"";position:absolute;left:-25px;top:7px;width:10px;height:10px;border-radius:50%;background:var(--pri)}
.raw{background:var(--bg);border:1px solid var(--bd);border-radius:10px;padding:12px;font:12px/1.5 ui-monospace,Consolas,monospace;overflow:auto;max-height:320px;white-space:pre-wrap;word-break:break-word;margin:0}
.linkb{all:unset;cursor:pointer;display:block;padding:7px 0;color:var(--pri)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:16px;margin:0 0 16px}
.kpi{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:18px 20px}.kpi small{color:var(--mut);display:block;font-size:13.5px}.kpi b{font-size:28px;font-weight:700}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px}
.panel{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:18px 20px}.panel h3{margin:0 0 14px;font-size:15px}.panel.wide{grid-column:1/-1}
.dwrap{display:flex;gap:6px;align-items:flex-end}.dcol{flex:1;min-width:0;text-align:center}.dstack{height:170px;display:flex;flex-direction:column-reverse}.dstack i{display:block;min-height:3px}.dl{font-size:11px;color:var(--mut)}
.hb{display:grid;grid-template-columns:minmax(90px,38%) 1fr 36px;gap:10px;align-items:center;margin:9px 0;font-size:13.5px}.hl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ht{background:var(--bg);border-radius:99px;height:10px;overflow:hidden}.ht i{display:block;height:100%;background:var(--pri);border-radius:99px}.hb b{text-align:right}
.Criticals,.ht i.Criticals{background:var(--crit)}.Highs,.ht i.Highs{background:var(--high)}.Mediums,.ht i.Mediums{background:var(--med)}.Lows,.ht i.Lows{background:var(--low)}
@media(max-width:760px){
 aside{inset:auto 0 0 0;width:100%;height:60px;flex-direction:row;padding:0;border-top:1px solid rgba(255,255,255,.1)}
 aside:hover,aside.pin{width:100%}
 .logo,.sp,#pinb,.lb{display:none}
.nav{flex:1;height:60px;justify-content:center;width:auto}.nav svg{flex:0 0 24px;width:24px}
 main{margin-left:0;padding:0 14px 84px}
 header .sub,#clock{display:none}
 .stats,.kpis{grid-template-columns:repeat(2,1fr)}
 h2{font-size:21px}
 .bar input#q{min-width:0!important;width:100%}
 .grid2{grid-template-columns:1fr}
 .hb{grid-template-columns:minmax(70px,34%) 1fr 30px}
}
.rng .menu{left:0;right:auto;min-width:260px;padding:8px}
.rng .pre{all:unset;display:block;cursor:pointer;padding:9px 12px;border-radius:8px}.rng .pre:hover{background:var(--pri2)}
.rng .rc{border-top:1px solid var(--bd);margin-top:6px;padding:12px 6px 4px;display:grid;gap:10px}.rng .rc label{display:grid;gap:4px}
.rng summary.act{border-color:var(--pri);color:var(--pri)}
.logo{justify-content:center}.logo svg{flex:0 0 auto;width:38px;height:30px}
#pinb{justify-content:center}#pinb svg{flex:0 0 auto;width:22px}
.exp{all:unset;cursor:pointer;display:inline-flex;align-items:center;gap:6px;margin-top:7px;padding:5px 13px 5px 8px;border-radius:99px;background:var(--pri2);color:var(--pri);border:1px solid var(--pri);font-size:13px;font-weight:600;line-height:1.3}
.exp svg{width:15px;height:15px;transition:transform .15s}.exp.open svg{transform:rotate(90deg)}.exp:hover{background:var(--pri);color:#fff}
tr.bt.on td{background:var(--pri2)}tr.bt.on td:first-child{box-shadow:inset 4px 0 0 var(--pri)}
tr.bh td{padding:10px 18px 10px 40px;background:var(--pri2);border-bottom:1px solid var(--bd);cursor:default}
tr.bh td b{color:var(--pri);margin-right:12px}tr.bh td span{color:var(--mut);font-size:13px}
tr.kid td{background:var(--bg);font-size:14px}tr.kid td:first-child{box-shadow:inset 4px 0 0 var(--pri)}
tr.kid td:nth-child(2){padding-left:28px}.br{color:var(--pri);font-weight:700;font-size:18px;margin-right:8px;vertical-align:top;line-height:1.3}
tr.kid.last td{border-bottom:2px solid var(--pri)}
:root{color-scheme:light}[data-theme=dark]{color-scheme:dark}
html{scrollbar-color:var(--bd) var(--bg)}
.card{scrollbar-width:thin;scrollbar-color:var(--bd) transparent}
.card::-webkit-scrollbar{height:10px;width:10px}.card::-webkit-scrollbar-track{background:transparent}
.card::-webkit-scrollbar-thumb{background:var(--bd);border-radius:99px;border:2px solid var(--card)}.card::-webkit-scrollbar-thumb:hover{background:var(--mut)}
.acts{display:inline-flex;gap:8px;margin-left:16px;vertical-align:middle}tr.bh .btn{padding:5px 12px;font-size:13px;margin:0;color:var(--tx)}
.tid,.ag{white-space:nowrap}.tag,.late{display:inline-block;white-space:nowrap;margin:2px 0 2px 8px}
table.tk td:nth-child(3),table.tk td:nth-child(8){white-space:normal}
table.tk td:nth-child(8){max-width:210px}
@media(max-width:1700px){table.tk th,table.tk td{padding-left:12px;padding-right:12px}table.tk .sm{min-width:200px}}
@media(max-width:1560px){table.tk th:nth-child(9),table.tk td:nth-child(9){display:none}}
@media(max-width:1440px){table.tk th:nth-child(6),table.tk td:nth-child(6){display:none}}
@media(max-width:1370px){table.tk th:nth-child(4),table.tk td:nth-child(4){display:none}}
@media(max-width:1270px){table.tk th:nth-child(10),table.tk td:nth-child(10){display:none}}
@media(max-width:1230px){table.tk th:nth-child(8),table.tk td:nth-child(8){display:none}}
</style></head><body>
<aside id="sb"><div class="logo"><svg id="logo" viewBox="0 0 474 388"></svg></div>
<button class="nav" data-tab="dash"><svg class="i" viewBox="0 0 24 24"><path d="M3 3v18h18M7 15l4-4 3 3 5-6"/></svg><span class="lb">Dashboard</span></button>
<button class="nav on" data-tab="tickets"><svg class="i" viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h10"/></svg><span class="lb">Ticket history</span></button>
<button class="nav" data-tab="reports"><svg class="i" viewBox="0 0 24 24"><path d="M5 20V10M12 20V4M19 20v-7"/></svg><span class="lb">Reports</span></button>
<button class="nav" data-tab="audit"><svg class="i" viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></svg><span class="lb">Audit log</span></button>
<div class="sp"></div>
<button class="nav" id="pinb" title="Pin sidebar"><svg class="i" viewBox="0 0 24 24"><path d="M12 17v5M8 3h8l-1 6 3 3H6l3-3z"/></svg></button></aside>
<main><header><div><b>AWB | WAZUH SIEM</b></div>
<div style="display:flex;gap:12px;align-items:center"><div class="live"><i class="dot"></i>Real-time <span id="clock"></span></div><button class="ib txt nm" id="who" title="Name shown in the audit log. Click to change."></button><button class="ib" id="logout" title="Sign out"><svg class="i" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg></button><button class="ib" id="theme" title="Switch light or dark mode"></button></div></header>
<section id="view"></section></main>
<div class="dmask" id="dmask"></div>
<div class="drawer" id="dr"><div class="dh"><div id="dtitle"></div><button class="ib" id="dx" title="Close"><svg class="i" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div><div id="dbody"></div></div>
<div class="mask" id="amask"><div class="modal"><h3>Clean up audit log</h3><p class="d">Removed entries are saved to a backup file on the server first. The cleanup itself is recorded in the log.</p>
<p><select id="amode" style="width:100%"><option value="30">Older than 30 days</option><option value="90">Older than 90 days</option><option value="7">Older than 7 days</option><option value="all">All entries</option></select></p>
<p><input type="password" id="apw" placeholder="Delete password" style="width:100%"></p><div class="err" id="aerr"></div>
<div style="display:flex;gap:10px;justify-content:flex-end"><button class="btn ghost" id="amc">Cancel</button><button class="btn red" id="amok">Clean up</button></div></div></div>
<div class="mask" id="mask"><div class="modal"><h3>Delete ticket</h3><p id="mtxt" class="d"></p>
<label id="kidsrow" style="display:none"><input type="checkbox" id="kids"> Also delete linked incident tickets</label>
<p><input type="password" id="pw" placeholder="Delete password" style="width:100%"></p><div class="err" id="err"></div>
<div style="display:flex;gap:10px;justify-content:flex-end"><button class="btn ghost" id="mc">Cancel</button><button class="btn red" id="mok">Delete</button></div></div></div>
<script>
const LOGO="M447 351 442 340 332 347ZM440 334 433 323 326 330ZM432 317 428 307 319 313ZM130 371 456 369 451 358 321 369 290 298 162 298ZM269 20 333 119 289 20ZM239 20 304 128 260 20ZM209 20 274 129 230 20ZM179 20 244 129 200 20ZM19 364 74 285 82 287 48 364 103 285 109 285 110 288 77 363 132 285 138 285 105 363 162 284 225 148 311 300 424 301 349 148 224 147 172 20 164 20Z";
const _fetch=window.fetch.bind(window);window.fetch=(u,o)=>_fetch(u,o).then(r=>{if(r.status===401&&location.pathname!=='/login')location.href='/login';return r});
const $=s=>document.querySelector(s),esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
$('#logo').innerHTML='<path d="'+LOGO+'"/>';$('#fav').href="data:image/svg+xml,"+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 474 388"><path fill="#33336b" d="'+LOGO+'"/></svg>');
let S={tab:'tickets',f:'all',rt:'batch',d:[],ST:[],CL:[],SLA:{},open:new Set(),q:'',from:'',to:'',sev:'',raw:'',del:[],
 fd1:'',fd2:'',fs:'',fa:'',fst:'',pg:1,ps:25,sel:new Set(),days:14,aud:[],audRaw:'',cur:null,ap:1,aps:25,audMeta:null};
const TZ={timeZone:'Asia/Manila'};
const when=ts=>{const d=new Date(ts);return isNaN(d)?esc(ts):`<div>${d.toLocaleDateString('en-US',{...TZ,month:'short',day:'numeric',year:'numeric'})}</div><div class="mu">${d.toLocaleTimeString('en-US',{...TZ,hour:'numeric',minute:'2-digit'})}</div>`};
const fdt=ts=>{const d=new Date(ts);return isNaN(d)?esc(ts):d.toLocaleString('en-US',{...TZ,month:'short',day:'numeric',year:'numeric',hour:'numeric',minute:'2-digit',second:'2-digit'})};
const dayKey=ts=>new Date(ts).toLocaleDateString('en-CA',TZ);
const dur=s=>s==null?'-':s<60?s+' s':s<3600?Math.round(s/60)+' min':s<86400?(s/3600).toFixed(1)+' h':(s/86400).toFixed(1)+' d';
const isOpen=t=>!S.CL.includes(t.status),by=id=>S.d.find(t=>t.id===id);
const sevPill=t=>`<span class="pill ${t.sev}">${t.sev}</span>`;
const stSel=t=>`<select class="st" data-v="${esc(t.status)}" data-st="${esc(t.id)}">${S.ST.map(s=>`<option${s===t.status?' selected':''}>${s}</option>`).join('')}</select>`;
const dl=q=>`<details class="dd"><summary class="btn ghost">Download &#9662;</summary><div class="menu"><a href="/api/report?fmt=pdf&${q}">PDF</a><a href="/api/report?fmt=xlsx&${q}">XLSX</a></div></details>`;
const showWho=()=>{$('#who').textContent=localStorage.getItem('awb-actor')||'Set your name'};
const actor=()=>{let n=localStorage.getItem('awb-actor');if(!n){n=(prompt('Your name, for the audit trail:')||'').trim().slice(0,40);if(n){localStorage.setItem('awb-actor',n);showWho()}}return n||'unknown'};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-AWB':'1'},body:JSON.stringify({...b,actor:actor()})});

function flist(){
 const all=S.d;
 const list=S.f==='batch'?all.filter(t=>t.kind==='batch'):S.f==='incident'?all.filter(t=>t.kind==='incident'):S.f==='open'?all.filter(isOpen):S.f==='overdue'?all.filter(t=>t.overdue):all.filter(t=>t.kind==='batch'||!t.batch||!by(t.batch));
 const q=S.q.toLowerCase();
 return list.filter(t=>(!q||[t.id,t.rule,t.desc,t.agent,t.ip,t.sev,t.assignee].join(' ').toLowerCase().includes(q))&&(!S.fd1||dayKey(t.ts)>=S.fd1)&&(!S.fd2||dayKey(t.ts)<=S.fd2)&&(!S.fs||t.sev===S.fs)&&(!S.fa||t.agent===S.fa)&&(!S.fst||t.status===S.fst))}
function pageList(){const l=flist(),pages=Math.max(1,Math.ceil(l.length/S.ps));if(S.pg>pages)S.pg=pages;return l.slice((S.pg-1)*S.ps,S.pg*S.ps)}

const fk=k=>new Date(k+'T00:00:00Z').toLocaleDateString('en-US',{timeZone:'UTC',month:'short',day:'numeric'});
const fky=k=>new Date(k+'T00:00:00Z').toLocaleDateString('en-US',{timeZone:'UTC',month:'short',day:'numeric',year:'numeric'});
const rngLabel=(a,b)=>!S[a]&&!S[b]?'Any date':S[a]&&S[b]?(S[a]===S[b]?fky(S[a]):fk(S[a])+' - '+fky(S[b])):S[a]?'From '+fky(S[a]):'Until '+fky(S[b]);
function applyRng(k,a,b){const n=dayKey(Date.now());
 if(k==='all'){S[a]=S[b]=''}else if(k==='today'){S[a]=S[b]=n}else if(k==='yest'){S[a]=S[b]=dayKey(Date.now()-864e5)}else if(k==='month'){S[a]=n.slice(0,8)+'01';S[b]=n}else{S[a]=dayKey(Date.now()-(+k-1)*864e5);S[b]=n}
 S.pg=1;render()}
function rangePicker(a,b){const on=!!(S[a]||S[b]);
 return `<details class="dd rng"><summary class="btn ghost${on?' act':''}"><svg class="i" viewBox="0 0 24 24" style="width:16px;height:16px;vertical-align:-3px;margin-right:6px"><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/></svg>${rngLabel(a,b)} &#9662;</summary><div class="menu" data-ra="${a}" data-rb="${b}">
 ${[['today','Today'],['yest','Yesterday'],['7','Last 7 days'],['30','Last 30 days'],['month','This month'],['all','Any date']].map(([k,l])=>`<button class="pre" data-rng="${k}">${l}</button>`).join('')}
 <div class="rc"><label class="mu">From<input type="date" id="rng1" value="${S[a]}"></label><label class="mu">To<input type="date" id="rng2" value="${S[b]}"></label><button class="btn" data-rapply="1">Apply</button></div></div></details>`}
const agentList=a=>{const p=String(a||'').split(', ').filter(Boolean);return p.length?p.map((x,i)=>'<span class="ag">'+esc(x)+(i<p.length-1?',':'')+'</span>').join(' '):'-'};
function ticketRow(t,kid,last){const b=t.kind==='batch',na=(t.alerts||[]).length,n=na||t.children.length,unit=na?'alert':'ticket',op=b&&S.open.has(t.id)&&S.f!=='open';
 const chip=b?(n?`<button class="exp${op?' open':''}" data-tog="${esc(t.id)}" title="${op?'Hide':'Show'} what is inside this batch"><svg class="i" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg>${op?'Hide '+unit+'s':n+' '+unit+(n===1?'':'s')}</button>`:'<div class="mu" style="margin-top:6px">Nothing linked</div>'):'';
 const cls=[kid?'kid':'',last?'last':'',b?'bt':'',op?'on':'',t.overdue?'over':''].filter(Boolean).join(' ');
 return `<tr data-row="${esc(t.id)}" class="${cls}"><td class="c1">${kid?'':`<input type="checkbox" class="chk" data-sel="${esc(t.id)}"${S.sel.has(t.id)?' checked':''}>`}</td>
 <td class="nw">${kid?'<span class="br">&#8627;</span>':''}<span style="display:inline-block;vertical-align:top">${when(t.ts)}</span></td>
 <td class="nw id"><div><span class="tid">${esc(t.id)}</span>${b?'<span class="tag">Batch</span>':''}${t.overdue?'<span class="late">Overdue</span>':''}${t.has_note?' <span class="mu" title="Has notes">&#9998;</span>':''}</div>${chip}</td>
 <td>${esc(t.rule)||'-'}</td><td class="sm">${esc(t.desc)||'-'}</td><td>${b?n:'1'}</td>
 <td>${sevPill(t)}</td><td>${agentList(t.agent)}</td><td class="nw">${esc(t.ip)||'-'}</td><td class="nw">${esc(t.assignee)||'<span class="mu">Unassigned</span>'}</td><td>${stSel(t)}</td><td><button class="ib txt" data-del="${esc(t.id)}">Delete</button></td></tr>`}
function alertRow(a,last,bid,i){return `<tr class="kid al${last?' last':''}"><td class="c1"></td><td class="nw"><span class="br">&#8627;</span><span style="display:inline-block;vertical-align:top">${when(a.ts)}</span></td><td class="nw mu">Alert only</td><td>${esc(a.rule)||'-'}</td><td class="sm">${esc(a.desc)||'-'}</td><td>1</td><td>${sevPill(a)}</td><td>${agentList(a.agent)}</td><td class="nw">${esc(a.ip)||'-'}</td><td class="nw mu">-</td><td class="nw"><button class="ib txt" data-mk="${esc(bid)}" data-mi="${i}" data-mr="${esc(a.rule)}">Create ticket</button></td><td></td></tr>`}
function batchRows(t){const al=t.alerts||[],inAl=new Set(al.map(a=>a.ticket).filter(Boolean)),items=[];
 al.forEach((a,i)=>{const k=a.ticket&&by(a.ticket);items.push(k?{k}:{a,i})});
 t.children.map(by).filter(Boolean).filter(k=>!inAl.has(k.id)).forEach(k=>items.push({k}));
 const n=items.length,wt=items.filter(x=>x.k).length,noT=al.length-al.filter(a=>a.ticket&&by(a.ticket)).length,word=al.length?'alert':'ticket',id=esc(t.id);
 const acts=`<span class="acts"><button class="btn ghost" data-bs="Acknowledged" data-bid="${id}">Acknowledge all</button><button class="btn ghost" data-bs="Resolved" data-bid="${id}">Resolve all</button>${noT?`<button class="btn ghost" data-bmk="${id}" data-bn="${noT}">Create ${noT} ticket${noT===1?'':'s'}</button>`:''}</span>`;
 let h=`<tr class="bh"><td colspan="12"><b>${n} ${word}${n===1?'':'s'} inside batch ${id}</b><span>${al.length?wt+' of '+al.length+' have an individual ticket.':'Click a ticket to see its details.'}</span>${acts}</td></tr>`;
 items.forEach((x,i)=>{h+=x.k?ticketRow(x.k,true,i===n-1):alertRow(x.a,i===n-1,t.id,x.i)});return h}
async function bact(url,body,ask){if(ask&&!confirm(ask))return;const r=await post(url,body),j=await r.json().catch(()=>({}));if(!r.ok){alert(j.error||'That did not work.');return}await load(true)}

function tickets(){
 const all=S.d,batches=all.filter(t=>t.kind==='batch'),inc=all.filter(t=>t.kind==='incident'),over=all.filter(t=>t.overdue);
 const card=(k,l,n)=>`<button class="stat${S.f===k?' on':''}" data-f="${k}"><small>${l}</small><b>${n}</b></button>`;
 const list=flist(),pages=Math.max(1,Math.ceil(list.length/S.ps));if(S.pg>pages)S.pg=pages;
 const from=(S.pg-1)*S.ps,page=list.slice(from,from+S.ps);
 let rows='';page.forEach(t=>{rows+=ticketRow(t,false);if(t.kind==='batch'&&S.open.has(t.id)&&S.f!=='open')rows+=batchRows(t)});
 const agents=[...new Set(all.map(t=>t.agent).filter(Boolean))].sort();
 const opt=(arr,v)=>arr.map(x=>`<option${x===v?' selected':''}>${esc(x)}</option>`).join('');
 const allOn=page.length&&page.every(t=>S.sel.has(t.id));
 const bulk=S.sel.size?`<div class="bulk"><b>${S.sel.size} selected</b><select id="bst">${S.ST.map(s=>`<option>${s}</option>`).join('')}</select><button class="btn" data-bapply="1">Apply status</button><button class="btn red" data-bdel="1">Delete</button><button class="btn ghost" data-bclr="1">Clear selection</button></div>`:'';
 return `<h2>Ticket history</h2><p class="d">Every alert and batch report sent from Wazuh. Click a row for details.</p>
 <div class="stats">${card('all','Total tickets',all.length)}${card('batch','Batch reports',batches.length)}${card('incident','Individual incidents',inc.length)}${card('open','Open',all.filter(isOpen).length)}${card('overdue','Overdue',over.length)}</div>
 <div class="bar"><input id="q" placeholder="Search ticket, rule, agent, IP or assignee" value="${esc(S.q)}" style="min-width:280px">
 ${rangePicker('fd1','fd2')}
 <select data-k="fs"><option value="">Any severity</option>${opt(['Critical','High'],S.fs)}</select>
 <select data-k="fa"><option value="">Any agent</option>${opt(agents,S.fa)}</select>
 <select data-k="fst"><option value="">Any status</option>${opt(S.ST,S.fst)}</select>
 <button class="btn ghost" data-clr="1">Clear filters</button></div>${bulk}
<div class="card"><table class="tk"><tr><th class="c1"><input type="checkbox" class="chk" data-all="1"${allOn?' checked':''} title="Select this page"></th><th>Date (UTC+8)</th><th>Ticket</th><th>Rule</th><th>Summary</th><th>Alerts</th><th>Severity</th><th>Agent</th><th>Source IP</th><th>Assignee</th><th>Status</th><th></th></tr>${rows}</table>${rows?'':'<div class="empty">No tickets match this view.</div>'}</div>
 <div class="pager"><span class="mu">Showing ${list.length?from+1:0}-${Math.min(from+S.ps,list.length)} of ${list.length}</span>
 <span style="display:flex;gap:10px;align-items:center"><button class="btn ghost" data-pg="-1"${S.pg<=1?' disabled':''}>Previous</button><span class="mu">Page ${S.pg} of ${pages}</span><button class="btn ghost" data-pg="1"${S.pg>=pages?' disabled':''}>Next</button>
 <select data-k="ps">${[10,25,50,100].map(n=>`<option value="${n}"${n===S.ps?' selected':''}>${n} per page</option>`).join('')}</select></span></div>`}

function dash(){
 const n=S.days,keys=[];for(let i=n-1;i>=0;i--)keys.push(dayKey(Date.now()-i*864e5));
 const inc=S.d.filter(t=>t.kind==='incident'&&keys.includes(dayKey(t.ts)));
 const SV=['Critical','High'];
 const per=keys.map(k=>{const o={k,n:0};SV.forEach(s=>o[s]=0);inc.forEach(t=>{if(dayKey(t.ts)===k){o[t.sev]++;o.n++}});return o});
 const mx=Math.max(1,...per.map(o=>o.n));
 const cols=per.map(o=>`<div class="dcol" title="${o.k}: ${o.n} alert(s)"><div class="dstack">${SV.slice().reverse().map(s=>o[s]?`<i class="${s}s" style="height:${o[s]/mx*100}%"></i>`:'').join('')}</div><span class="dl">${n>14?o.k.slice(8):o.k.slice(5)}</span></div>`).join('');
 const top=(f,k)=>{const m={};inc.forEach(t=>{const v=f(t);if(v)m[v]=(m[v]||0)+1});return Object.entries(m).sort((a,b)=>b[1]-a[1]).slice(0,k||5)};
 const hb=arr=>{const m=Math.max(1,...arr.map(a=>a[1]));return arr.length?arr.map(([l,c,cls])=>`<div class="hb"><span class="hl" title="${esc(l)}">${esc(l)}</span><div class="ht"><i class="${cls||''}" style="width:${c/m*100}%"></i></div><b>${c}</b></div>`).join(''):'<div class="empty">No alerts in this range.</div>'};
 const tt=inc.map(t=>t.tta).filter(x=>x!=null);const avg=tt.length?dur(Math.round(tt.reduce((a,b)=>a+b,0)/tt.length)):'-';
 const sevRows=SV.map(s=>[s,inc.filter(t=>t.sev===s).length,s+'s']);
 return `<h2>Dashboard</h2><p class="d">Alerts from individual incident tickets. Days use UTC+8.</p>
 <div class="tabs">${[7,14,30].map(d=>`<button data-days="${d}" class="${S.days===d?'on':''}">Last ${d} days</button>`).join('')}</div>
 <div class="kpis"><div class="kpi"><small>Alerts in range</small><b>${inc.length}</b></div><div class="kpi"><small>Critical</small><b>${sevRows[0][1]}</b></div><div class="kpi"><small>Overdue now</small><b>${S.d.filter(t=>t.overdue).length}</b></div><div class="kpi"><small>Avg time to acknowledge</small><b>${avg}</b></div></div>
 <div class="grid2"><div class="panel wide"><h3>Alerts per day</h3><div class="dwrap">${cols}</div></div>
 <div class="panel"><h3>By severity</h3>${hb(sevRows)}</div>
 <div class="panel"><h3>Top rules</h3>${hb(top(t=>t.rule?t.rule+' - '+t.desc:''))}</div>
 <div class="panel"><h3>Top source IPs</h3>${hb(top(t=>t.ip))}</div>
 <div class="panel"><h3>Top agents</h3>${hb(top(t=>t.agent))}</div></div>`}
function reports(){
 const tabs=[['batch','Batch reports'],['incident','Individual reports'],['custom','Custom reports']];
 let list=S.d.filter(t=>S.rt==='batch'?t.kind==='batch':S.rt==='incident'?(t.kind==='incident'&&['Critical','High'].includes(t.sev)):true);
 if(S.rt==='custom')list=list.filter(t=>(!S.from||dayKey(t.ts)>=S.from)&&(!S.to||dayKey(t.ts)<=S.to)&&(!S.sev||t.sev===S.sev));
 const gq=S.rt==='custom'?`kind=custom&from=${S.from}&to=${S.to}&sev=${S.sev}`:`kind=${S.rt}`;
 const filt=S.rt==='custom'?`<div class="bar">${rangePicker('from','to')}<select id="rs"><option value="">Any severity</option>${['Critical','High'].map(s=>`<option${S.sev===s?' selected':''}>${s}</option>`).join('')}</select></div>`:'';
 const rows=list.map(t=>`<tr><td class="nw">${when(t.ts)}</td><td class="nw id">${esc(t.id)}</td><td class="nw">${t.kind==='batch'?'Batch report':'Individual report'}</td><td class="sm">${esc(t.desc)||'-'}</td><td>${sevPill(t)}</td><td>${stSel(t)}</td><td>${dl('id='+encodeURIComponent(t.id))}</td></tr>`).join('');
 return `<div style="display:flex;justify-content:space-between;align-items:flex-end"><div><h2>Reports</h2><p class="d">Generate and download security reports.</p></div>
 <details class="dd"><summary class="btn">Generate report &#9662;</summary><div class="menu"><a href="/api/report?fmt=pdf&${gq}">PDF</a><a href="/api/report?fmt=xlsx&${gq}">XLSX</a></div></details></div>
 <div class="tabs">${tabs.map(([k,l])=>`<button data-rt="${k}" class="${S.rt===k?'on':''}">${l}</button>`).join('')}</div>${filt}
 <div class="card"><table><tr><th>Date generated (UTC+8)</th><th>Ticket</th><th>Type</th><th>Summary</th><th>Severity</th><th>Status</th><th>Download</th></tr>${rows}</table>${rows?'':'<div class="empty">No reports in this view yet.</div>'}</div>`}

function audit(){const M=S.audMeta||{total:0,page:1,pages:1,size:S.aps,bytes:0};
 const rows=S.aud.map(a=>`<tr><td class="nw">${when(a.ts)}</td><td class="nw">${esc(a.actor)}</td><td class="nw">${esc(a.ip)}</td><td class="nw"><span class="tag" style="margin:0">${esc(a.action)}</span></td><td class="nw id">${esc(a.target)}</td><td>${esc(a.detail)}</td></tr>`).join('');
 const sz=M.bytes>=1048576?(M.bytes/1048576).toFixed(1)+' MB':Math.max(1,Math.round(M.bytes/1024))+' KB';
 const from=M.total?(M.page-1)*M.size+1:0,to=Math.min(M.page*M.size,M.total);
 return `<div style="display:flex;justify-content:space-between;align-items:flex-end;gap:12px;flex-wrap:wrap"><div><h2>Audit log</h2><p class="d">Every status change, note, assignment and deletion. The name is what the operator typed. The IP comes from nginx.</p></div><button class="btn red" data-acl="1" style="margin-bottom:20px">Clean up log</button></div>
 <div class="card"><table><tr><th>Time (UTC+8)</th><th>Who</th><th>IP</th><th>Action</th><th>Ticket</th><th>Detail</th></tr>${rows}</table>${rows?'':'<div class="empty">No audit entries yet.</div>'}</div>
 <div class="pager"><span class="mu">Showing ${from}-${to} of ${M.total} entries &middot; log size ${sz}</span><span style="display:flex;gap:10px;align-items:center"><button class="btn ghost" data-ap="-1"${M.page<=1?' disabled':''}>Previous</button><span class="mu">Page ${M.page} of ${M.pages}</span><button class="btn ghost" data-ap="1"${M.page>=M.pages?' disabled':''}>Next</button><select data-ak="aps">${[10,25,50,100].map(n=>`<option value="${n}"${n===S.aps?' selected':''}>${n} per page</option>`).join('')}</select></span></div>`}
async function loadAudit(force){try{const r=await fetch('/api/audit?page='+S.ap+'&size='+S.aps),txt=await r.text();if(!force&&txt===S.audRaw)return;S.audRaw=txt;const j=JSON.parse(txt);S.aud=j.rows||[];S.audMeta=j;S.ap=j.page;if(S.tab==='audit')render()}catch(e){}}

function render(){
 $('#view').innerHTML={tickets,dash,reports,audit}[S.tab]();
 document.querySelectorAll('aside [data-tab]').forEach(b=>b.classList.toggle('on',b.dataset.tab===S.tab))}
async function load(force){try{const r=await fetch('/api/tickets'),txt=await r.text();if(!force&&txt===S.raw)return;
 const busy=document.activeElement&&document.activeElement.matches('select,input,textarea')||document.querySelector('.dd[open]')||$('#mask').classList.contains('on');
 if(!force&&busy)return;S.raw=txt;const j=JSON.parse(txt);S.d=j.tickets;S.ST=j.statuses;S.CL=j.closed;S.SLA=j.sla||{};S.me=j.me||'';$('#logout').title='Sign out'+(S.me?' ('+S.me+')':'');
 S.sel.forEach(i=>{if(!by(i))S.sel.delete(i)});render()}catch(e){}}

async function openDrawer(id){
 S.cur=id;const r=await fetch('/api/ticket?id='+encodeURIComponent(id));if(!r.ok)return;const j=await r.json();if(S.cur!==id)return;
 const t=j.ticket,kv=(k,v)=>`<div class="kv"><span>${k}</span><b>${v}</b></div>`,sla=S.SLA[t.sev];
 $('#dtitle').innerHTML='<b>'+esc(t.id)+'</b> '+sevPill(t)+(t.overdue?'<span class="late">Overdue</span>':'');
 const tl=j.events.map(e=>`<li><b>${esc(e.what)}</b><div class="mu">${fdt(e.ts)}${e.actor?' - '+esc(e.actor):''}</div></li>`).join('');
 const kids=j.children.map(c=>`<button class="linkb" data-open="${esc(c.id)}">${esc(c.id)} - ${esc(c.desc)}</button>`).join('');
 $('#dbody').innerHTML=`<div class="kv"><span>Status</span>${stSel(t)}</div>
 ${kv('Opened',fdt(t.ts))}${kv('Rule',esc(t.rule||'-')+(t.level?' (level '+esc(t.level)+')':''))}${kv('Summary',esc(t.desc)||'-')}${kv('Agent',esc(t.agent)||'-')}${kv('Source IP',esc(t.ip)||'-')}
 ${kv('Acknowledged',t.ack_ts?fdt(t.ack_ts):'Not yet')}${kv('Time to acknowledge',dur(t.tta))}${kv('Target ('+t.sev+')',sla?dur(sla*60):'-')}
 <div class="h3">Assignee and notes</div>
 <input id="as" value="${esc(t.assignee)}" placeholder="Assignee (name)" style="width:100%;margin-bottom:10px"><textarea id="nt" rows="4" placeholder="Notes" style="width:100%">${esc(j.notes)}</textarea>
 <div style="display:flex;gap:12px;align-items:center;margin-top:10px"><button class="btn" data-save="1">Save</button><span class="mu" id="sv"></span></div>
 ${kids?'<div class="h3">Linked tickets</div>'+kids:''}
 <div class="h3">Timeline</div><ol class="tl">${tl||'<li class="mu">No events recorded.</li>'}</ol>
 <div class="h3">Raw log</div>${t.kind==='batch'?'<div class="mu">Batch reports have no single raw log. Open a linked ticket.</div>':`<pre class="raw">${j.raw?esc(j.raw):'Not found in alerts.json (older than the scanned window, rotated, or a test alert).'}</pre>`}`;
 $('#dr').classList.add('on');$('#dmask').classList.add('on')}
function closeDrawer(){S.cur=null;$('#dr').classList.remove('on');$('#dmask').classList.remove('on')}
function openDel(){const n=S.del.length;$('#mtxt').textContent=n===1?'Delete '+S.del[0]+'. A backup copy is saved first.':'Delete '+n+' selected tickets. A backup copy is saved first.';
 $('#kidsrow').style.display=S.del.some(i=>(by(i)||{children:[]}).children.length)?'block':'none';$('#kids').checked=false;$('#pw').value='';$('#err').textContent='';$('#mask').classList.add('on');$('#pw').focus()}

document.addEventListener('click',async e=>{const T=e.target;
 if(!T.closest('.dd'))document.querySelectorAll('.dd[open]').forEach(d=>d.removeAttribute('open'));
 const t=T.closest('[data-tab],[data-f],[data-rt],[data-tog],[data-del],[data-pg],[data-clr],[data-bapply],[data-bdel],[data-bclr],[data-open],[data-days],[data-save],[data-rng],[data-rapply],[data-ap],[data-acl],[data-mk],[data-bs],[data-bmk]');
 if(t){const D=t.dataset;
  if(D.tab){S.tab=D.tab;closeDrawer();render();if(D.tab==='audit')loadAudit()}
  else if(D.f){S.f=D.f;S.pg=1;render()}
  else if(D.rt){S.rt=D.rt;render()}
  else if(D.tog){S.open.has(D.tog)?S.open.delete(D.tog):S.open.add(D.tog);render()}
  else if(D.del){S.del=[D.del];openDel()}
  else if(D.pg){S.pg+=+D.pg;render()}
  else if(D.clr){S.q=S.fd1=S.fd2=S.fs=S.fa=S.fst='';S.pg=1;render()}
  else if(D.bapply){await post('/api/bulk',{ids:[...S.sel],status:$('#bst').value});S.sel.clear();load(true)}
  else if(D.bdel){S.del=[...S.sel];openDel()}
  else if(D.bclr){S.sel.clear();render()}
  else if(D.open){openDrawer(D.open)}
  else if(D.days){S.days=+D.days;render()}
  else if(D.ap){S.ap+=+D.ap;loadAudit(true)}
  else if(D.acl){openClr()}
  else if(D.mk){bact('/api/batch/ticket',{id:D.mk,index:+D.mi,rule:D.mr})}
  else if(D.bmk){bact('/api/batch/ticket',{id:D.bmk,all:true},'Create '+D.bn+' ticket(s) for the alerts in this batch that have none?')}
  else if(D.bs){bact('/api/batch/status',{id:D.bid,status:D.bs},'Set the batch and every ticket inside it to '+D.bs+'?')}
  else if(D.rng){const m=t.closest('.menu');applyRng(D.rng,m.dataset.ra,m.dataset.rb)}
  else if(D.rapply){const m=t.closest('.menu'),a=m.dataset.ra,b=m.dataset.rb;S[a]=$('#rng1').value;S[b]=$('#rng2').value;if(S[a]&&S[b]&&S[a]>S[b]){const x=S[a];S[a]=S[b];S[b]=x}S.pg=1;render()}
  else if(D.save){const id=S.cur;await post('/api/meta',{id,assignee:$('#as').value,notes:$('#nt').value});load(true);await openDrawer(id);$('#sv').textContent='Saved'}
  return}
 const r=T.closest('tr[data-row]');if(r&&!T.closest('select,input,a,button,.dd'))openDrawer(r.dataset.row)});
document.addEventListener('change',async e=>{const t=e.target,D=t.dataset;
 if(D.st){D.v=t.value;await post('/api/status',{id:D.st,status:t.value});await load(true);if(S.cur===D.st)openDrawer(D.st)}
 else if(D.ak){S[D.ak]=+t.value;S.ap=1;loadAudit(true)}
 else if(D.k){S[D.k]=D.k==='ps'?+t.value:t.value;S.pg=1;render()}
 else if(D.sel){t.checked?S.sel.add(D.sel):S.sel.delete(D.sel);render()}
 else if(D.all!==undefined){pageList().forEach(x=>t.checked?S.sel.add(x.id):S.sel.delete(x.id));render()}
 else if(t.id==='rf'){S.from=t.value;render()}else if(t.id==='rtt'){S.to=t.value;render()}else if(t.id==='rs'){S.sev=t.value;render()}});
document.addEventListener('input',e=>{if(e.target.id==='q'){S.q=e.target.value;S.pg=1;const p=e.target.selectionStart;render();const q=$('#q');q.focus();q.setSelectionRange(p,p)}});
document.addEventListener('keydown',e=>{if(e.key==='Escape'){closeDrawer();$('#mask').classList.remove('on');$('#amask').classList.remove('on')}});
$('#dmask').onclick=closeDrawer;$('#dx').onclick=closeDrawer;
$('#mc').onclick=()=>$('#mask').classList.remove('on');
function openClr(){$('#apw').value='';$('#aerr').textContent='';$('#amask').classList.add('on');$('#apw').focus()}
$('#amc').onclick=()=>$('#amask').classList.remove('on');
$('#amok').onclick=async()=>{const v=$('#amode').value,r=await post('/api/audit/clear',{password:$('#apw').value,mode:v==='all'?'all':'older',days:v==='all'?0:+v}),j=await r.json();
 if(!r.ok){$('#aerr').textContent=j.error;return}$('#amask').classList.remove('on');S.ap=1;loadAudit(true)};
$('#mok').onclick=async()=>{const r=await post('/api/delete',{ids:S.del,password:$('#pw').value,with_children:$('#kids').checked});const j=await r.json();
 if(!r.ok){$('#err').textContent=j.error;return}$('#mask').classList.remove('on');S.sel.clear();closeDrawer();load(true)};
$('#pinb').onclick=()=>{$('#sb').classList.toggle('pin');$('#pinb').classList.toggle('on')};
$('#who').onclick=()=>{localStorage.removeItem('awb-actor');actor();showWho()};
$('#logout').onclick=async()=>{try{await fetch('/api/logout',{method:'POST',headers:{'X-AWB':'1'},body:'{}'})}catch(e){}location.href='/login'};
const SUN='<svg class="i" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/></svg>',MOON='<svg class="i" viewBox="0 0 24 24"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg>';
function theme(n){document.documentElement.dataset.theme=n;localStorage.setItem('awb-theme',n);$('#theme').innerHTML=n==='dark'?SUN:MOON}
theme(localStorage.getItem('awb-theme')||'light');$('#theme').onclick=()=>theme(document.documentElement.dataset.theme==='dark'?'light':'dark');
setInterval(()=>{$('#clock').textContent=new Date().toLocaleTimeString('en-US',{...TZ})+' (UTC+8)'},1000);
setInterval(()=>{load(false);if(S.tab==='audit')loadAudit()},5000);showWho();load(true);
</script></body></html>
"""

if __name__ == "__main__":
    if "--set-admin" in sys.argv: set_admin_cli()
    else: ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
