#!/usr/bin/env python3
import csv
import os
import shutil
from datetime import datetime, timezone, timedelta

TICKET_LOG = "/var/log/wazuh-tickets.csv"
TZ_PH = timezone(timedelta(hours=8))
FIELDSAMES = ["Timestamp", "Event", "Ticket_ID", "Rule_ID", "Level", "Description", "Agent", "Source_IP", "Status", "Batch_ID"]


def read_rows():
    if not os.path.exists(TICKET_LOG):
        return []
    with open(TICKET_LOG, newline="") as f:
        return list(csv.DictReader(f))


def write_rows(rows):
    with open(TICKET_LOG, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDSAMES)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k, "") for k in FIELDSAMES})


def append_row(row):
    new_file = not os.path.exists(TICKET_LOG)
    with open(TICKET_LOG, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDSAMES)
        if new_file:
            writer.writeheader()
        writer.writerow({k: row.get(k, "") for k in FIELDSAMES})


def backup_ticket_log():
    if not os.path.exists(TICKET_LOG):
        return None
    stamp = datetime.now(TZ_PH).strftime("%Y%m%d-%H%M%S")
    backup_path = TICKET_LOG + ".bak-" + stamp
    shutil.copy2(TICKET_LOG, backup_path)
    return backup_path
