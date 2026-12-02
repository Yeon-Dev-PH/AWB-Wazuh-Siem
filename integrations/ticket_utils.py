#!/usr/bin/env python3
import fcntl
from datetime import datetime

COUNTER_FILE = "/var/log/.awb_ticket_counter"


def get_next_ticket_id(prefix="AWB"):
    year = datetime.now().year
    with open(COUNTER_FILE, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        content = f.read().strip()
        last_num = 0
        if content:
            try:
                last_year_s, last_num_s = content.split(":")
                if int(last_year_s) == year:
                    last_num = int(last_num_s)
            except Exception:
                last_num = 0
        next_num = last_num + 1
        f.seek(0)
        f.truncate()
        f.write(str(year) + ":" + str(next_num))
        fcntl.flock(f, fcntl.LOCK_UN)
    return prefix + "-" + str(year) + "-" + str(next_num).zfill(4)
