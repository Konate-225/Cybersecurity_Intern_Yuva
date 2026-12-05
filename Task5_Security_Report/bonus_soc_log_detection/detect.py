#!/usr/bin/env python3
"""
detect.py -- tiny SOC-style detection engine for the Task 5 lab.

Reads the aggregated syslog file collected by rsyslog on Kali
(/var/log/lab/meta.log) and looks for five patterns of suspicious
activity. Each pattern is a simple, explainable rule, the way a
first detection engine in a real SOC often starts: count events of
one kind, from one source, in a short time window, and alert when
the count crosses a threshold.

Usage: sudo python3 detect.py [path_to_log]
"""
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

LOG_PATH = sys.argv[1] if len(sys.argv) > 1 else "/var/log/lab/meta.log"

# log line looks like:
# 2026-12-05T10:23:01+05:30 meta sshd[1234]: Failed password for msfadmin from 192.168.179.129 port 54321 ssh2
TS_RE = re.compile(r"^(\S+)\s+meta\s+(.*)$")

def parse_ts(ts):
    # accept the rsyslog RFC3339 format, drop fractional seconds / offset quirks if present
    ts = ts.split("+")[0].split("Z")[0]
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None

def load_lines(path):
    events = []
    try:
        with open(path, "r", errors="replace") as f:
            for raw in f:
                raw = raw.rstrip("\n")
                m = TS_RE.match(raw)
                if not m:
                    continue
                ts = parse_ts(m.group(1))
                if ts is None:
                    continue
                events.append((ts, m.group(2), raw))
    except FileNotFoundError:
        print(f"[!] Log file not found: {path}")
        print("    Check that rsyslog is running and the Metasploitable syslog.conf line was added.")
        sys.exit(1)
    return events

def window_groups(hits, seconds):
    """Group a sorted list of (ts, key, raw) into bursts where consecutive
    hits with the same key are no more than `seconds` apart."""
    groups = defaultdict(list)
    for ts, key, raw in hits:
        groups[key].append((ts, raw))
    bursts = []
    for key, items in groups.items():
        items.sort()
        cur = [items[0]]
        for ts, raw in items[1:]:
            if (ts - cur[-1][0]).total_seconds() <= seconds:
                cur.append((ts, raw))
            else:
                bursts.append((key, cur))
                cur = [(ts, raw)]
        bursts.append((key, cur))
    return bursts

def ip_of(msg):
    m = re.search(r"from (\d+\.\d+\.\d+\.\d+)", msg)
    return m.group(1) if m else "unknown"

def main():
    events = load_lines(LOG_PATH)
    if not events:
        print(f"[i] {LOG_PATH} has no parsable lines yet. Generate some traffic first (Section 3 of the guide).")
        return

    alerts = []

    # Rule 1: SSH brute force -- 5+ "Failed password" from the same source IP within 120s
    failed = [(ts, ip_of(msg), raw) for ts, msg, raw in events if "Failed password" in msg]
    for ip, items in window_groups(failed, 120):
        if len(items) >= 5:
            alerts.append({
                "id": f"SSH-BF-{ip}-{items[0][0].strftime('%H%M%S')}",
                "rule": "SSH brute-force attempt",
                "severity": "High",
                "source_ip": ip,
                "count": len(items),
                "first_seen": items[0][0], "last_seen": items[-1][0],
                "sample": items[0][1],
            })

    # Rule 2: successful login shortly after a burst of failures from the same IP
    accepted = [(ts, ip_of(msg), raw) for ts, msg, raw in events if "Accepted" in msg]
    for ts, ip, raw in accepted:
        recent_fail = [f for f in failed if f[1] == ip and 0 <= (ts - f[0]).total_seconds() <= 180]
        if len(recent_fail) >= 3:
            alerts.append({
                "id": f"SSH-SUCCESS-AFTER-BF-{ip}-{ts.strftime('%H%M%S')}",
                "rule": "Successful SSH login shortly after repeated failures (possible successful brute force)",
                "severity": "Critical",
                "source_ip": ip,
                "count": len(recent_fail) + 1,
                "first_seen": recent_fail[0][0], "last_seen": ts,
                "sample": raw,
            })

    # Rule 3: web enumeration -- 10+ "404" responses from the apache tag within 60s
    notfound = [(ts, "web", raw) for ts, msg, raw in events if "apache" in raw and " 404 " in raw]
    for _, items in window_groups(notfound, 60):
        if len(items) >= 10:
            alerts.append({
                "id": f"WEB-ENUM-{items[0][0].strftime('%H%M%S')}",
                "rule": "Web content enumeration (burst of 404 responses)",
                "severity": "Medium",
                "source_ip": "n/a (see access.log for client IP)",
                "count": len(items),
                "first_seen": items[0][0], "last_seen": items[-1][0],
                "sample": items[0][1],
            })

    # Rule 4: port scan -- 10+ LAB-SYN log lines within 30s
    synscan = [(ts, "scan", raw) for ts, msg, raw in events if "LAB-SYN" in msg]
    for _, items in window_groups(synscan, 30):
        if len(items) >= 10:
            alerts.append({
                "id": f"PORTSCAN-{items[0][0].strftime('%H%M%S')}",
                "rule": "TCP SYN port scan",
                "severity": "Medium",
                "source_ip": "see raw SYN log line for SRC=",
                "count": len(items),
                "first_seen": items[0][0], "last_seen": items[-1][0],
                "sample": items[0][1],
            })

    # Rule 5: new local account created
    for ts, msg, raw in events:
        if "useradd" in msg or "new user" in msg.lower():
            alerts.append({
                "id": f"NEWUSER-{ts.strftime('%H%M%S')}",
                "rule": "New local user account created",
                "severity": "High",
                "source_ip": "local (host console / sudo)",
                "count": 1,
                "first_seen": ts, "last_seen": ts,
                "sample": raw,
            })

    if not alerts:
        print(f"[i] Parsed {len(events)} log lines from {LOG_PATH}. 0 alerts triggered.")
        return

    alerts.sort(key=lambda a: a["first_seen"])
    print(f"[i] Parsed {len(events)} log lines from {LOG_PATH}. {len(alerts)} alert(s) triggered:\n")
    for a in alerts:
        print(f"ALERT {a['id']}")
        print(f"  Rule       : {a['rule']}")
        print(f"  Severity   : {a['severity']}")
        print(f"  Source     : {a['source_ip']}")
        print(f"  Count      : {a['count']}")
        print(f"  First seen : {a['first_seen']}")
        print(f"  Last seen  : {a['last_seen']}")
        print(f"  Sample line: {a['sample']}")
        print()

if __name__ == "__main__":
    main()
