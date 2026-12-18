#!/usr/bin/env python3
"""Find brute-force login attempts in a Linux SSH auth log.

Flags any IP address with at least THRESHOLD failed logins inside WINDOW minutes.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)
ACCEPTED = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)


def parse_time(stamp, year):
    return datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")


def parse_log(lines, year):
    """Return (failed, accepted) lists of (time, ip, user) tuples."""
    failed, accepted = [], []
    for line in lines:
        for pattern, bucket in ((FAILED, failed), (ACCEPTED, accepted)):
            m = pattern.match(line)
            if m:
                bucket.append((parse_time(m["ts"], year), m["ip"], m["user"]))
                break
    return failed, accepted


def find_attackers(failed, threshold, window_minutes):
    """Return IPs whose failures reach the threshold inside a sliding window."""
    window = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for ts, ip, user in failed:
        by_ip[ip].append((ts, user))

    flagged = {}
    for ip, events in by_ip.items():
        events.sort()
        recent = deque()
        peak = 0
        for ts, _ in events:
            recent.append(ts)
            while ts - recent[0] > window:
                recent.popleft()
            peak = max(peak, len(recent))
        if peak >= threshold:
            users = Counter(u for _, u in events)
            flagged[ip] = {
                "failures": len(events),
                "peak_in_window": peak,
                "first_seen": events[0][0].isoformat(),
                "last_seen": events[-1][0].isoformat(),
                "top_users": [u for u, _ in users.most_common(5)],
            }
    return flagged


def main(argv=None):
    parser = argparse.ArgumentParser(description="Detect brute-force SSH logins in an auth log.")
    parser.add_argument("logfile", help="path to auth.log")
    parser.add_argument("-n", "--threshold", type=int, default=5, help="failures needed to flag an IP")
    parser.add_argument("-w", "--window", type=int, default=10, help="window size in minutes")
    parser.add_argument("-y", "--year", type=int, default=datetime.now().year, help="year of the log")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            failed, accepted = parse_log(f, args.year)
    except OSError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    flagged = find_attackers(failed, args.threshold, args.window)
    # A successful login from a flagged IP may mean the attack worked.
    for ts, ip, user in accepted:
        if ip in flagged:
            flagged[ip].setdefault("successful_logins", []).append(
                {"user": user, "time": ts.isoformat()})

    if args.json:
        print(json.dumps(flagged, indent=2))
        return 0

    print(f"Failed logins: {len(failed)}   Successful logins: {len(accepted)}")
    print(f"Rule: {args.threshold}+ failures within {args.window} minutes\n")
    if not flagged:
        print("No suspicious IPs found.")
    for ip, info in sorted(flagged.items(), key=lambda kv: -kv[1]["failures"]):
        print(f"[!] {ip}: {info['failures']} failures (peak {info['peak_in_window']} in window), "
              f"{info['first_seen']} to {info['last_seen']}")
        print(f"    users tried: {', '.join(info['top_users'])}")
        for s in info.get("successful_logins", []):
            print(f"    WARNING: successful login as {s['user']} at {s['time']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
