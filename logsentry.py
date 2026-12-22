import argparse
import csv
import json
import re
from collections import Counter
from datetime import datetime, timedelta

THRESHOLD = 5                  # failures needed to flag an IP
WINDOW = timedelta(minutes=2)  # time window

SIMPLE = re.compile(
    r"^(?P<time>\S+ \S+) user=(?P<user>\S+) ip=(?P<ip>\S+) status=(?P<status>SUCCESS|FAILED)$"
)
LINUX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) \S+ "
    r"sshd\[\d+\]: (?P<result>Failed|Accepted) \w+ for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port \d+"
)

def parse(lines):
    """Simple format: 2026-12-21 09:01:00 user=ada ip=1.2.3.4 status=FAILED"""
    entries, bad = [], 0
    for line in lines:
        m = SIMPLE.match(line.strip())
        if not m:
            bad += 1
            continue
        e = m.groupdict()
        e["time"] = datetime.strptime(e["time"], "%Y-%m-%d %H:%M:%S")
        entries.append(e)
    return entries, bad

def parse_linux(lines, year=None):
    """Linux auth.log (sshd) format. These logs have no year, so we add one."""
    year = year or datetime.now().year
    entries, bad = [], 0
    for line in lines:
        m = LINUX.match(line.strip())
        if not m:
            bad += 1
            continue
        g = m.groupdict()
        try:
            when = datetime.strptime(
                f"{year} {g['month']} {g['day']} {g['clock']}", "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            bad += 1
            continue
        status = "FAILED" if g["result"] == "Failed" else "SUCCESS"
        entries.append({"time": when, "user": g["user"], "ip": g["ip"], "status": status})
    return entries, bad

def find_alerts(entries):
    failures = {}
    for e in sorted(entries, key=lambda e: e["time"]):
        if e["status"] == "FAILED":
            failures.setdefault(e["ip"], []).append((e["time"], e["user"]))

    alerts = []
    for ip, items in failures.items():
        for i in range(len(items) - THRESHOLD + 1):
            if items[i + THRESHOLD - 1][0] - items[i][0] <= WINDOW:
                in_window = [x for x in items[i:] if x[0] - items[i][0] <= WINDOW]
                users = Counter(u for _, u in in_window)
                alerts.append({
                    "time": items[i][0].strftime("%Y-%m-%d %H:%M:%S"),
                    "ip": ip,
                    "user": users.most_common(1)[0][0],
                    "count": len(in_window),
                    "rule": f"{THRESHOLD}+ failed logins in {int(WINDOW.total_seconds())}s",
                })
                break
    return alerts

def detect(entries):
    return [a["ip"] for a in find_alerts(entries)]

def export(alerts):
    fields = ["time", "ip", "user", "count", "rule"]
    with open("alerts.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)
    with open("alerts.json", "w") as f:
        json.dump(alerts, f, indent=2)

def print_table(alerts):
    print(f"\n{'TIME':<20} {'IP':<16} {'USER':<10} {'COUNT':<6} RULE")
    print("-" * 75)
    for a in alerts:
        print(f"{a['time']:<20} {a['ip']:<16} {a['user']:<10} {a['count']:<6} {a['rule']}")

def main():
    ap = argparse.ArgumentParser(description="LogSentry: brute-force login detector")
    ap.add_argument("file", nargs="?", default="sample_auth.log")
    ap.add_argument("--format", choices=["simple", "linux"], default="simple")
    ap.add_argument("--year", type=int, help="year for linux logs (default: this year)")
    args = ap.parse_args()

    try:
        with open(args.file, errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: file '{args.file}' not found.")
        return 1
    except PermissionError:
        print(f"Error: no permission to read '{args.file}'. "
              "For /var/log/auth.log use sudo, or copy a few lines into a test file.")
        return 1

    if not any(line.strip() for line in lines):
        print(f"Error: '{args.file}' is empty.")
        return 1

    if args.format == "linux":
        entries, bad = parse_linux(lines, args.year)
    else:
        entries, bad = parse(lines)

    if not entries:
        print(f"No valid lines found. Is --format {args.format} the right format?")
        return 1

    status = Counter(e["status"] for e in entries)
    print("Total lines:", len(entries) + bad)
    print("Successful logins:", status["SUCCESS"])
    print("Failed logins:", status["FAILED"])
    print("Malformed lines:", bad)

    alerts = find_alerts(entries)
    if alerts:
        print_table(alerts)
        export(alerts)
        print("\nSaved alerts.csv and alerts.json")
    else:
        print("\nNo suspicious activity found.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
