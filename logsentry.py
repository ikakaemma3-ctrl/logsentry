import re
from collections import Counter
from datetime import datetime, timedelta

THRESHOLD = 5                  # failures needed to flag an IP
WINDOW = timedelta(minutes=2)  # time window

PATTERN = re.compile(
    r"^(?P<time>\S+ \S+) user=(?P<user>\S+) ip=(?P<ip>\S+) status=(?P<status>SUCCESS|FAILED)$"
)

def parse(lines):
    entries, bad = [], 0
    for line in lines:
        match = PATTERN.match(line.strip())
        if not match:
            bad += 1
            continue
        entry = match.groupdict()
        entry["time"] = datetime.strptime(entry["time"], "%Y-%m-%d %H:%M:%S")
        entries.append(entry)
    return entries, bad

def detect(entries):
    failures = {}
    for e in sorted(entries, key=lambda e: e["time"]):
        if e["status"] == "FAILED":
            failures.setdefault(e["ip"], []).append(e["time"])

    flagged = []
    for ip, times in failures.items():
        for i in range(len(times) - THRESHOLD + 1):
            if times[i + THRESHOLD - 1] - times[i] <= WINDOW:
                flagged.append(ip)
                break
    return flagged

def main():
    with open("sample_auth.log") as f:
        entries, bad = parse(f)

    status = Counter(e["status"] for e in entries)
    print("Total lines:", len(entries) + bad)
    print("Successful logins:", status["SUCCESS"])
    print("Failed logins:", status["FAILED"])
    print("Malformed lines:", bad)

    print("\nTop 5 IPs by failures:")
    fails = Counter(e["ip"] for e in entries if e["status"] == "FAILED")
    for ip, count in fails.most_common(5):
        print(f"  {ip}: {count}")

    print("\nSuspicious IPs:", detect(entries))

if __name__ == "__main__":
    main()
