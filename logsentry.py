import re

pattern = re.compile(
    r"^(?P<time>\S+ \S+) user=(?P<user>\S+) ip=(?P<ip>\S+) status=(?P<status>SUCCESS|FAILED)$"
)

entries = []
bad = 0

with open("sample_auth.log") as f:
    for line in f:
        match = pattern.match(line.strip())
        if match:
            entries.append(match.groupdict())
        else:
            bad += 1

success = sum(1 for e in entries if e["status"] == "SUCCESS")
failed = sum(1 for e in entries if e["status"] == "FAILED")

print("Total lines:", len(entries) + bad)
print("Successful logins:", success)
print("Failed logins:", failed)
print("Malformed lines:", bad)
