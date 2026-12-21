# LogSentry
Parses login logs and summarizes successful and failed logins.

**Legal note:** Scanning or attacking systems you don't own or have written permission to test is illegal. This project uses only generated sample logs.

## Brute-force detection
Flags an IP with 5 or more failed logins within 2 minutes. Change `THRESHOLD` and `WINDOW` at the top of `logsentry.py`.

Run: `python3 logsentry.py` | Test: `python3 -m pytest`
