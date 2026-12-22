# LogSentry
Parses login logs and summarizes successful and failed logins.

**Legal note:** Scanning or attacking systems you don't own or have written permission to test is illegal. This project uses only generated sample logs.

## Brute-force detection
Flags an IP with 5 or more failed logins within 2 minutes. Change `THRESHOLD` and `WINDOW` at the top of `logsentry.py`.

Run: `python3 logsentry.py` | Test: `python3 -m pytest`

## Real log formats (Week 3)
Supports Linux `auth.log` (sshd) lines as well as the simple format.

    python3 logsentry.py --format linux sample_auth_linux.log

Alerts are saved to `alerts.csv` and `alerts.json`. Missing, empty or unreadable files give a clear error message instead of a crash.

All sample data is fake. Never commit real logs, usernames or IPs.

## Dashboard (Week 4)
Upload a log file and see totals, failed logins over time, flagged IPs and top offenders.

### Setup
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    streamlit run app.py

Use `sample_auth.log` (simple format) or `sample_auth_linux.log` (linux format).

### Incident summary
See [INCIDENT.md](INCIDENT.md).

### Screenshots
Add your screenshots to a `screenshots/` folder and link them here.

![Dashboard](screenshots/Screenshot%20From%202026-12-22%2012-41-17.png)
![Flagged IPs](screenshots/Screenshot%20From%202026-12-22%2012-42-00.png)
