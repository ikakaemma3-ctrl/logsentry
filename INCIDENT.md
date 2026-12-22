# Incident Summary: Brute-force login attempt (sample data)

**Note:** All data here is generated sample data, not a real incident.

## What happened
LogSentry flagged two sources in the sample logs:
- `192.168.1.99` made 6 failed logins against the `admin` account.
- `203.0.113.50` (a public IP) made 6 failed logins against `admin` and `root`.

## Timeline
| Time (2026-12-21) | Event |
|---|---|
| 09:01 to 09:50 | Normal background activity: a mix of successful logins and scattered single failures |
| 10:00:05 | First failed login from `192.168.1.99` and from `203.0.113.50` |
| 10:00:55 | Sixth failure from each source, 50 seconds after the first |
| 10:00:05 | Alert triggered: 5 or more failures within 120 seconds |

## Impact
- No successful login from either source appears in the logs, so no compromise is visible.
- Privileged accounts (`admin`, `root`) were targeted, so a success would have been serious.
- The attempts looked automated: one failure every 10 seconds.

## Recommendations
1. **Account lockout:** lock an account for 15 minutes after 5 failed attempts.
2. **Rate limiting:** limit login attempts per IP (for example with fail2ban) and block flagged IPs.
3. **Multi-factor authentication:** require MFA on admin accounts so a guessed password is not enough.
4. **Disable direct root login** over SSH and use key-based authentication.
5. **Investigate `192.168.1.99`:** an internal host attacking suggests a compromised or misconfigured machine.
6. **Keep alerting on:** send alerts to the security team instead of discovering them in logs later.
