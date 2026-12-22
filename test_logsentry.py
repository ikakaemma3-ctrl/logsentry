from logsentry import parse, detect

def make(times, ip="10.0.0.1"):
    lines = [f"2026-12-21 {t} user=ada ip={ip} status=FAILED" for t in times]
    return parse(lines)[0]

def test_burst_is_flagged():
    times = ["10:00:00", "10:00:20", "10:00:40", "10:01:00", "10:01:20"]
    assert detect(make(times)) == ["10.0.0.1"]

def test_spread_over_an_hour_is_not_flagged():
    times = ["10:00:00", "10:15:00", "10:30:00", "10:45:00", "11:00:00"]
    assert detect(make(times)) == []

def test_below_threshold_is_not_flagged():
    times = ["10:00:00", "10:00:10", "10:00:20", "10:00:30"]
    assert detect(make(times)) == []

from logsentry import parse_linux

def test_linux_failed_line_parses():
    line = "Dec 21 10:00:05 host sshd[1]: Failed password for invalid user admin from 203.0.113.50 port 40001 ssh2"
    entries, bad = parse_linux([line], year=2026)
    assert bad == 0
    assert entries[0]["ip"] == "203.0.113.50"
    assert entries[0]["user"] == "admin"
    assert entries[0]["status"] == "FAILED"

def test_linux_accepted_line_is_success():
    line = "Dec 21 09:10:01 host sshd[1]: Accepted password for ada from 192.168.1.10 port 50100 ssh2"
    entries, _ = parse_linux([line], year=2026)
    assert entries[0]["status"] == "SUCCESS"

def test_linux_junk_is_counted_not_crashed():
    entries, bad = parse_linux(["garbage line", ""], year=2026)
    assert entries == [] and bad == 2
