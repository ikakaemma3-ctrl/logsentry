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
