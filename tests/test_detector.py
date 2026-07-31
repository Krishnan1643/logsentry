from logsentry.parsers import Event
from logsentry.detector import Detector


def _fail(ip, t, user="root"):
    return Event(timestamp=t, ip=ip, user=user, success=False, raw="")


def test_flags_ip_over_threshold_in_window():
    events = [_fail("1.2.3.4", f"Jul 18 10:00:{i:02d}") for i in range(0, 8)]
    d = Detector(min_failures=6, window_minutes=10)
    result = d.analyze(events)
    ips = [f.ip for f in result["findings"]]
    assert "1.2.3.4" in ips


def test_does_not_flag_below_threshold():
    events = [_fail("1.2.3.4", f"Jul 18 10:00:{i:02d}") for i in range(0, 3)]
    d = Detector(min_failures=6, window_minutes=10)
    result = d.analyze(events)
    assert result["findings"] == []


def test_whitelisted_ip_never_flagged():
    events = [_fail("1.2.3.4", f"Jul 18 10:00:{i:02d}") for i in range(0, 10)]
    d = Detector(min_failures=6, window_minutes=10, whitelist={"1.2.3.4"})
    result = d.analyze(events)
    assert result["findings"] == []


def test_spread_out_failures_become_a_near_miss_not_a_flag():
    # 6 failures scattered across a whole day, not a real burst -
    # should NOT be flagged, but should show up as a near miss so
    # the tool explains why instead of going silent.
    events = [
        _fail("1.2.3.4", "Jul 18 01:00:00"),
        _fail("1.2.3.4", "Jul 18 05:00:00"),
        _fail("1.2.3.4", "Jul 18 09:00:00"),
        _fail("1.2.3.4", "Jul 18 13:00:00"),
        _fail("1.2.3.4", "Jul 18 17:00:00"),
        _fail("1.2.3.4", "Jul 18 21:00:00"),
    ]
    d = Detector(min_failures=6, window_minutes=10)
    result = d.analyze(events)
    assert result["findings"] == []
    near_ips = [f.ip for f in result["near_misses"]]
    assert "1.2.3.4" in near_ips


def test_overwhelming_count_flags_even_outside_window():
    # 20 failures (min_failures * 3+) spread across a day still gets
    # flagged - a count that high is suspicious regardless of timing.
    events = [_fail("1.2.3.4", f"Jul 18 {h:02d}:00:00") for h in range(0, 20)]
    d = Detector(min_failures=6, window_minutes=10)
    result = d.analyze(events)
    ips = [f.ip for f in result["findings"]]
    assert "1.2.3.4" in ips
