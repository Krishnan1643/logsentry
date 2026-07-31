"""
detector.py

Turns a list of parsed Events into findings: per-IP failure counts,
per-user targeting stats, and two outcomes for anything that crossed
the failure count on its own:

  - findings    : failures were also clustered in time (or the count
                  was overwhelming) - flagged as likely brute-force.
  - near_misses : the count crossed the threshold, but the failures
                  were spread out over more time than the window
                  allows - NOT flagged, but reported so it's visible
                  instead of silently vanishing. This is what shows
                  up when someone (correctly) forgets their password
                  a handful of times over a whole day - real failures,
                  just not an automated attack pattern.
"""

from collections import Counter, defaultdict
from datetime import datetime
from typing import List, Dict

from .parsers import Event

_TIME_FORMATS = [
    "%b %d %H:%M:%S",                 # syslog: "Jul 18 09:00:06"
    "%d/%b/%Y:%H:%M:%S %z",           # nginx/apache: "18/Jul/2026:09:00:06 +0000"
    "%Y-%m-%dT%H:%M:%S.%f%z",         # ISO8601 w/ microseconds
    "%Y-%m-%dT%H:%M:%S%z",            # ISO8601 without microseconds
]


def _parse_time(raw: str) -> datetime:
    for fmt in _TIME_FORMATS:
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return datetime.min


class Finding:
    def __init__(self, ip, count, first_seen, last_seen, users):
        self.ip = ip
        self.count = count
        self.first_seen = first_seen
        self.last_seen = last_seen
        self.users = users

    def span_seconds(self):
        t1, t2 = _parse_time(self.first_seen), _parse_time(self.last_seen)
        return max((t2 - t1).total_seconds(), 0)

    def to_dict(self):
        return {
            "ip": self.ip,
            "failed_attempts": self.count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "window_seconds": self.span_seconds(),
            "usernames_tried": sorted(self.users),
        }


class Detector:
    def __init__(self, min_failures: int = 6, window_minutes: int = 10, whitelist=None):
        self.min_failures = min_failures
        self.window_minutes = window_minutes
        self.whitelist = set(whitelist or [])

    def analyze(self, events: List[Event]) -> Dict:
        fails = [e for e in events if not e.success]
        oks = [e for e in events if e.success]

        by_ip = defaultdict(list)
        for e in fails:
            if e.ip in self.whitelist:
                continue
            by_ip[e.ip].append(e)

        ip_counts = Counter({ip: len(evs) for ip, evs in by_ip.items()})
        user_counts = Counter(e.user for e in fails if e.user)

        findings = []
        near_misses = []

        for ip, evs in by_ip.items():
            evs_sorted = sorted(evs, key=lambda e: _parse_time(e.timestamp))
            count = len(evs_sorted)
            if count < self.min_failures:
                continue

            first = evs_sorted[0].timestamp
            last = evs_sorted[-1].timestamp
            span_min = (_parse_time(last) - _parse_time(first)).total_seconds() / 60.0
            users = {e.user for e in evs_sorted if e.user}
            f = Finding(ip, count, first, last, users)

            if span_min <= self.window_minutes or count >= self.min_failures * 3:
                findings.append(f)
            else:
                near_misses.append(f)

        findings.sort(key=lambda f: f.count, reverse=True)
        near_misses.sort(key=lambda f: f.count, reverse=True)

        return {
            "total_events": len(events),
            "total_failed": len(fails),
            "total_success": len(oks),
            "ip_counts": ip_counts,
            "user_counts": user_counts,
            "findings": findings,
            "near_misses": near_misses,
            "min_failures": self.min_failures,
            "window_minutes": self.window_minutes,
        }
