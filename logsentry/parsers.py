"""
parsers.py

Turns raw log lines into Event objects. There's no format flag to set
anymore - every scan uses AutoParser, which tries each format reader
(SSH, PAM/local, nginx) on every line and keeps whichever one matches.
This means a single scan can correctly read a log file that mixes
remote SSH attempts and local desktop unlock attempts together.
"""

import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class Event:
    timestamp: str
    ip: str
    user: Optional[str]
    success: bool
    raw: str


class SSHParser:
    """Remote SSH login attempts, e.g. Linux auth.log / secure log."""

    FAIL_RE = re.compile(
        r"(?P<t>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed password for "
        r"(invalid user )?(?P<u>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )
    OK_RE = re.compile(
        r"(?P<t>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Accepted password for "
        r"(?P<u>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )

    def parse_line(self, line: str) -> Optional[Event]:
        m = self.FAIL_RE.search(line)
        if m:
            d = m.groupdict()
            return Event(timestamp=d["t"], ip=d["ip"], user=d["u"], success=False, raw=line)

        m = self.OK_RE.search(line)
        if m:
            d = m.groupdict()
            return Event(timestamp=d["t"], ip=d["ip"], user=d["u"], success=True, raw=line)

        return None


class PamParser:
    """
    Local Linux authentication: desktop unlock (GDM/KDE), su, sudo,
    console logins. ISO8601 timestamps, usually no IP - the attempt
    happens at the keyboard, not over the network - so a synthetic
    source like 'local:/dev/tty1' stands in for "which session" did it.
    """

    _TS = r"(?P<t>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+[+-]\d{2}:\d{2})"

    FAIL_RE = re.compile(
        _TS + r".*pam_unix\((?P<service>[\w-]+):auth\): authentication failure;"
        r".*?tty=(?P<tty>\S+)\s+ruser=(?P<ruser>\S*)\s+rhost=(?P<rhost>\S*)\s+user=(?P<user>\S+)"
    )
    # unix_chkpwd logs a second line for the same failure pam_unix already
    # recorded - intentionally not matched, to avoid double-counting.
    OK_RE = re.compile(_TS + r".*gkr-pam: unlocked login keyring")

    def parse_line(self, line: str) -> Optional[Event]:
        m = self.FAIL_RE.search(line)
        if m:
            d = m.groupdict()
            source = d["rhost"] if d["rhost"] else f"local:{d['tty']}"
            return Event(timestamp=d["t"], ip=source, user=d["user"], success=False, raw=line)

        m = self.OK_RE.search(line)
        if m:
            d = m.groupdict()
            return Event(timestamp=d["t"], ip="local:unlock", user=None, success=True, raw=line)

        return None


class NginxParser:
    """Web server access logs - 401/403/429 status codes count as failures."""

    LOG_RE = re.compile(
        r'(?P<ip>\d+\.\d+\.\d+\.\d+) - \S+ \[(?P<t>[^\]]+)\] '
        r'"(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d{3})'
    )
    FAIL_CODES = {"401", "403", "429"}

    def parse_line(self, line: str) -> Optional[Event]:
        m = self.LOG_RE.search(line)
        if not m:
            return None
        d = m.groupdict()
        success = d["status"] not in self.FAIL_CODES
        return Event(timestamp=d["t"], ip=d["ip"], user=d["path"], success=success, raw=line)


class AutoParser:
    """Tries each format reader on a line and returns the first match."""

    def __init__(self):
        self._parsers = [SSHParser(), PamParser(), NginxParser()]

    def parse_line(self, line: str) -> Optional[Event]:
        for p in self._parsers:
            e = p.parse_line(line)
            if e:
                return e
        return None
