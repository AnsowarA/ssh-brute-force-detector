"""
ssh_brute_force_detector/detector.py

Parse SSH auth log lines, track failed logins per source IP over a time
window, and decide which IPs look like a brute-force attack.

Real sshd logs look like this (Debian/Ubuntu's /var/log/auth.log format):
    Jan  5 10:03:21 host sshd[1234]: Failed password for root from 10.0.0.5 port 51514 ssh2
    Jan  5 10:03:25 host sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 51520 ssh2
    Jan  5 10:03:30 host sshd[1234]: Accepted password for deploy from 10.0.0.9 port 51600 ssh2

This module only reads a plain list of log lines. Reading an actual growing
log file, handling rotation, and running firewall commands are separate,
system-touching concerns kept out of this file so the detection logic can
be tested without root, without real log files, and without a real firewall.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

# Two of sshd's own log lines, matched directly instead of with one giant
# regex: a failed password for a real or invalid username, and a successful
# login. Each captures the timestamp text, optional "invalid user "
# marker, the username and the source IP.
_FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+ ssh2"
)
_ACCEPTED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted password for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+ ssh2"
)

# syslog timestamps have no year. We assume "this year" for parsing, which
# is wrong exactly on New Year's Eve/Day for log lines near the boundary —
# an accepted, documented limitation rather than a hidden bug.
_CURRENT_YEAR = datetime.now().year


@dataclass(frozen=True, slots=True)
class LoginEvent:
    """One parsed authentication attempt."""

    timestamp: datetime
    ip: str
    username: str
    success: bool
    invalid_user: bool


def parse_line(line: str) -> LoginEvent | None:
    """
    Parse one auth-log line into a LoginEvent, or None if it is not an
    SSH password authentication line we recognize (sshd logs many other
    things: key exchange, disconnects, PAM messages — all ignored here).
    """
    line = line.rstrip("\n")

    match = _FAILED_RE.match(line)
    if match:
        return LoginEvent(
            timestamp=_parse_ts(match["ts"]),
            ip=match["ip"],
            username=match["user"],
            success=False,
            invalid_user=match["invalid"] is not None,
        )

    match = _ACCEPTED_RE.match(line)
    if match:
        return LoginEvent(
            timestamp=_parse_ts(match["ts"]),
            ip=match["ip"],
            username=match["user"],
            success=True,
            invalid_user=False,
        )

    return None


def _parse_ts(text: str) -> datetime:
    return datetime.strptime(f"{_CURRENT_YEAR} {text}", "%Y %b %d %H:%M:%S")


@dataclass
class DetectorConfig:
    """Tunable thresholds. Defaults match common fail2ban-style settings."""

    window: timedelta = timedelta(minutes=10)
    threshold: int = 5
    whitelist: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class Alert:
    """One IP that crossed the threshold within the window."""

    ip: str
    attempts: int
    window_start: datetime
    window_end: datetime
    usernames: tuple[str, ...]


class BruteForceDetector:
    """
    Tracks failed logins per source IP in a sliding time window and
    reports which IPs look like an attack.

    A whitelisted IP is still tracked (so you can see what it did) but
    never produces an Alert — this is how a legitimate admin who
    mistypes a password a few times avoids getting flagged.
    """

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()
        self._failures: dict[str, deque[LoginEvent]] = defaultdict(deque)

    def feed(self, event: LoginEvent) -> Alert | None:
        """
        Record one event. Returns an Alert the moment this IP's failure
        count inside the window reaches the threshold, and never again
        for the same run of failures (so one attack produces one alert,
        not one per subsequent failed attempt).
        """
        if event.success:
            # A successful login does not erase prior failures: the
            # attacker may have finally guessed right. Real fail2ban
            # jails behave the same way — a win does not pardon a
            # pattern of failed attempts moments before it.
            return None

        bucket = self._failures[event.ip]
        bucket.append(event)
        self._evict_old(bucket, event.timestamp)

        if event.ip in self.config.whitelist:
            return None

        if len(bucket) == self.config.threshold:
            return Alert(
                ip=event.ip,
                attempts=len(bucket),
                window_start=bucket[0].timestamp,
                window_end=bucket[-1].timestamp,
                usernames=tuple(dict.fromkeys(e.username for e in bucket)),
            )
        return None

    def current_count(self, ip: str) -> int:
        """Failures currently inside the sliding window for ip (0 if none)."""
        return len(self._failures.get(ip, ()))

    def feed_lines(self, lines: list[str]) -> list[Alert]:
        """Parse and feed a batch of raw log lines; return every alert raised."""
        alerts: list[Alert] = []
        for line in lines:
            event = parse_line(line)
            if event is None:
                continue
            alert = self.feed(event)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _evict_old(self, bucket: deque[LoginEvent], now: datetime) -> None:
        cutoff = now - self.config.window
        while bucket and bucket[0].timestamp < cutoff:
            bucket.popleft()
