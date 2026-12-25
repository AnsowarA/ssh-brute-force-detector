"""
ssh_brute_force_detector/reputation.py

Look up an attacking IP's abuse history via AbuseIPDB, so an escalation
alert can say whether this IP is a known-bad address elsewhere, not just
what it did to this one host.

`fetch` is injectable the same way FirewallResponder.runner and the
notifiers' transports are: production uses a real HTTPS GET, tests use a
fake that returns canned JSON bytes.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ReputationResult:
    abuse_score: int
    total_reports: int


_NETWORK_TIMEOUT_SECONDS = 10


def _default_fetch(url: str, api_key: str) -> bytes:
    request = urllib.request.Request(
        url, headers={"Key": api_key, "Accept": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=_NETWORK_TIMEOUT_SECONDS) as response:
        return response.read()


@dataclass
class AbuseIPDBClient:
    api_key: str
    fetch: Callable[[str, str], bytes] = _default_fetch

    def check(self, ip: str) -> ReputationResult:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        data = json.loads(self.fetch(url, self.api_key))
        return ReputationResult(
            abuse_score=data["data"]["abuseConfidenceScore"],
            total_reports=data["data"]["totalReports"],
        )
