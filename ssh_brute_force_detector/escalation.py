"""
ssh_brute_force_detector/escalation.py

Track, per source IP, how severe an ongoing attack has become and decide
when to escalate the response.

An IP's failure count (from BruteForceDetector.current_count) maps to one
of four tiers. Escalating only fires once per tier crossing — repeated
failures that stay within a tier do not re-alert. An IP that stops
attacking for `cooldown` de-escalates back to NONE, so a later, smaller
burst of failures can alert again instead of staying silent forever.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import IntEnum


class Tier(IntEnum):
    NONE = 0
    WARN = 1
    RATE_LIMIT = 2
    BLOCK = 3


@dataclass
class EscalationConfig:
    warn_at: int = 3
    rate_limit_at: int = 5
    block_at: int = 10
    cooldown: timedelta = timedelta(minutes=30)


@dataclass
class EscalationTracker:
    """Per-IP tier state, driven by the caller's own failure counts."""

    config: EscalationConfig = field(default_factory=EscalationConfig)
    _tier: dict[str, Tier] = field(default_factory=dict)
    _last_failure: dict[str, datetime] = field(default_factory=dict)

    def on_failure(self, ip: str, count: int, now: datetime) -> Tier | None:
        """
        Record a failure for ip with its current sliding-window count.
        Returns the new tier if this failure pushed ip into a higher tier
        than it was already in, else None.
        """
        target = self._tier_for_count(count)
        self._last_failure[ip] = now

        current = self._tier.get(ip, Tier.NONE)
        if target > current:
            self._tier[ip] = target
            return target
        return None

    def tick(self, now: datetime) -> list[str]:
        """De-escalate, and return, every IP whose last failure is older than cooldown."""
        expired = [
            ip
            for ip, tier in self._tier.items()
            if tier != Tier.NONE and now - self._last_failure[ip] >= self.config.cooldown
        ]
        for ip in expired:
            del self._tier[ip]
            del self._last_failure[ip]
        return expired

    def _tier_for_count(self, count: int) -> Tier:
        if count >= self.config.block_at:
            return Tier.BLOCK
        if count >= self.config.rate_limit_at:
            return Tier.RATE_LIMIT
        if count >= self.config.warn_at:
            return Tier.WARN
        return Tier.NONE
