"""
ssh_brute_force_detector/firewall.py

Turn an Alert into a firewall action, without ever running one unless the
caller explicitly asks to.

Real response is irreversible and dangerous to get wrong (block the
admin's own IP and you are locked out). So the default here is DRY RUN:
describe the exact command that would run and nothing else. Only passing
execute=True in the CLI actually calls `firewall_cmd`.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ssh_brute_force_detector.detector import Alert

# A real deployment would use ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
# or ufw. The command is a template so tests and the lab can swap in a
# harmless stand-in script instead of touching a real firewall.
DEFAULT_BLOCK_CMD: tuple[str, ...] = ("iptables", "-I", "INPUT", "-s", "{ip}", "-j", "DROP")
DEFAULT_UNBLOCK_CMD: tuple[str, ...] = ("iptables", "-D", "INPUT", "-s", "{ip}", "-j", "DROP")


@dataclass(frozen=True, slots=True)
class BlockAction:
    """One decision: what command would (or did) run, and why."""

    ip: str
    command: tuple[str, ...]
    executed: bool
    reason: str


def _default_runner(argv: list[str]) -> None:
    subprocess.run(argv, check=True)


@dataclass
class FirewallResponder:
    """
    Decides what to do about an Alert and, only when asked, carries it out.

    unblock_after turns on automatic unblocking: a later call to
    `expire(now)` returns every IP whose block has outlived that
    duration, so a legitimate IP that got flagged is not stuck blocked
    forever.
    """

    block_cmd: tuple[str, ...] = DEFAULT_BLOCK_CMD
    unblock_cmd: tuple[str, ...] = DEFAULT_UNBLOCK_CMD
    unblock_after: timedelta = timedelta(hours=24)
    runner: Callable[[list[str]], None] = field(default=_default_runner)
    _blocked_at: dict[str, datetime] = field(default_factory=dict)

    def respond(self, alert: Alert, *, execute: bool, now: datetime | None = None) -> BlockAction:
        """
        Build the block command for this alert. If execute is True and
        the IP is not already blocked, run it via `runner` and remember
        when, so it can be auto-unblocked later.
        """
        command = tuple(part.format(ip=alert.ip) for part in self.block_cmd)
        already_blocked = alert.ip in self._blocked_at

        if execute and not already_blocked:
            self.runner(list(command))
            self._blocked_at[alert.ip] = now or datetime.now()

        return BlockAction(
            ip=alert.ip,
            command=command,
            executed=execute and not already_blocked,
            reason=(
                f"{alert.attempts} failed logins from {alert.ip} in "
                f"{(alert.window_end - alert.window_start).total_seconds():.0f}s "
                f"(usernames tried: {', '.join(alert.usernames)})"
            ),
        )

    def expire(self, now: datetime) -> list[str]:
        """Unblock, and return, every IP whose block is older than unblock_after."""
        expired = [ip for ip, at in self._blocked_at.items() if now - at >= self.unblock_after]
        for ip in expired:
            command = [part.format(ip=ip) for part in self.unblock_cmd]
            self.runner(command)
            del self._blocked_at[ip]
        return expired

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked_at
