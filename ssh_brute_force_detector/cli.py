"""
ssh_brute_force_detector/cli.py

CLI entry point: `sshguard --log-file /var/log/auth.log`

Tails the log, feeds parsed events to BruteForceDetector and an
EscalationTracker, and on every tier change notifies (Slack/email, if
configured), looks up the IP's reputation (AbuseIPDB, if configured), and
on BLOCK asks FirewallResponder to actually run the block command (only
with --execute).
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

from ssh_brute_force_detector.detector import (
    Alert,
    BruteForceDetector,
    DetectorConfig,
    LoginEvent,
    parse_line,
)
from ssh_brute_force_detector.escalation import (
    EscalationConfig,
    EscalationTracker,
    Tier,
)
from ssh_brute_force_detector.firewall import FirewallResponder
from ssh_brute_force_detector.notify import EmailNotifier, Notifier, SlackNotifier
from ssh_brute_force_detector.reputation import AbuseIPDBClient
from ssh_brute_force_detector.tailer import LogTailer

_EMAIL_ENV_KEYS = (
    "SMTP_HOST",
    "SMTP_USERNAME",
    "SMTP_APP_PASSWORD",
    "ALERT_EMAIL_FROM",
    "ALERT_EMAIL_TO",
)


def build_notifiers_from_env(env: dict[str, str]) -> list[Notifier]:
    """Build every notifier whose required env vars are all present."""
    notifiers: list[Notifier] = []

    if env.get("SLACK_WEBHOOK_URL"):
        notifiers.append(SlackNotifier(env["SLACK_WEBHOOK_URL"]))

    if all(env.get(key) for key in _EMAIL_ENV_KEYS):
        notifiers.append(
            EmailNotifier(
                host=env["SMTP_HOST"],
                port=int(env.get("SMTP_PORT", "587")),
                username=env["SMTP_USERNAME"],
                app_password=env["SMTP_APP_PASSWORD"],
                from_addr=env["ALERT_EMAIL_FROM"],
                to_addr=env["ALERT_EMAIL_TO"],
            )
        )

    return notifiers


def build_reputation_client_from_env(env: dict[str, str]) -> AbuseIPDBClient | None:
    api_key = env.get("ABUSEIPDB_API_KEY")
    return AbuseIPDBClient(api_key) if api_key else None


def handle_event(
    event: LoginEvent,
    detector: BruteForceDetector,
    tracker: EscalationTracker,
    responder: FirewallResponder,
    *,
    notifiers: list[Notifier],
    reputation_client: AbuseIPDBClient | None,
    execute: bool,
    now: datetime | None = None,
) -> None:
    """Feed one parsed login event through detection, escalation, and response."""
    if event.success:
        return

    detector.feed(event)  # advances the sliding window
    if event.ip in detector.config.whitelist:
        return

    count = detector.current_count(event.ip)
    moment = now or datetime.now()

    tier = tracker.on_failure(event.ip, count, moment)
    if tier is None:
        return

    # Act first: a stalled Slack/email/AbuseIPDB call must never delay or
    # skip the actual block. The action's outcome is folded into the alert
    # text below so a dry run never reads as if it were enforced.
    action = None
    if tier == Tier.BLOCK:
        alert = Alert(
            ip=event.ip,
            attempts=count,
            window_start=event.timestamp,
            window_end=event.timestamp,
            usernames=(event.username,),
        )
        try:
            action = responder.respond(alert, execute=execute, now=moment)
        except Exception as exc:  # noqa: BLE001 - a firewall failure must not crash the loop
            print(f"[WARN] firewall action failed for {event.ip}: {type(exc).__name__}")

    reputation_line = ""
    if reputation_client is not None:
        try:
            result = reputation_client.check(event.ip)
        except Exception as exc:  # noqa: BLE001 - reputation lookup is best-effort
            print(f"[WARN] reputation lookup failed for {event.ip}: {type(exc).__name__}")
        else:
            reputation_line = (
                f" AbuseIPDB score: {result.abuse_score}/100 "
                f"({result.total_reports} reports)."
            )

    action_line = ""
    if tier == Tier.BLOCK:
        if action is None:
            action_line = " Firewall action FAILED — block the IP manually."
        elif action.executed:
            action_line = " IP blocked."
        else:
            action_line = " Dry run: not blocked (pass --execute to block)."

    subject = f"{tier.name} {event.ip}"
    body = (
        f"{count} failed logins from {event.ip} in the current window."
        f"{reputation_line}{action_line}"
    )
    print(f"[{tier.name}] {body}")

    for notifier in notifiers:
        try:
            notifier.send(subject, body)
        except Exception as exc:  # noqa: BLE001 - one bad notifier must not break the others or the loop
            print(f"[WARN] notifier failed: {type(exc).__name__}")

    if action is not None:
        status = "BLOCKED" if action.executed else "would block"
        print(f"[ALERT] {status}: {action.reason}")
        print(f"        command: {' '.join(action.command)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sshguard", description=__doc__)
    parser.add_argument("--log-file", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed logins before the sliding-window counter starts a new "
        "streak (detector.py bookkeeping only — does not drive blocking; "
        "use --block-at for that).",
    )
    parser.add_argument("--window-minutes", type=float, default=10.0)
    parser.add_argument("--whitelist", nargs="*", default=[], help="IPs never to block.")
    parser.add_argument("--warn-at", type=int, default=EscalationConfig().warn_at, help="Failures before WARN.")
    parser.add_argument(
        "--rate-limit-at",
        type=int,
        default=EscalationConfig().rate_limit_at,
        help="Failures before RATE_LIMIT.",
    )
    parser.add_argument(
        "--block-at", type=int, default=EscalationConfig().block_at, help="Failures before BLOCK."
    )
    parser.add_argument(
        "--cooldown-minutes",
        type=float,
        default=EscalationConfig().cooldown.total_seconds() / 60,
        help="Minutes of no new failures before an IP de-escalates back to NONE.",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually run the block command. Without this flag, every "
        "alert is dry-run only: the command is printed, never run.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Read whatever is currently in the file once, then exit, "
        "instead of polling forever. Used for demos and tests.",
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="In continuous (non --once) mode, process lines already in "
        "the file instead of only new ones. Off by default so restarting "
        "a long-running watch doesn't re-alert on, or re-block, old log "
        "lines; --once always reads from the start regardless of this flag.",
    )
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    return parser


def build_escalation_config_from_args(args: argparse.Namespace) -> EscalationConfig:
    return EscalationConfig(
        warn_at=args.warn_at,
        rate_limit_at=args.rate_limit_at,
        block_at=args.block_at,
        cooldown=timedelta(minutes=args.cooldown_minutes),
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    env = dict(os.environ)

    detector = BruteForceDetector(
        DetectorConfig(
            window=timedelta(minutes=args.window_minutes),
            threshold=args.threshold,
            whitelist=frozenset(args.whitelist),
        )
    )
    tracker = EscalationTracker(config=build_escalation_config_from_args(args))
    responder = FirewallResponder()
    tailer = LogTailer(args.log_file, start_at_end=not args.once and not args.from_start)
    notifiers = build_notifiers_from_env(env)
    reputation_client = build_reputation_client_from_env(env)

    print(
        f"Watching {args.log_file} (execute={args.execute}, "
        f"notifiers={len(notifiers)}, reputation={'on' if reputation_client else 'off'})"
    )

    while True:
        for line in tailer.read_new_lines():
            event = parse_line(line)
            if event is None:
                continue
            handle_event(
                event, detector, tracker, responder,
                notifiers=notifiers, reputation_client=reputation_client, execute=args.execute,
            )

        tracker.tick(datetime.now())

        if args.once:
            return 0
        time.sleep(args.poll_seconds)


if __name__ == "__main__":
    sys.exit(main())
