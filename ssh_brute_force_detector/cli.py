"""
ssh_brute_force_detector/cli.py

CLI entry point: `sshguard --log-file /var/log/auth.log`

Tails the log, feeds parsed events to BruteForceDetector, and on each
Alert prints it and (only with --execute) asks FirewallResponder to
actually run the block command.
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

from ssh_brute_force_detector.detector import (
    BruteForceDetector,
    DetectorConfig,
    parse_line,
)
from ssh_brute_force_detector.firewall import FirewallResponder
from ssh_brute_force_detector.tailer import LogTailer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sshguard", description=__doc__)
    parser.add_argument("--log-file", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument("--threshold", type=int, default=5, help="Failed logins before an alert.")
    parser.add_argument("--window-minutes", type=float, default=10.0)
    parser.add_argument("--whitelist", nargs="*", default=[], help="IPs never to block.")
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
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    detector = BruteForceDetector(
        DetectorConfig(
            window=timedelta(minutes=args.window_minutes),
            threshold=args.threshold,
            whitelist=frozenset(args.whitelist),
        )
    )
    responder = FirewallResponder()
    tailer = LogTailer(args.log_file)

    print(f"Watching {args.log_file} (threshold={args.threshold}, "
          f"window={args.window_minutes}m, execute={args.execute})")

    while True:
        for line in tailer.read_new_lines():
            event = parse_line(line)
            if event is None:
                continue
            alert = detector.feed(event)
            if alert is None:
                continue
            action = responder.respond(alert, execute=args.execute, now=datetime.now())
            status = "BLOCKED" if action.executed else "would block"
            print(f"[ALERT] {status}: {action.reason}")
            print(f"        command: {' '.join(action.command)}")

        if args.once:
            return 0
        time.sleep(args.poll_seconds)


if __name__ == "__main__":
    sys.exit(main())
