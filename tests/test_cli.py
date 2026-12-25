from datetime import datetime, timedelta

from ssh_brute_force_detector.cli import (
    build_escalation_config_from_args,
    build_notifiers_from_env,
    build_parser,
    build_reputation_client_from_env,
    handle_event,
    main,
)
from ssh_brute_force_detector.detector import (
    BruteForceDetector,
    DetectorConfig,
    LoginEvent,
)
from ssh_brute_force_detector.escalation import EscalationConfig, EscalationTracker
from ssh_brute_force_detector.firewall import FirewallResponder


def test_build_notifiers_empty_env_returns_empty_list():
    assert build_notifiers_from_env({}) == []


def test_build_notifiers_with_slack_only():
    notifiers = build_notifiers_from_env({"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/x"})
    assert len(notifiers) == 1


def test_build_notifiers_with_slack_and_email():
    env = {
        "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/x",
        "SMTP_HOST": "smtp.gmail.com",
        "SMTP_PORT": "587",
        "SMTP_USERNAME": "me@gmail.com",
        "SMTP_APP_PASSWORD": "pw",
        "ALERT_EMAIL_FROM": "me@gmail.com",
        "ALERT_EMAIL_TO": "me@gmail.com",
    }
    assert len(build_notifiers_from_env(env)) == 2


def test_build_reputation_client_none_without_key():
    assert build_reputation_client_from_env({}) is None


def test_build_reputation_client_with_key():
    assert build_reputation_client_from_env({"ABUSEIPDB_API_KEY": "k"}) is not None


def test_notifier_failure_does_not_raise():
    # A notifier whose send() raises must not crash the alert path.
    class RaisingNotifier:
        def send(self, subject: str, body: str) -> None:
            raise ConnectionError("boom")

    detector = BruteForceDetector(DetectorConfig())
    tracker = EscalationTracker()
    responder = FirewallResponder(runner=lambda argv: None)
    now = datetime(2026, 1, 5, 10, 0, 0)

    for i in range(3):  # cross warn_at (default 3)
        event = LoginEvent(now, "9.9.9.9", "root", False, False)
        handle_event(
            event, detector, tracker, responder,
            notifiers=[RaisingNotifier()], reputation_client=None, execute=False, now=now,
        )
    # No exception means the test passes.


def test_reputation_failure_does_not_raise():
    class RaisingReputationClient:
        def check(self, ip: str):
            raise TimeoutError("boom")

    detector = BruteForceDetector(DetectorConfig())
    tracker = EscalationTracker()
    responder = FirewallResponder(runner=lambda argv: None)
    now = datetime(2026, 1, 5, 10, 0, 0)

    for i in range(3):
        event = LoginEvent(now, "9.9.9.9", "root", False, False)
        handle_event(
            event, detector, tracker, responder,
            notifiers=[], reputation_client=RaisingReputationClient(), execute=False, now=now,
        )


def test_whitelisted_ip_never_escalates():
    sent = []

    class RecordingNotifier:
        def send(self, subject: str, body: str) -> None:
            sent.append((subject, body))

    detector = BruteForceDetector(DetectorConfig(whitelist=frozenset({"10.0.0.9"})))
    tracker = EscalationTracker()
    responder = FirewallResponder(runner=lambda argv: None)
    now = datetime(2026, 1, 5, 10, 0, 0)

    for i in range(12):  # well past block_at, but whitelisted
        event = LoginEvent(now, "10.0.0.9", "deploy", False, False)
        handle_event(
            event, detector, tracker, responder,
            notifiers=[RecordingNotifier()], reputation_client=None, execute=False, now=now,
        )

    assert sent == []


def test_block_tier_calls_firewall_responder():
    executed = []
    detector = BruteForceDetector(DetectorConfig(threshold=1000))  # keep legacy single-alert out of the way
    tracker = EscalationTracker()
    responder = FirewallResponder(runner=lambda argv: executed.append(argv))
    now = datetime(2026, 1, 5, 10, 0, 0)

    for i in range(10):  # cross block_at (default 10)
        event = LoginEvent(now, "9.9.9.9", "root", False, False)
        handle_event(
            event, detector, tracker, responder,
            notifiers=[], reputation_client=None, execute=True, now=now,
        )

    assert executed  # the fake firewall command ran


def test_firewall_failure_does_not_raise_and_still_alerts():
    class RaisingResponder:
        def respond(self, alert, *, execute, now=None):
            raise FileNotFoundError("iptables: not found")

    sent = []

    class RecordingNotifier:
        def send(self, subject: str, body: str) -> None:
            sent.append((subject, body))

    detector = BruteForceDetector(DetectorConfig(threshold=1000))
    tracker = EscalationTracker()
    now = datetime(2026, 1, 5, 10, 0, 0)

    for i in range(10):  # cross block_at (default 10)
        event = LoginEvent(now, "9.9.9.9", "root", False, False)
        handle_event(
            event, detector, tracker, RaisingResponder(),
            notifiers=[RecordingNotifier()], reputation_client=None, execute=True, now=now,
        )

    # No exception raised, and the BLOCK alert still went out despite the
    # firewall call failing.
    assert any(subject.startswith("BLOCK") for subject, _ in sent)


def test_exception_messages_are_not_leaked_to_notifications_or_stdout(capsys):
    class RaisingNotifier:
        def send(self, subject: str, body: str) -> None:
            raise ConnectionError("secret-token-abc123 rejected")

    detector = BruteForceDetector(DetectorConfig())
    tracker = EscalationTracker()
    responder = FirewallResponder(runner=lambda argv: None)
    now = datetime(2026, 1, 5, 10, 0, 0)

    for i in range(3):  # cross warn_at
        event = LoginEvent(now, "9.9.9.9", "root", False, False)
        handle_event(
            event, detector, tracker, responder,
            notifiers=[RaisingNotifier()], reputation_client=None, execute=False, now=now,
        )

    assert "secret-token-abc123" not in capsys.readouterr().out


def test_block_alert_says_dry_run_when_not_executed():
    sent = []

    class RecordingNotifier:
        def send(self, subject: str, body: str) -> None:
            sent.append((subject, body))

    detector = BruteForceDetector(DetectorConfig(threshold=1000))
    tracker = EscalationTracker()
    responder = FirewallResponder(runner=lambda argv: None)
    now = datetime(2026, 1, 5, 10, 0, 0)

    for i in range(10):
        event = LoginEvent(now, "9.9.9.9", "root", False, False)
        handle_event(
            event, detector, tracker, responder,
            notifiers=[RecordingNotifier()], reputation_client=None, execute=False, now=now,
        )

    block_body = next(body for subject, body in sent if subject.startswith("BLOCK"))
    assert "dry run" in block_body.lower() or "not blocked" in block_body.lower()


def test_build_escalation_config_from_args_uses_cli_flags():
    args = build_parser().parse_args(
        ["--warn-at", "1", "--rate-limit-at", "2", "--block-at", "4", "--cooldown-minutes", "5"]
    )
    config = build_escalation_config_from_args(args)

    assert config == EscalationConfig(
        warn_at=1, rate_limit_at=2, block_at=4, cooldown=timedelta(minutes=5)
    )


def test_main_once_blocks_at_block_at_not_legacy_threshold(tmp_path, monkeypatch, capsys):
    # Regression guard: --threshold must not silently control blocking.
    # Only --block-at (default 10) should.
    for key in (
        "SLACK_WEBHOOK_URL", "ABUSEIPDB_API_KEY", "SMTP_HOST", "SMTP_USERNAME",
        "SMTP_APP_PASSWORD", "ALERT_EMAIL_FROM", "ALERT_EMAIL_TO",
    ):
        monkeypatch.delenv(key, raising=False)

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            f"Jan  5 10:00:0{i} host sshd[1]: Failed password for root from 9.9.9.9 port 4{i:03d} ssh2"
            for i in range(6)
        )
        + "\n"
    )

    main(["--log-file", str(log_file), "--once", "--threshold", "3"])
    out = capsys.readouterr().out

    # 6 failures: crosses warn_at(3) and rate_limit_at(5), not block_at(10).
    assert "[WARN]" in out
    assert "[RATE_LIMIT]" in out
    assert "[BLOCK]" not in out
    assert "[ALERT]" not in out
