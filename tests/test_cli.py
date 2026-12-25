from datetime import datetime

from ssh_brute_force_detector.cli import (
    build_notifiers_from_env,
    build_reputation_client_from_env,
    handle_event,
)
from ssh_brute_force_detector.detector import (
    BruteForceDetector,
    DetectorConfig,
    LoginEvent,
)
from ssh_brute_force_detector.escalation import EscalationTracker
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
