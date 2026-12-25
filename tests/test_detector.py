from datetime import datetime, timedelta

from ssh_brute_force_detector.detector import (
    BruteForceDetector,
    DetectorConfig,
    LoginEvent,
    parse_line,
)

FAILED = "Jan  5 10:03:{s:02d} host sshd[1234]: Failed password for root from 10.0.0.5 port 51514 ssh2"
FAILED_INVALID_USER = (
    "Jan  5 10:03:{s:02d} host sshd[1234]: Failed password for invalid user "
    "admin from 10.0.0.5 port 51520 ssh2"
)
ACCEPTED = "Jan  5 10:03:{s:02d} host sshd[1234]: Accepted password for deploy from 10.0.0.9 port 51600 ssh2"


def test_parses_failed_password_line():
    event = parse_line(FAILED.format(s=1))
    assert event is not None
    assert event.ip == "10.0.0.5"
    assert event.username == "root"
    assert event.success is False
    assert event.invalid_user is False


def test_parses_invalid_user_line():
    event = parse_line(FAILED_INVALID_USER.format(s=1))
    assert event is not None
    assert event.username == "admin"
    assert event.invalid_user is True


def test_parses_accepted_line():
    event = parse_line(ACCEPTED.format(s=1))
    assert event is not None
    assert event.success is True


def test_ignores_unrelated_lines():
    assert parse_line("Jan  5 10:03:01 host kernel: [12345.6] eth0: link up") is None
    assert parse_line("") is None


class TestBruteForceDetector:
    def test_no_alert_below_threshold(self):
        detector = BruteForceDetector(DetectorConfig(threshold=5))
        alerts = detector.feed_lines([FAILED.format(s=i) for i in range(4)])
        assert alerts == []

    def test_alert_at_threshold(self):
        detector = BruteForceDetector(DetectorConfig(threshold=5))
        alerts = detector.feed_lines([FAILED.format(s=i) for i in range(5)])
        assert len(alerts) == 1
        assert alerts[0].ip == "10.0.0.5"
        assert alerts[0].attempts == 5

    def test_only_one_alert_per_run_of_failures(self):
        # 8 failures with threshold 5: one alert at #5, not at #6/7/8 too.
        detector = BruteForceDetector(DetectorConfig(threshold=5))
        alerts = detector.feed_lines([FAILED.format(s=i) for i in range(8)])
        assert len(alerts) == 1

    def test_whitelisted_ip_never_alerts(self):
        detector = BruteForceDetector(
            DetectorConfig(threshold=5, whitelist=frozenset({"10.0.0.5"}))
        )
        alerts = detector.feed_lines([FAILED.format(s=i) for i in range(10)])
        assert alerts == []

    def test_old_failures_fall_outside_window(self):
        detector = BruteForceDetector(DetectorConfig(threshold=3, window=timedelta(seconds=5)))
        base = datetime(2026, 1, 1, 0, 0, 0)
        events = [
            LoginEvent(base, "10.0.0.5", "root", False, False),
            LoginEvent(base + timedelta(seconds=20), "10.0.0.5", "root", False, False),
            LoginEvent(base + timedelta(seconds=21), "10.0.0.5", "root", False, False),
        ]
        alerts = [a for e in events if (a := detector.feed(e))]
        # First event ages out of the 5s window before the third arrives,
        # so only 2 of 3 failures are ever in-window together.
        assert alerts == []

    def test_successful_login_does_not_clear_prior_failures(self):
        detector = BruteForceDetector(DetectorConfig(threshold=3))
        base = datetime(2026, 1, 1, 0, 0, 0)
        events = [
            LoginEvent(base, "10.0.0.5", "root", False, False),
            LoginEvent(base + timedelta(seconds=1), "10.0.0.5", "root", True, False),
            LoginEvent(base + timedelta(seconds=2), "10.0.0.5", "root", False, False),
            LoginEvent(base + timedelta(seconds=3), "10.0.0.5", "root", False, False),
        ]
        alerts = [a for e in events if (a := detector.feed(e))]
        assert len(alerts) == 1

    def test_separate_ips_tracked_independently(self):
        detector = BruteForceDetector(DetectorConfig(threshold=2))
        lines = [FAILED.format(s=0)] + [
            f"Jan  5 10:03:0{i} host sshd[1234]: Failed password for root from 9.9.9.9 port 1 ssh2"
            for i in range(2)
        ]
        alerts = detector.feed_lines(lines)
        assert [a.ip for a in alerts] == ["9.9.9.9"]
