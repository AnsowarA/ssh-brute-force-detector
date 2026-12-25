from datetime import datetime, timedelta

from ssh_brute_force_detector.escalation import (
    EscalationConfig,
    EscalationTracker,
    Tier,
)

NOW = datetime(2026, 1, 5, 10, 0, 0)
CFG = EscalationConfig(warn_at=3, rate_limit_at=5, block_at=10, cooldown=timedelta(minutes=30))


def test_stays_none_below_warn_at():
    t = EscalationTracker(CFG)
    assert t.on_failure("1.2.3.4", 1, NOW) is None
    assert t.on_failure("1.2.3.4", 2, NOW) is None


def test_escalates_to_warn_then_rate_limit_then_block():
    t = EscalationTracker(CFG)
    assert t.on_failure("1.2.3.4", 3, NOW) == Tier.WARN
    assert t.on_failure("1.2.3.4", 4, NOW) is None  # still WARN, no repeat alert
    assert t.on_failure("1.2.3.4", 5, NOW) == Tier.RATE_LIMIT
    assert t.on_failure("1.2.3.4", 10, NOW) == Tier.BLOCK


def test_burst_jumps_straight_to_block():
    t = EscalationTracker(CFG)
    assert t.on_failure("1.2.3.4", 12, NOW) == Tier.BLOCK


def test_tick_deescalates_after_cooldown_and_allows_warn_again():
    t = EscalationTracker(CFG)
    t.on_failure("1.2.3.4", 3, NOW)
    reset = t.tick(NOW + timedelta(minutes=31))
    assert reset == ["1.2.3.4"]
    assert t.on_failure("1.2.3.4", 1, NOW + timedelta(minutes=31)) is None


def test_current_count_reflects_sliding_window():
    from ssh_brute_force_detector.detector import (
        BruteForceDetector,
        DetectorConfig,
        LoginEvent,
    )

    d = BruteForceDetector(DetectorConfig())
    d.feed(LoginEvent(NOW, "1.2.3.4", "root", False, False))
    d.feed(LoginEvent(NOW, "1.2.3.4", "admin", False, True))
    assert d.current_count("1.2.3.4") == 2
