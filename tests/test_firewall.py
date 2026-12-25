from datetime import datetime, timedelta

from ssh_brute_force_detector.detector import Alert
from ssh_brute_force_detector.firewall import FirewallResponder


def make_alert(ip="10.0.0.5"):
    now = datetime(2026, 1, 1)
    return Alert(ip=ip, attempts=5, window_start=now, window_end=now, usernames=("root",))


def test_dry_run_never_calls_runner():
    calls = []
    responder = FirewallResponder(runner=calls.append)
    action = responder.respond(make_alert(), execute=False)
    assert calls == []
    assert action.executed is False
    assert "10.0.0.5" in " ".join(action.command)


def test_execute_calls_runner_once():
    calls = []
    responder = FirewallResponder(runner=calls.append)
    responder.respond(make_alert(), execute=True)
    assert len(calls) == 1
    assert responder.is_blocked("10.0.0.5")


def test_execute_is_idempotent_for_same_ip():
    calls = []
    responder = FirewallResponder(runner=calls.append)
    alert = make_alert()
    responder.respond(alert, execute=True)
    action2 = responder.respond(alert, execute=True)
    assert len(calls) == 1
    assert action2.executed is False


def test_expire_unblocks_after_duration():
    calls = []
    responder = FirewallResponder(runner=calls.append, unblock_after=timedelta(hours=1))
    start = datetime(2026, 1, 1, 0, 0)
    responder.respond(make_alert(), execute=True, now=start)
    assert responder.expire(start + timedelta(minutes=30)) == []
    expired = responder.expire(start + timedelta(hours=2))
    assert expired == ["10.0.0.5"]
    assert not responder.is_blocked("10.0.0.5")
    assert len(calls) == 2  # one block, one unblock
