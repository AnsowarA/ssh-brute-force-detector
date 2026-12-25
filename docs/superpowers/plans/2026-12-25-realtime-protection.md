# SSH Detector Real-Time Protection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the SSH brute-force detector into a continuously-running protection service with tiered escalation (WARN/RATE_LIMIT/BLOCK), real Slack + email alerts, and a real AbuseIPDB reputation check.

**Architecture:** Three new, independently-testable modules (`escalation.py`, `notify.py`, `reputation.py`), each with an injectable transport so tests never touch the real network. `detector.py` gets one additive method. `cli.py` wires them together and reads credentials from environment variables.

**Tech Stack:** Python stdlib only (`urllib.request`, `smtplib`, `email.message`) — no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-25-realtime-protection-design.md`

## Global Constraints

- No new third-party dependency (stdlib only).
- No real network call during `pytest` — every Slack/SMTP/AbuseIPDB call goes through an injectable transport parameter.
- Credentials come from environment variables only: `SLACK_WEBHOOK_URL`, `ABUSEIPDB_API_KEY`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_APP_PASSWORD`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO`. Each channel is optional independently.
- Escalation tiers in order: `NONE < WARN < RATE_LIMIT < BLOCK`. Default thresholds: `warn_at=3`, `rate_limit_at=5`, `block_at=10` failures in the existing sliding window. Default cooldown: 30 minutes of no new failures to de-escalate back to `NONE`.
- `RATE_LIMIT` tier only alerts; it does not drive any firewall action. Only `BLOCK` calls `FirewallResponder`, unchanged from today.
- `BruteForceDetector.feed` and existing tests must not change behavior.

## Review Focus

- An IP that never crosses `warn_at` must never escalate or alert — only `test_escalation.py` covers the "stays NONE" case explicitly; add it.
- An IP that crosses `block_at` directly (e.g. a burst of 12 failures in one window before ever being evaluated at a lower count) must still escalate through to `BLOCK` in one call, not get stuck at `WARN` — add a test feeding a count that jumps straight past all three thresholds.
- A tier that both the Slack and email credentials are missing for must still print to stdout and must not raise — add a test for zero-notifier configuration.
- An AbuseIPDB (or Slack, or SMTP) call that raises (network error, bad response) must not crash the whole poll loop — the CLI's per-event handling should catch and log, not abort; add a CLI-level test with a notifier/reputation fake that raises.
- De-escalation (`tick`) must not re-fire a tier event when an IP's count later rises again from a now-reset tier below what it already reached before — i.e. tier state resets to `NONE`, not back to the previous tier; cover with a test that ticks past cooldown, then feeds a new failure below `warn_at` and asserts no alert.

---

### Task 1: `EscalationTracker`

**Files:**
- Create: `ssh_brute_force_detector/escalation.py`
- Modify: `ssh_brute_force_detector/detector.py`
- Test: `tests/test_escalation.py`

**Interfaces:**
- Consumes: nothing from other new modules.
- Produces: `Tier` (IntEnum: `NONE=0, WARN=1, RATE_LIMIT=2, BLOCK=3`), `EscalationConfig(warn_at: int = 3, rate_limit_at: int = 5, block_at: int = 10, cooldown: timedelta = timedelta(minutes=30))`, `EscalationTracker(config: EscalationConfig | None = None)` with `on_failure(ip: str, count: int, now: datetime) -> Tier | None` and `tick(now: datetime) -> list[str]` (IPs reset to `NONE`). `BruteForceDetector.current_count(ip: str) -> int` (new method on the existing class in `detector.py`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_escalation.py
from datetime import datetime, timedelta
from ssh_brute_force_detector.escalation import EscalationConfig, EscalationTracker, Tier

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
    from ssh_brute_force_detector.detector import BruteForceDetector, DetectorConfig, LoginEvent
    d = BruteForceDetector(DetectorConfig())
    d.feed(LoginEvent(NOW, "1.2.3.4", "root", False, False))
    d.feed(LoginEvent(NOW, "1.2.3.4", "admin", False, True))
    assert d.current_count("1.2.3.4") == 2
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_escalation.py -v`
Expected: FAIL with `ModuleNotFoundError` / `AttributeError`

- [ ] **Step 3: Implement**

In `escalation.py`: `Tier` as `IntEnum`. `EscalationTracker` holds `_tier: dict[str, Tier]` and `_last_failure: dict[str, datetime]`. `on_failure` computes the target tier as the highest tier whose threshold `<= count` (NONE if below `warn_at`); updates `_last_failure[ip] = now` unconditionally; if `target > self._tier.get(ip, Tier.NONE)`, set `_tier[ip] = target` and return `target`, else return `None`. `tick(now)` finds every `ip` where `_tier[ip] != Tier.NONE` and `now - _last_failure[ip] >= self.config.cooldown`, deletes it from both dicts, and returns the list of such IPs.

In `detector.py`: add `current_count(self, ip: str) -> int: return len(self._failures.get(ip, ()))` to `BruteForceDetector`. No other change to that file.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_escalation.py tests/test_detector.py -v`
Expected: PASS (all, including pre-existing `test_detector.py`)

- [ ] **Step 5: Commit**

```bash
git add ssh_brute_force_detector/escalation.py ssh_brute_force_detector/detector.py tests/test_escalation.py
git commit -m "Add tiered escalation tracker (WARN/RATE_LIMIT/BLOCK)"
```

---

### Task 2: Notifiers (Slack + email)

**Files:**
- Create: `ssh_brute_force_detector/notify.py`
- Test: `tests/test_notify.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `Notifier` protocol with `send(self, subject: str, body: str) -> None`. `SlackNotifier(webhook_url: str, transport: Callable[[str, bytes], None] = _default_slack_transport)`. `EmailNotifier(host: str, port: int, username: str, app_password: str, from_addr: str, to_addr: str, transport: Callable[[str, int, str, str, EmailMessage], None] = _default_smtp_transport)`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_notify.py
import json
from ssh_brute_force_detector.notify import SlackNotifier, EmailNotifier

def test_slack_notifier_posts_text_to_webhook():
    calls = []
    def fake_transport(url, payload_bytes):
        calls.append((url, json.loads(payload_bytes)))
    n = SlackNotifier("https://hooks.slack.com/services/x", transport=fake_transport)
    n.send("BLOCK 1.2.3.4", "10 failed logins")
    assert calls[0][0] == "https://hooks.slack.com/services/x"
    assert "BLOCK 1.2.3.4" in calls[0][1]["text"]
    assert "10 failed logins" in calls[0][1]["text"]

def test_email_notifier_builds_message_with_correct_fields():
    sent = []
    def fake_transport(host, port, username, password, message):
        sent.append((host, port, username, password, message))
    n = EmailNotifier("smtp.gmail.com", 587, "me@gmail.com", "app-pw", "me@gmail.com", "me@gmail.com", transport=fake_transport)
    n.send("BLOCK 1.2.3.4", "10 failed logins")
    host, port, username, password, message = sent[0]
    assert (host, port, username, password) == ("smtp.gmail.com", 587, "me@gmail.com", "app-pw")
    assert message["Subject"] == "BLOCK 1.2.3.4"
    assert message["To"] == "me@gmail.com"
    assert message.get_content().strip() == "10 failed logins"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_notify.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement**

`_default_slack_transport(url: str, payload_bytes: bytes) -> None` uses `urllib.request.Request(url, data=payload_bytes, headers={"Content-Type": "application/json"})` + `urllib.request.urlopen`. `SlackNotifier.send` builds `{"text": f"*{subject}*\n{body}"}`, `json.dumps(...).encode()`, calls `self.transport(self.webhook_url, payload)`.

`_default_smtp_transport(host, port, username, password, message) -> None` opens `smtplib.SMTP(host, port)`, `starttls()`, `login(username, password)`, `send_message(message)`, `quit()`. `EmailNotifier.send` builds an `email.message.EmailMessage()` with `Subject`, `From`, `To` set and `set_content(body)`, calls `self.transport(self.host, self.port, self.username, self.app_password, message)`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_notify.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ssh_brute_force_detector/notify.py tests/test_notify.py
git commit -m "Add Slack and email notifiers with injectable transport"
```

---

### Task 3: AbuseIPDB reputation check

**Files:**
- Create: `ssh_brute_force_detector/reputation.py`
- Test: `tests/test_reputation.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `ReputationResult(abuse_score: int, total_reports: int)` (frozen dataclass). `AbuseIPDBClient(api_key: str, fetch: Callable[[str, str], bytes] = _default_fetch)` with `check(self, ip: str) -> ReputationResult`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_reputation.py
import json
from ssh_brute_force_detector.reputation import AbuseIPDBClient, ReputationResult

def test_check_parses_abuse_score_and_reports():
    def fake_fetch(url, api_key):
        assert "203.0.113.50" in url
        assert api_key == "test-key"
        body = {"data": {"abuseConfidenceScore": 87, "totalReports": 42}}
        return json.dumps(body).encode()
    client = AbuseIPDBClient("test-key", fetch=fake_fetch)
    result = client.check("203.0.113.50")
    assert result == ReputationResult(abuse_score=87, total_reports=42)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_reputation.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement**

`_default_fetch(url: str, api_key: str) -> bytes` builds `urllib.request.Request(url, headers={"Key": api_key, "Accept": "application/json"})`, returns `urllib.request.urlopen(req).read()`. `AbuseIPDBClient.check` builds `url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"`, calls `self.fetch(url, self.api_key)`, parses JSON, returns `ReputationResult(abuse_score=data["data"]["abuseConfidenceScore"], total_reports=data["data"]["totalReports"])`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_reputation.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ssh_brute_force_detector/reputation.py tests/test_reputation.py
git commit -m "Add AbuseIPDB reputation check"
```

---

### Task 4: Wire escalation, notifiers, and reputation into the CLI

**Files:**
- Modify: `ssh_brute_force_detector/cli.py`
- Test: `tests/test_cli.py`

**Interfaces:**
- Consumes: `EscalationTracker.on_failure`/`tick` (Task 1), `SlackNotifier`/`EmailNotifier`/`Notifier` (Task 2), `AbuseIPDBClient` (Task 3), existing `FirewallResponder.respond` (unchanged), `BruteForceDetector.current_count` (Task 1).
- Produces: `build_notifiers_from_env(env: dict[str, str]) -> list[Notifier]`, `build_reputation_client_from_env(env: dict[str, str]) -> AbuseIPDBClient | None`, both in `cli.py`, callable with a fake env dict in tests instead of real `os.environ`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_cli.py
from ssh_brute_force_detector.cli import build_notifiers_from_env, build_reputation_client_from_env

def test_build_notifiers_empty_env_returns_empty_list():
    assert build_notifiers_from_env({}) == []

def test_build_notifiers_with_slack_only():
    notifiers = build_notifiers_from_env({"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/x"})
    assert len(notifiers) == 1

def test_build_notifiers_with_slack_and_email():
    env = {
        "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/x",
        "SMTP_HOST": "smtp.gmail.com", "SMTP_PORT": "587",
        "SMTP_USERNAME": "me@gmail.com", "SMTP_APP_PASSWORD": "pw",
        "ALERT_EMAIL_FROM": "me@gmail.com", "ALERT_EMAIL_TO": "me@gmail.com",
    }
    assert len(build_notifiers_from_env(env)) == 2

def test_build_reputation_client_none_without_key():
    assert build_reputation_client_from_env({}) is None

def test_build_reputation_client_with_key():
    assert build_reputation_client_from_env({"ABUSEIPDB_API_KEY": "k"}) is not None

def test_notifier_failure_does_not_raise(monkeypatch):
    # A notifier whose send() raises must not crash the alert path.
    from ssh_brute_force_detector.detector import BruteForceDetector, DetectorConfig, LoginEvent
    from ssh_brute_force_detector.escalation import EscalationTracker
    from ssh_brute_force_detector.firewall import FirewallResponder
    from ssh_brute_force_detector.cli import handle_event
    from datetime import datetime

    class RaisingNotifier:
        def send(self, subject, body):
            raise ConnectionError("boom")

    detector = BruteForceDetector(DetectorConfig(threshold=100))  # threshold irrelevant here
    tracker = EscalationTracker()
    responder = FirewallResponder(runner=lambda argv: None)
    event = LoginEvent(datetime(2026, 1, 5, 10, 0, 0), "9.9.9.9", "root", False, False)
    for _ in range(3):  # cross warn_at
        handle_event(event, detector, tracker, responder, notifiers=[RaisingNotifier()],
                     reputation_client=None, execute=False)
    # No exception means the test passes.
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_cli.py -v`
Expected: FAIL with `ImportError` (functions don't exist yet)

- [ ] **Step 3: Implement**

`build_notifiers_from_env(env)`: start with `[]`; if `env.get("SLACK_WEBHOOK_URL")`, append `SlackNotifier(env["SLACK_WEBHOOK_URL"])`; if all of `SMTP_HOST`, `SMTP_USERNAME`, `SMTP_APP_PASSWORD`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO` are present, append `EmailNotifier(env["SMTP_HOST"], int(env.get("SMTP_PORT", "587")), env["SMTP_USERNAME"], env["SMTP_APP_PASSWORD"], env["ALERT_EMAIL_FROM"], env["ALERT_EMAIL_TO"])`.

`build_reputation_client_from_env(env)`: return `AbuseIPDBClient(env["ABUSEIPDB_API_KEY"])` if the key is present, else `None`.

`handle_event(event, detector, tracker, responder, notifiers, reputation_client, execute, now=None)`: feed `detector` (reuse existing logic to keep the dry-run-firewall path for `BLOCK` identical to today — construct an `Alert`-shaped object only when tier is `BLOCK`, via `detector.feed(event)` is NOT reused here since it only fires once; instead build the block decision directly: when tier is `BLOCK`, call `responder.respond` with a minimal `Alert(ip=event.ip, attempts=count, window_start=event.timestamp, window_end=event.timestamp, usernames=(event.username,))`). On any tier returned (not `None`): look up reputation if `reputation_client` is not `None`, wrapping the call in `try/except Exception` and treating a failure as "no reputation data" rather than raising; build an alert message string including tier name, IP, attempts, and the reputation score if available; call `notifier.send(...)` for each notifier in `notifiers`, each wrapped in its own `try/except Exception` so one failing notifier doesn't stop the others or crash the loop.

Rewrite `main()`'s loop body to call `handle_event` for each parsed event instead of the current inline `detector.feed`/`responder.respond` pair, and call `tracker.tick(datetime.now())` once per poll iteration. Read `os.environ` once at startup via `build_notifiers_from_env(dict(os.environ))` and `build_reputation_client_from_env(dict(os.environ))`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest -q`
Expected: PASS (full suite, including all pre-existing tests)

- [ ] **Step 5: Commit**

```bash
git add ssh_brute_force_detector/cli.py tests/test_cli.py
git commit -m "Wire escalation, notifiers, and reputation checks into the CLI"
```

---

### Task 5: Live demo, screenshots, and README

**Files:**
- Create: `lab/gen_log_live.py`
- Modify: `compose.yaml`
- Modify: `README.md`
- Create: `screenshots/04-escalation.png`, `screenshots/05-slack.png`, `screenshots/06-email.png`

**Interfaces:**
- Consumes: the CLI as wired in Task 4; no new production code interfaces.

- [ ] **Step 1: Write `lab/gen_log_live.py`**

A script with no tests (it is a demo fixture, like the existing `gen_log.py`): appends the admin-typo lines immediately, then appends one attacker failure line every 2 real seconds (12 total, from one IP), flushing after each write, so a `sshguard` process polling the same file reacts to each one as it lands and crosses WARN at the 3rd, RATE_LIMIT at the 5th, BLOCK at the 10th.

- [ ] **Step 2: Add `env_file: .env` to the relevant service in `compose.yaml`**

So `docker compose run` picks up the three credentials without baking them into the image or passing them on the command line.

- [ ] **Step 3: Run the live demo and capture screenshots**

Run (two processes against the same mounted log file): the generator in the background, then `sshguard --log-file <path> --poll-seconds 1` in the foreground for ~30 seconds. Capture: (1) terminal output showing the WARN → RATE_LIMIT → BLOCK escalation lines, (2) the real Slack message that arrived in the configured channel, (3) the real email that arrived in the configured inbox.

- [ ] **Step 4: Update `README.md`**

Remove the "Not built (yet)" section (now built). Add a section describing continuous mode, the three tiers and their thresholds, and the three screenshots, with the same "What I learned" voice as the rest of the README. Note in Limitations that `RATE_LIMIT` is alert-only (no real traffic shaping) and that credentials are read from environment variables, never committed.

- [ ] **Step 5: Run the full test suite once more and commit**

Run: `pytest -q && ruff check . && mypy .`
Expected: all pass

```bash
git add lab/gen_log_live.py compose.yaml README.md screenshots/04-escalation.png screenshots/05-slack.png screenshots/06-email.png
git commit -m "Add live escalation demo with real Slack/email/AbuseIPDB and update README"
git push
```
