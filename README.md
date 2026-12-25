# SSH Brute Force Detector

Watch an SSH log, spot a brute-force attack, and generate (optionally run) the firewall command to block it — without ever blocking an admin who just mistyped a password.

> [!NOTE]
> This project's brief, [SSH.Brute.Force.Detector.md](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/SYNOPSES/beginner/SSH.Brute.Force.Detector.md), came from CarterPerez-dev's Cybersecurity-Projects, but it's a description with no source code attached. Everything in `ssh_brute_force_detector/`, `tests/` and `lab/` is code I wrote from that brief.

## Run it

```bash
docker build -t ssh-brute-force-lab .
docker run --rm ssh-brute-force-lab pytest -q           # 44 tests
docker run --rm -v "$(pwd)/lab:/lab" ssh-brute-force-lab sh -c \
  "python /lab/gen_log.py && sshguard --log-file /var/log/auth.log --whitelist 10.0.0.9 --once"
```

Add `--execute` to actually run the block command. Without it, every alert is dry-run only: the command is printed, never run. The lab never touches a real firewall — see "Safety" below.

Drop `--once` (or run `docker compose run --rm lab sh -c "python lab/gen_log_live.py & sshguard --log-file /var/log/auth.log --whitelist 10.0.0.9 --poll-seconds 1"`) and it runs continuously, reacting to new log lines as they're written — see "Real-time protection" below. In continuous mode `sshguard` starts at the end of the file, not the beginning, so restarting a long-running watch doesn't re-alert on (or re-block) old lines already there; pass `--from-start` to read from the beginning anyway (what `--once` always does).

## How it decides

| Step | File |
|---|---|
| Parse `sshd`'s log lines into structured events | `detector.py` → `parse_line` |
| Count failures per IP in a sliding time window | `detector.py` → `BruteForceDetector` |
| Skip whitelisted IPs, never clear a streak on one lucky success | `detector.py` → `feed` |
| Turn an alert into a firewall command, dry-run by default | `firewall.py` → `FirewallResponder` |
| Follow a growing log file, survive log rotation | `tailer.py` → `LogTailer` |
| Escalate per IP: WARN → RATE_LIMIT → BLOCK, de-escalate after a cooldown | `escalation.py` → `EscalationTracker` |
| Send a real Slack message / email on escalation | `notify.py` → `SlackNotifier`, `EmailNotifier` |
| Check the attacking IP's abuse history | `reputation.py` → `AbuseIPDBClient` |

## A realistic run

The synthetic log has an admin at `10.0.0.9` who mistypes their password twice then gets in, and an attacker at `203.0.113.50` who tries 10 different usernames — enough to cross every escalation tier. With `10.0.0.9` whitelisted:

**Dry run**, nothing executed:

![Dry run](screenshots/02-dryrun.png)

**Executed**, with a fake `iptables` on `PATH` standing in for the real one:

![Executed](screenshots/03-executed.png)

The admin's two failures never produced an alert. The attacker crosses `WARN` at the 3rd attempt, `RATE_LIMIT` at the 5th, and `BLOCK` at the 10th — only `BLOCK` drives the firewall command, which goes to the fake script (`lab/fake_iptables.sh`), never a real firewall table.

## Tests

![Tests](screenshots/01-tests.png)

44 tests cover: log line parsing, the sliding window (old failures age out), whitelisting, that one alert fires per attack rather than one per attempt after the threshold, dry-run vs. executed, idempotent blocking, auto-unblock after a duration, log rotation in the tailer (and skipping lines already in the file on a fresh start), the escalation tiers and their cooldown, the Slack/email notifiers (including their timeouts and certificate verification), the AbuseIPDB client, and that a failing notifier, reputation lookup, or firewall call can't crash the CLI's poll loop.

## Safety

- `FirewallResponder` defaults to dry-run. `--execute` is required to run anything.
- The demo points the fake `iptables` script at `PATH` ahead of any real one, so even `--execute` never reaches the host firewall.
- I did not run this against a real server's `/var/log/auth.log` or a real firewall. Doing that on a machine you don't own, or without saying so to whoever manages it, is unauthorized monitoring.
- Credentials (Slack webhook, Gmail app password, AbuseIPDB key) are read from environment variables only, never CLI flags, and live in a git-ignored `.env` — never committed, and excluded from the Docker image build context too (`.dockerignore`).
- Every Slack/SMTP/AbuseIPDB call has a 10-second timeout, and SMTP verifies the server's TLS certificate, so a stalled or spoofed endpoint can't hang or snoop on the poll loop.
- Exception text from a failing notifier, reputation lookup, or firewall call is never printed or sent — only the exception's type name — so a malformed credential can't leak into a log line or a Slack message.

## Real-time protection

Running without `--once`, `sshguard` polls the log forever instead of reading it once, reacting to each new line as it lands. On top of that, each attacking IP now escalates instead of jumping straight to one action:

| Tier | Trigger (default) | What happens |
|---|---|---|
| `WARN` | 3 failures in the window | Alert only (Slack + email) |
| `RATE_LIMIT` | 5 failures | Alert only — no real traffic shaping is implemented for this tier, see Limitations |
| `BLOCK` | 10 failures | The existing dry-run-by-default firewall command runs first, then the alert — which says whether the IP was actually blocked, left as a dry run, or failed to block |

Every threshold is configurable: `--warn-at`, `--rate-limit-at`, `--block-at`, `--cooldown-minutes` (default 30). An IP that stops attacking de-escalates back to `NONE` after that cooldown of no new failures, so a later, smaller burst from the same address can alert again instead of staying silent forever.

**The live demo** (`lab/gen_log_live.py`) appends one attacker login failure every 2 real seconds to a real, growing log file, while `sshguard --whitelist 10.0.0.9` polls it once a second — the same way it would watch a real server. Everything below is real, not faked: a real webhook posted to Slack, a real email sent over Gmail SMTP, and a real AbuseIPDB lookup on the attacking IP.

**Terminal**, crossing all three tiers live:

![Live escalation](screenshots/04-escalation.png)

**Slack**, alerts as they arrived (across two demo runs — WARN → RATE_LIMIT → BLOCK each time):

![Slack alert](screenshots/05-slack.png)

**Email**, the same alert landing in the inbox:

![Email alert](screenshots/06-email.png)

Credentials come from environment variables (`SLACK_WEBHOOK_URL`, `ABUSEIPDB_API_KEY`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_APP_PASSWORD`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO`) picked up from a local `.env` via `compose.yaml`'s `env_file`. Each channel is independent — leave any of them unset and that channel is simply skipped, with the alert still printed to stdout.

## Limitations

- Timestamps in `auth.log` have no year, so a log line from December 31 parsed in January would get the wrong year. Documented, not fixed.
- A log line format from a different distro (`/var/log/secure` on RHEL uses the same text, but other distros vary) may not match `parse_line`'s regex at all, and would be silently skipped rather than flagged as unrecognized.
- One whitelist is global. A real deployment would probably want per-network-segment rules.
- `RATE_LIMIT` is an alert level, not an action. Building real OS-level traffic shaping (`tc`, `iptables --limit`) is out of scope here; only `BLOCK` drives a real (dry-run-by-default) firewall command.
- `FirewallResponder.expire()` exists but the CLI never calls it, so an executed block is never automatically lifted.
- `parse_line`'s regex isn't anchored to the end of the line, so a crafted username containing `from <ip> port`-like text could, in principle, misattribute an attempt to the wrong IP. Noted, not hardened.

## What I learned

The hard part wasn't detecting repeated failures, it was making the automatic response safe to leave running. A tool that blocks IPs by itself can lock out the person running it, so dry-run-by-default and a whitelist aren't optional extras, they're what makes automatic response trustworthy at all. Adding real alerting later reinforced the same lesson from a different angle: once a notifier or a reputation lookup can reach the real internet, it can also fail or time out, and a protection tool that crashes its own monitoring loop because Slack was briefly down is worse than one that just logs the failure and keeps watching. A fresh review of the finished branch caught three things that "it works in the demo" didn't: the firewall action has to run *before* the (slower, less reliable) alerting, or a stalled Slack call silently delays the one thing that actually stops the attack; a network call with no timeout isn't "best-effort," it's a hang waiting to happen; and a `.dockerignore` that forgets a new `.env` file means the image quietly ships the secrets anyway.
