# SSH Brute Force Detector — Real-Time Protection Design

## Intent and why

The detector currently reads a static log once (`--once`) and fires a single
dry-run-by-default firewall command at one fixed threshold. The goal is to
turn it into something that behaves like a real, always-on protection
service: it watches a growing log continuously, escalates its response as an
attack gets worse instead of jumping straight to one action, and actually
notifies a human (Slack + email) and checks the attacking IP's reputation
(AbuseIPDB) — using real credentials, not stand-ins, because the user wants
the demo to be real.

## Goals

- Continuous operation: already possible (`cli.py` polls forever unless
  `--once` is passed) — the only gap is that the demo has never exercised it
  against a log file that grows in real time.
- Multi-tier escalation per IP: `NONE → WARN → RATE_LIMIT → BLOCK`, each tier
  needing more failures than the last, with a time-based cooldown that lets
  an IP de-escalate back to `NONE` if it stops attacking.
- Real Slack message and real email sent when an IP escalates.
- Real AbuseIPDB lookup on escalation, included in the alert.
- All three credentials (Slack webhook, Gmail app password, AbuseIPDB key)
  already live in a local `.env`, git-ignored.

## Non-goals / anti-goals

- No actual OS-level rate limiting is implemented for the `RATE_LIMIT` tier.
  It is a distinct alert level; only `BLOCK` drives a real (dry-run-by-default)
  firewall command, exactly as today. Building real traffic shaping (`tc`,
  iptables `--limit`) is out of scope and documented as a limitation.
- No change to the existing single-alert behavior that `BruteForceDetector`
  and `FirewallResponder` already have and are tested against — the new
  escalation logic is additive, not a rewrite of that core.
- Not building a generic plugin system for arbitrary notifiers. Slack and
  email are the two the user asked for; a `Notifier` protocol exists so they
  are interchangeable in tests, not so a third kind can be added without code.

## Constraints

- No real network call may run during `pytest`. Every component that talks
  to Slack, SMTP, or AbuseIPDB takes an injectable transport, defaulted to
  the real implementation in production and swapped for a fake in tests —
  the same pattern `FirewallResponder.runner` already uses.
- No new third-party dependency. Slack (plain HTTPS POST), SMTP, and the
  AbuseIPDB HTTP GET are all reachable with the standard library
  (`urllib.request`, `smtplib`, `email.message`). The project has zero
  dependencies today; stay that way.
- Credentials are read from environment variables only (`SLACK_WEBHOOK_URL`,
  `ABUSEIPDB_API_KEY`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`,
  `SMTP_APP_PASSWORD`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO`), never CLI flags,
  so they never show up in shell history or `docker inspect`. Each is
  optional independently: if unset, that channel is simply not used and the
  alert still prints to stdout.

## Approaches considered (agreed in conversation)

1. **Fake every external call for the demo** (original proposal) — safest,
   but the user explicitly asked for everything real. Rejected.
2. **Real Slack/email/AbuseIPDB, wired through an injectable transport so
   tests never hit the network** (chosen) — real behavior in the demo,
   deterministic/offline tests.
3. **Real calls with no test seam at all** — would make `pytest` flaky and
   network-dependent, and risks spamming the real Slack channel/inbox on
   every test run. Rejected.

## The how (already decided)

- `EscalationTracker` (new) does its own per-IP bookkeeping on top of
  `BruteForceDetector.current_count(ip)` (new method, additive) — it does not
  replace or change `BruteForceDetector.feed`.
- `Notifier` implementations (`SlackNotifier`, `EmailNotifier`) each take a
  `transport` callable defaulting to the real stdlib call.
- `AbuseIPDBClient` takes a `fetch` callable the same way.
- CLI wires these together: on every tier change, look up reputation (if
  configured), send to every configured notifier, and only on `BLOCK` call
  the existing `FirewallResponder` (unchanged behavior/flag: `--execute`).

## Left to the implementer

- Exact Slack/AbuseIPDB JSON field names (small, look them up) — not a
  design decision, just API shape.
- Wording of the alert message text.
- Exact live-demo log generator pacing (seconds between lines) as long as it
  visibly crosses all three tiers in well under a minute for the screenshots.
