# SSH Brute Force Detector

Watch an SSH log, spot a brute-force attack, and generate (optionally run) the firewall command to block it — without ever blocking an admin who just mistyped a password.

> [!NOTE]
> This project's brief, [SSH.Brute.Force.Detector.md](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/SYNOPSES/beginner/SSH.Brute.Force.Detector.md), came from CarterPerez-dev's Cybersecurity-Projects, but it's a description with no source code attached. Everything in `ssh_brute_force_detector/`, `tests/` and `lab/` is code I wrote from that brief.

## Run it

```bash
docker build -t ssh-brute-force-lab .
docker run --rm ssh-brute-force-lab pytest -q           # 19 tests
docker run --rm -v "$(pwd)/lab:/lab" ssh-brute-force-lab sh -c \
  "python /lab/gen_log.py && sshguard --log-file /var/log/auth.log --whitelist 10.0.0.9 --once"
```

Add `--execute` to actually run the block command. Without it, every alert is dry-run only: the command is printed, never run. The lab never touches a real firewall — see "Safety" below.

## How it decides

| Step | File |
|---|---|
| Parse `sshd`'s log lines into structured events | `detector.py` → `parse_line` |
| Count failures per IP in a sliding time window | `detector.py` → `BruteForceDetector` |
| Skip whitelisted IPs, never clear a streak on one lucky success | `detector.py` → `feed` |
| Turn an alert into a firewall command, dry-run by default | `firewall.py` → `FirewallResponder` |
| Follow a growing log file, survive log rotation | `tailer.py` → `LogTailer` |

## A realistic run

The synthetic log has an admin at `10.0.0.9` who mistypes their password twice then gets in, and an attacker at `203.0.113.50` who tries 7 different usernames. With `10.0.0.9` whitelisted:

**Dry run**, nothing executed:

![Dry run](screenshots/02-dryrun.png)

**Executed**, with a fake `iptables` on `PATH` standing in for the real one:

![Executed](screenshots/03-executed.png)

The admin's two failures never produced an alert. The attacker's 5th attempt did, and the command went to the fake script (`lab/fake_iptables.sh`), never a real firewall table.

## Tests

![Tests](screenshots/01-tests.png)

19 tests cover: log line parsing, the sliding window (old failures age out), whitelisting, that one alert fires per attack rather than one per attempt after the threshold, dry-run vs. executed, idempotent blocking, auto-unblock after a duration, and log rotation in the tailer.

## Safety

- `FirewallResponder` defaults to dry-run. `--execute` is required to run anything.
- The demo points the fake `iptables` script at `PATH` ahead of any real one, so even `--execute` never reaches the host firewall.
- I did not run this against a real server's `/var/log/auth.log` or a real firewall. Doing that on a machine you don't own, or without saying so to whoever manages it, is unauthorized monitoring.

## Not built (yet)

The brief also asks for email/Slack alerting, an IP reputation database, and multi-stage escalation (warn, then rate-limit, then block). I built the detection and response core first; those are natural next additions.

## Limitations

- Timestamps in `auth.log` have no year, so a log line from December 31 parsed in January would get the wrong year. Documented, not fixed.
- A log line format from a different distro (`/var/log/secure` on RHEL uses the same text, but other distros vary) may not match `parse_line`'s regex at all, and would be silently skipped rather than flagged as unrecognized.
- One whitelist is global. A real deployment would probably want per-network-segment rules.

## What I learned

The hard part wasn't detecting repeated failures, it was making the automatic response safe to leave running. A tool that blocks IPs by itself can lock out the person running it, so dry-run-by-default and a whitelist aren't optional extras, they're what makes automatic response trustworthy at all.
