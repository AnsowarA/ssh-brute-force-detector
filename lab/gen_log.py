"""Write a synthetic auth.log: one admin typo, then an attack, to a file."""
from datetime import datetime, timedelta
from pathlib import Path

start = datetime(2026, 1, 5, 10, 0, 0)
lines: list[str] = []

def failed(t, user, ip):
    lines.append(f"{t.strftime('%b %e %H:%M:%S')} host sshd[1000]: Failed password for {user} from {ip} port 4{len(lines):03d} ssh2")

def accepted(t, user, ip):
    lines.append(f"{t.strftime('%b %e %H:%M:%S')} host sshd[1000]: Accepted password for {user} from {ip} port 4{len(lines):03d} ssh2")

# The admin, from a whitelisted IP, mistypes their password twice then gets in.
failed(start, "deploy", "10.0.0.9")
failed(start + timedelta(seconds=2), "deploy", "10.0.0.9")
accepted(start + timedelta(seconds=5), "deploy", "10.0.0.9")

# An attacker tries 10 usernames from one IP within the window — enough to
# cross every escalation tier (WARN at 3, RATE_LIMIT at 5, BLOCK at 10).
for i, user in enumerate(
    ["root", "admin", "test", "ubuntu", "oracle", "pi", "postgres", "mysql", "ftp", "guest"]
):
    failed(start + timedelta(minutes=1, seconds=i * 3), user, "203.0.113.50")

Path("/var/log").mkdir(parents=True, exist_ok=True)
Path("/var/log/auth.log").write_text("\n".join(lines) + "\n")
print(f"wrote {len(lines)} lines to /var/log/auth.log")
