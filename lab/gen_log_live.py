"""
Append to a real, growing auth.log in real time, instead of writing it all
at once like gen_log.py. Used for the live-escalation demo: an admin typo
(whitelisted) lands immediately, then one attacker failure every 2 real
seconds so a polling sshguard process crosses WARN (3rd), RATE_LIMIT (5th),
and BLOCK (10th) at visibly different moments.
"""
import sys
import time
from datetime import datetime
from pathlib import Path

LOG_PATH = Path("/var/log/auth.log")
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)


def write(line: str) -> None:
    with LOG_PATH.open("a") as handle:
        handle.write(line + "\n")
        handle.flush()


def failed(user: str, ip: str, seq: int) -> str:
    now = datetime.now().strftime("%b %e %H:%M:%S")
    return f"{now} host sshd[1000]: Failed password for {user} from {ip} port 4{seq:03d} ssh2"


def accepted(user: str, ip: str, seq: int) -> str:
    now = datetime.now().strftime("%b %e %H:%M:%S")
    return f"{now} host sshd[1000]: Accepted password for {user} from {ip} port 4{seq:03d} ssh2"


def main() -> int:
    write(failed("deploy", "10.0.0.9", 0))
    write(failed("deploy", "10.0.0.9", 1))
    write(accepted("deploy", "10.0.0.9", 2))
    print("wrote admin typo + login (10.0.0.9, whitelisted)")

    usernames = ["root", "admin", "test", "ubuntu", "oracle", "pi", "postgres", "mysql", "ftp", "guest", "www", "git"]
    for i, user in enumerate(usernames):
        time.sleep(2)
        write(failed(user, "203.0.113.50", i + 3))
        print(f"wrote attacker attempt {i + 1}/{len(usernames)} ({user}@203.0.113.50)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
