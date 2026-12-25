"""
ssh_brute_force_detector/notify.py

Send an escalation alert to a human: a Slack message, an email, or both.

Each notifier takes an injectable `transport`. In production it is a real
HTTPS POST (Slack) or a real SMTP send (email). In tests it is a fake that
records the call instead of reaching the network, so the test suite never
depends on, or spams, a real Slack channel or inbox.
"""

from __future__ import annotations

import json
import smtplib
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Protocol


class Notifier(Protocol):
    def send(self, subject: str, body: str) -> None: ...


def _default_slack_transport(url: str, payload_bytes: bytes) -> None:
    request = urllib.request.Request(
        url, data=payload_bytes, headers={"Content-Type": "application/json"}
    )
    urllib.request.urlopen(request)  # noqa: S310 - webhook URL is operator-supplied


@dataclass
class SlackNotifier:
    webhook_url: str
    transport: Callable[[str, bytes], None] = _default_slack_transport

    def send(self, subject: str, body: str) -> None:
        payload = json.dumps({"text": f"*{subject}*\n{body}"}).encode("utf-8")
        self.transport(self.webhook_url, payload)


def _default_smtp_transport(
    host: str, port: int, username: str, password: str, message: EmailMessage
) -> None:
    with smtplib.SMTP(host, port) as smtp:
        smtp.starttls()
        smtp.login(username, password)
        smtp.send_message(message)


@dataclass
class EmailNotifier:
    host: str
    port: int
    username: str
    app_password: str
    from_addr: str
    to_addr: str
    transport: Callable[[str, int, str, str, EmailMessage], None] = _default_smtp_transport

    def send(self, subject: str, body: str) -> None:
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = self.from_addr
        message["To"] = self.to_addr
        message.set_content(body)
        self.transport(self.host, self.port, self.username, self.app_password, message)
