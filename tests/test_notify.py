import json

from ssh_brute_force_detector.notify import EmailNotifier, SlackNotifier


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

    n = EmailNotifier(
        "smtp.gmail.com", 587, "me@gmail.com", "app-pw", "me@gmail.com", "me@gmail.com",
        transport=fake_transport,
    )
    n.send("BLOCK 1.2.3.4", "10 failed logins")

    host, port, username, password, message = sent[0]
    assert (host, port, username, password) == ("smtp.gmail.com", 587, "me@gmail.com", "app-pw")
    assert message["Subject"] == "BLOCK 1.2.3.4"
    assert message["To"] == "me@gmail.com"
    assert message.get_content().strip() == "10 failed logins"
