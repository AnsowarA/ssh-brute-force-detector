import json
from unittest.mock import patch

from ssh_brute_force_detector.reputation import (
    AbuseIPDBClient,
    ReputationResult,
    _default_fetch,
)


def test_check_parses_abuse_score_and_reports():
    def fake_fetch(url, api_key):
        assert "203.0.113.50" in url
        assert api_key == "test-key"
        body = {"data": {"abuseConfidenceScore": 87, "totalReports": 42}}
        return json.dumps(body).encode()

    client = AbuseIPDBClient("test-key", fetch=fake_fetch)
    result = client.check("203.0.113.50")

    assert result == ReputationResult(abuse_score=87, total_reports=42)


def test_default_fetch_passes_a_timeout():
    with patch("ssh_brute_force_detector.reputation.urllib.request.urlopen") as urlopen:
        urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
        _default_fetch("https://api.abuseipdb.com/api/v2/check?ipAddress=1.2.3.4", "k")

    assert urlopen.call_args.kwargs.get("timeout") == 10
