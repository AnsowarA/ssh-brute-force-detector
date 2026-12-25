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
