"""Tests for the FastAPI endpoints in app.api.main.

fetch_threatfox_indicators is patched at its import site in app.api.main,
so no network call is made; the route logic itself is exercised end to end.
"""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api.main import app

client = TestClient(app)

# Indicators carry every key the downstream helpers need
# (remove_duplicates requires ip/port/source/threat_type).
SAMPLE = [
    {
        "ip": "1.2.3.4",
        "port": 443,
        "source": "threatfox",
        "threat_type": "botnet_cc",
        "confidence": 90,
        "first_seen": "2026-12-01 00:00:00 UTC",
    },
    {
        "ip": "5.6.7.8",
        "port": 80,
        "source": "threatfox",
        "threat_type": "phishing",
        "confidence": 70,
        "first_seen": "2026-12-01 00:00:00 UTC",
    },
]

TARGET = "app.api.main.fetch_threatfox_indicators"


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy"
    assert body["service"] == "Azure-threatshield"


def test_live_ok():
    with patch(TARGET, return_value=SAMPLE):
        r = client.get("/indicators/live")
    assert r.status_code == 200
    assert r.json()["total_count"] == 2


def test_live_upstream_down_returns_503():
    with patch(TARGET, side_effect=RuntimeError("upstream down")):
        r = client.get("/indicators/live")
    assert r.status_code == 503


def test_validated_ok():
    with patch(TARGET, return_value=SAMPLE):
        r = client.get("/indicators/validated")
    assert r.status_code == 200
    body = r.json()
    assert "total_count" in body
    assert "duplicates_removed" in body


def test_validated_error_returns_503():
    with patch(TARGET, side_effect=TypeError("bad data")):
        r = client.get("/indicators/validated")
    assert r.status_code == 503


def test_scored_ok():
    with patch(TARGET, return_value=SAMPLE):
        r = client.get("/indicators/scored")
    assert r.status_code == 200
    assert "indicators" in r.json()


def test_scored_error_returns_503():
    with patch(TARGET, side_effect=RuntimeError):
        r = client.get("/indicators/scored")
    assert r.status_code == 503


def test_correlated_ok():
    with patch(TARGET, return_value=SAMPLE):
        r = client.get("/indicators/correlated")
    assert r.status_code == 200
    assert r.json()["flow_source"] == "synthetic"


def test_correlated_error_returns_503():
    with patch(TARGET, side_effect=RuntimeError):
        r = client.get("/indicators/correlated")
    assert r.status_code == 503
