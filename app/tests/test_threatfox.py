"""Tests for the ThreatFox collector.

Network calls are mocked, so these run offline and deterministically.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from app.collector import threatfox


def _response(json_data=None, raise_for_status=None, json_exc=None):
    """Build a fake requests.Response."""
    resp = MagicMock()
    resp.raise_for_status.side_effect = raise_for_status
    if json_exc is not None:
        resp.json.side_effect = json_exc
    else:
        resp.json.return_value = json_data
    return resp


def test_missing_api_key_raises(monkeypatch):
    monkeypatch.delenv("THREATFOX_API_KEY", raising=False)
    with pytest.raises(ValueError):
        threatfox.fetch_threatfox_indicators()


def test_request_exception_becomes_runtimeerror(monkeypatch):
    monkeypatch.setenv("THREATFOX_API_KEY", "key")
    with (
        patch(
            "app.collector.threatfox.requests.post",
            side_effect=requests.exceptions.ConnectionError("down"),
        ),
        pytest.raises(RuntimeError),
    ):
        threatfox.fetch_threatfox_indicators()


def test_invalid_json_becomes_runtimeerror(monkeypatch):
    monkeypatch.setenv("THREATFOX_API_KEY", "key")
    resp = _response(json_exc=ValueError("bad json"))
    with (
        patch("app.collector.threatfox.requests.post", return_value=resp),
        pytest.raises(RuntimeError),
    ):
        threatfox.fetch_threatfox_indicators()


def test_non_dict_response_raises_typeerror(monkeypatch):
    monkeypatch.setenv("THREATFOX_API_KEY", "key")
    resp = _response(json_data=["not", "a", "dict"])
    with (
        patch("app.collector.threatfox.requests.post", return_value=resp),
        pytest.raises(TypeError),
    ):
        threatfox.fetch_threatfox_indicators()


def test_query_status_not_ok_raises_runtimeerror(monkeypatch):
    monkeypatch.setenv("THREATFOX_API_KEY", "key")
    resp = _response(json_data={"query_status": "error"})
    with (
        patch("app.collector.threatfox.requests.post", return_value=resp),
        pytest.raises(RuntimeError),
    ):
        threatfox.fetch_threatfox_indicators()


def test_data_not_list_raises_typeerror(monkeypatch):
    monkeypatch.setenv("THREATFOX_API_KEY", "key")
    resp = _response(json_data={"query_status": "ok", "data": {"x": 1}})
    with (
        patch("app.collector.threatfox.requests.post", return_value=resp),
        pytest.raises(TypeError),
    ):
        threatfox.fetch_threatfox_indicators()


def test_valid_and_filtered_indicators(monkeypatch):
    """One IPv4 and one bracketed IPv6 survive; everything else is filtered."""
    monkeypatch.setenv("THREATFOX_API_KEY", "key")
    data = {
        "query_status": "ok",
        "data": [
            # valid IPv4
            {
                "ioc_type": "ip:port",
                "ioc": "1.2.3.4:443",
                "confidence_level": 90,
                "threat_type": "botnet_cc",
                "first_seen": "2026-01-01 00:00:00 UTC",
            },
            # valid bracketed IPv6
            {
                "ioc_type": "ip:port",
                "ioc": "[2001:db8::1]:8080",
                "confidence_level": 50,
            },
            # not a dict
            "junk",
            # wrong ioc_type
            {"ioc_type": "domain", "ioc": "evil.example"},
            # ioc not a string
            {"ioc_type": "ip:port", "ioc": 12345, "confidence_level": 90},
            # invalid port (> 65535)
            {"ioc_type": "ip:port", "ioc": "5.6.7.8:70000", "confidence_level": 80},
            # confidence is a bool -> rejected
            {"ioc_type": "ip:port", "ioc": "9.9.9.9:53", "confidence_level": True},
            # confidence out of range -> rejected
            {"ioc_type": "ip:port", "ioc": "8.8.8.8:53", "confidence_level": 200},
            # malformed ioc (no colon) -> unpack ValueError -> skipped
            {"ioc_type": "ip:port", "ioc": "nocolon", "confidence_level": 60},
        ],
    }
    resp = _response(json_data=data)
    with patch("app.collector.threatfox.requests.post", return_value=resp):
        out = threatfox.fetch_threatfox_indicators()

    ips = {i["ip"] for i in out}
    assert ips == {"1.2.3.4", "2001:db8::1"}
    ipv4 = next(i for i in out if i["ip"] == "1.2.3.4")
    assert ipv4["port"] == 443
    assert ipv4["source"] == "threatfox"
    assert ipv4["confidence"] == 90


def test_empty_data_returns_empty_list(monkeypatch):
    monkeypatch.setenv("THREATFOX_API_KEY", "key")
    resp = _response(json_data={"query_status": "ok", "data": []})
    with patch("app.collector.threatfox.requests.post", return_value=resp):
        assert threatfox.fetch_threatfox_indicators() == []
