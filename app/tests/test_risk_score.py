from datetime import datetime, timedelta, timezone

from app.correlation.risk_score import score_indicator, score_indicators


def _now_str(days_ago: int = 0) -> str:
    """A ThreatFox-style timestamp N days in the past (default: now)."""
    moment = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _indicator(**overrides) -> dict:
    """A baseline valid indicator; override any field per test."""
    base = {
        "ip": "203.0.113.10",
        "port": 443,
        "source": "threatfox",
        "confidence": 90,
        "threat_type": "botnet_cc",
        "first_seen": _now_str(),
    }
    base.update(overrides)
    return base


def test_high_signal_is_critical():
    result = score_indicator(_indicator())
    assert result["risk_score"] >= 75
    assert result["severity"] == "critical"


def test_recent_scores_higher_than_old():
    recent = score_indicator(_indicator(first_seen=_now_str(0)))
    old = score_indicator(_indicator(first_seen=_now_str(60)))
    assert recent["risk_score"] > old["risk_score"]


def test_higher_confidence_scores_higher():
    high = score_indicator(_indicator(confidence=90))
    low = score_indicator(_indicator(confidence=30))
    assert high["risk_score"] > low["risk_score"]


def test_unknown_threat_type_does_not_crash():
    result = score_indicator(_indicator(threat_type="something_new"))
    assert 0 <= result["risk_score"] <= 100


def test_bad_first_seen_does_not_crash():
    result = score_indicator(_indicator(first_seen="not-a-date"))
    assert 0 <= result["risk_score"] <= 100


def test_missing_first_seen_does_not_crash():
    indicator = _indicator()
    del indicator["first_seen"]
    result = score_indicator(indicator)
    assert 0 <= result["risk_score"] <= 100


def test_output_preserves_fields_and_adds_score():
    result = score_indicator(_indicator())
    assert result["ip"] == "203.0.113.10"
    assert result["port"] == 443
    assert "risk_score" in result
    assert "severity" in result


def test_score_indicators_sorts_highest_first():
    indicators = [
        _indicator(confidence=30, first_seen=_now_str(0)),
        _indicator(confidence=90, first_seen=_now_str(0)),
        _indicator(confidence=60, first_seen=_now_str(0)),
    ]
    scored = score_indicators(indicators)
    scores = [i["risk_score"] for i in scored]
    assert scores == sorted(scores, reverse=True)


def test_score_indicators_empty_list():
    assert score_indicators([]) == []