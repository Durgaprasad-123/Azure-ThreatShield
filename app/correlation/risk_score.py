"""Risk scoring for threat indicators.

Each indicator is scored on its own (no cluster data needed) by combining
three signals into a single 0-100 risk score:

    risk = confidence_factor * threat_type_factor * recency_factor

Signals are multiplied, not added: any weak signal (stale date, low
confidence) drags the score down, so a weeks-old low-confidence hit never
ranks as critical.
"""

from datetime import UTC, datetime

# Tune these weights as you learn which threat types matter most to you.
THREAT_TYPE_WEIGHTS = {
    "botnet_cc": 1.0,          # command-and-control = worst case
    "c2_server": 1.0,
    "payload_delivery": 0.8,
    "malware_download": 0.8,
    "phishing": 0.6,
}
DEFAULT_TYPE_WEIGHT = 0.5      # unknown type -> middle ground, never 0

# ThreatFox first_seen looks like "2026-11-30 12:00:00 UTC".
# If the real format differs, this is the one line to adjust.
_FIRST_SEEN_FORMAT = "%Y-%m-%d %H:%M:%S %Z"


def _confidence_factor(confidence) -> float:
    """0-100 source confidence normalised to 0.0-1.0."""
    try:
        return max(0.0, min(1.0, confidence / 100))
    except (TypeError, ValueError):
        return 0.0


def _type_factor(threat_type) -> float:
    """Weight for the indicator's threat type; unknown types get a mid weight."""
    return THREAT_TYPE_WEIGHTS.get(threat_type, DEFAULT_TYPE_WEIGHT)


def _recency_factor(first_seen, half_life_days: int = 14) -> float:
    """Exponential decay: today ~1.0, 14 days ~0.5, 28 days ~0.25.

    A bad or missing date returns a neutral 0.5 rather than crashing the
    whole batch.
    """
    try:
        seen = datetime.strptime(first_seen, _FIRST_SEEN_FORMAT)
        seen = seen.replace(tzinfo=UTC)
    except (ValueError, TypeError):
        return 0.5

    age_days = (datetime.now(UTC) - seen).days
    if age_days < 0:
        age_days = 0  # guard against clock skew / future timestamps
    return 0.5 ** (age_days / half_life_days)


def _severity(risk: float) -> str:
    """Translate a 0-100 score into a human-readable band."""
    if risk >= 75:
        return "critical"
    if risk >= 50:
        return "high"
    if risk >= 25:
        return "medium"
    return "low"


def score_indicator(indicator: dict) -> dict:
    """Return a copy of the indicator with risk_score and severity added."""
    score = (
        _confidence_factor(indicator.get("confidence"))
        * _type_factor(indicator.get("threat_type"))
        * _recency_factor(indicator.get("first_seen"))
    )
    risk = round(score * 100, 1)
    return {**indicator, "risk_score": risk, "severity": _severity(risk)}


def score_indicators(indicators: list) -> list:
    """Score every indicator and return them sorted highest risk first."""
    scored = [score_indicator(i) for i in indicators]
    scored.sort(key=lambda i: i["risk_score"], reverse=True)
    return scored
