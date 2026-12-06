from app.correlation.matcher import match_flows


def _scored(ip, risk):
    """A minimal already-scored indicator."""
    return {"ip": ip, "source": "threatfox", "risk_score": risk}


def _flow(src_ip, dst_ip, verdict, workload="threatshield", namespace="threatshield"):
    return {
        "src_ip": src_ip,
        "src_workload": workload,
        "src_namespace": namespace,
        "dst_ip": dst_ip,
        "dst_port": 443,
        "verdict": verdict,
        "direction": "egress",
    }


def test_no_flows_means_no_hits():
    assert match_flows([_scored("203.0.113.10", 90)], []) == []


def test_benign_flow_does_not_match():
    indicators = [_scored("203.0.113.10", 90)]
    flows = [_flow("10.244.1.5", "8.8.8.8", "FORWARDED")]
    assert match_flows(indicators, flows) == []


def test_allowed_traffic_keeps_full_risk():
    indicators = [_scored("203.0.113.10", 90)]
    flows = [_flow("10.244.1.5", "203.0.113.10", "FORWARDED")]
    hits = match_flows(indicators, flows)
    assert len(hits) == 1
    assert hits[0]["traffic_allowed"] is True
    assert hits[0]["workload_risk"] == 90.0          # 90 * 1.0
    assert hits[0]["workload"] == "threatshield"


def test_blocked_traffic_is_scaled_down():
    indicators = [_scored("198.51.100.25", 90)]
    flows = [_flow("10.244.2.9", "198.51.100.25", "DROPPED", workload="juice-shop")]
    hits = match_flows(indicators, flows)
    assert hits[0]["traffic_allowed"] is False
    assert hits[0]["workload_risk"] == 27.0          # 90 * 0.3


def test_allowed_outranks_blocked_for_same_base_risk():
    indicators = [_scored("203.0.113.10", 90), _scored("198.51.100.25", 90)]
    flows = [
        _flow("10.244.2.9", "198.51.100.25", "DROPPED"),
        _flow("10.244.1.5", "203.0.113.10", "FORWARDED"),
    ]
    hits = match_flows(indicators, flows)
    # sorted highest workload_risk first -> allowed one leads
    assert hits[0]["ip"] == "203.0.113.10"
    assert hits[1]["ip"] == "198.51.100.25"


def test_repeated_flows_are_counted_once_per_workload():
    indicators = [_scored("203.0.113.10", 90)]
    flows = [
        _flow("10.244.1.5", "203.0.113.10", "FORWARDED"),
        _flow("10.244.1.5", "203.0.113.10", "FORWARDED"),
    ]
    hits = match_flows(indicators, flows)
    assert len(hits) == 1
    assert hits[0]["flow_count"] == 2


def test_any_allowed_flow_marks_the_pair_allowed():
    indicators = [_scored("203.0.113.10", 90)]
    flows = [
        _flow("10.244.1.5", "203.0.113.10", "DROPPED"),
        _flow("10.244.1.5", "203.0.113.10", "FORWARDED"),
    ]
    hits = match_flows(indicators, flows)
    assert hits[0]["traffic_allowed"] is True
    assert hits[0]["workload_risk"] == 90.0
