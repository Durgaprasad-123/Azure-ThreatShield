from app.correlation.honeypot_intel import indicators_from_honeypot_flows
from app.correlation.hubble import parse_hubble_output

# One external visitor hitting juice-shop, and one internal pod-to-pod flow.
# 45.33.32.156 is a real globally-routable IP (passes is_global); the
# 10.244.x addresses are internal pod IPs (rejected as non-public).
SAMPLE = """
{"flow":{"IP":{"source":"45.33.32.156","destination":"10.244.2.9"},"source":{},"destination":{"namespace":"honeypot","pod_name":"juice-shop-abc","workloads":[{"name":"juice-shop"}]},"l4":{"TCP":{"destination_port":3000}},"verdict":"FORWARDED","traffic_direction":"INGRESS"}}
{"flow":{"IP":{"source":"10.244.1.5","destination":"10.244.1.6"},"source":{"namespace":"threatshield","workloads":[{"name":"threatshield"}]},"destination":{"namespace":"threatshield","workloads":[{"name":"threatshield"}]},"l4":{"TCP":{"destination_port":8000}},"verdict":"FORWARDED","traffic_direction":"EGRESS"}}
not-json-banner-line
"""


def test_parse_skips_noise_and_maps_fields():
    flows = parse_hubble_output(SAMPLE)
    assert len(flows) == 2  # banner line ignored
    visitor = flows[0]
    assert visitor["src_ip"] == "45.33.32.156"
    assert visitor["dst_workload"] == "juice-shop"
    assert visitor["dst_namespace"] == "honeypot"
    assert visitor["dst_port"] == 3000
    assert visitor["verdict"] == "FORWARDED"


def test_external_visitor_becomes_indicator():
    flows = parse_hubble_output(SAMPLE)
    indicators = indicators_from_honeypot_flows(flows)
    assert len(indicators) == 1
    ind = indicators[0]
    assert ind["ip"] == "45.33.32.156"
    assert ind["threat_type"] == "honeypot_interaction"
    assert ind["source"] == "honeypot"


def test_internal_pod_ip_is_not_an_indicator():
    # the threatshield->threatshield flow is internal; never an indicator
    flows = parse_hubble_output(SAMPLE)
    ips = {i["ip"] for i in indicators_from_honeypot_flows(flows)}
    assert "10.244.1.5" not in ips


def test_empty_input():
    assert parse_hubble_output("") == []
    assert indicators_from_honeypot_flows([]) == []
