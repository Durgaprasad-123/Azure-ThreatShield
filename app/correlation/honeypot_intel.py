"""Turn honeypot visitors into threat indicators.

A honeypot has no legitimate users: any external IP that connects to it is
suspicious by definition. This promotes every public source IP seen reaching
the honeypot namespace into a scored-ready indicator, which then flows through
risk_score and the correlation matcher like any other indicator.
"""

from datetime import UTC, datetime

from app.collector.validator import is_valid_public_ip

# Routable-but-benign infrastructure IPs that will show up in honeypot traffic
# yet are not visitors. 168.63.129.16 is Azure's platform "magic" IP used for
# load-balancer health probes and host services - it pings constantly, so it
# must never be promoted to a threat indicator.
EXCLUDED_IPS = {"168.63.129.16"}


def indicators_from_honeypot_flows(
    flows, honeypot_namespace="honeypot", confidence=85
):
    """Build indicators from external IPs that connected into the honeypot.

    Args:
        flows: flow dicts (from hubble.parse_hubble_output).
        honeypot_namespace: the namespace whose inbound traffic is suspicious.
        confidence: confidence to assign (honeypot hits are high-signal).

    Returns:
        One indicator per unique external IP seen hitting the honeypot.
    """
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    indicators = {}

    for flow in flows:
        if flow.get("dst_namespace") != honeypot_namespace:
            continue  # only inbound-to-honeypot traffic
        ext_ip = flow.get("src_ip")
        if not ext_ip or not is_valid_public_ip(ext_ip):
            continue  # ignore internal/pod IPs; only real external visitors
        if ext_ip in EXCLUDED_IPS:
            continue  # skip Azure platform / health-probe infrastructure
        if ext_ip not in indicators:
            indicators[ext_ip] = {
                "ip": ext_ip,
                "port": flow.get("dst_port"),
                "source": "honeypot",
                "confidence": confidence,
                "threat_type": "honeypot_interaction",
                "first_seen": now,
            }

    return list(indicators.values())