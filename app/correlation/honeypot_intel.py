from datetime import UTC, datetime

from app.collector.validator import is_valid_public_ip

EXCLUDED_IPS = {"168.63.129.16"}


def indicators_from_honeypot_flows(flows, honeypot_namespace="honeypot", confidence=85):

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
