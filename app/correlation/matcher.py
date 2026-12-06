"""Correlate scored threat indicators against observed network flows.

A bare indicator risk score says "this IP is dangerous in general". Correlation
answers the question that actually matters operationally: "did any of my
workloads talk to it, and was that traffic allowed or blocked?"

The matching logic is pure and fully testable with synthetic flows (see
synthetic_flows.py). Only the *source* of real flows (Cilium Hubble) is still
to be wired in; the join below does not change when that happens.

Each correlation hit carries a WORKLOAD-SPECIFIC risk: the indicator's own
risk score scaled by traffic evidence. Traffic that was allowed through
(FORWARDED) keeps full weight; traffic that policy blocked (DROPPED) is scaled
down, because a blocked connection to a bad IP means your NetworkPolicy did its
job.
"""

# How much observed traffic evidence weighs on the indicator's own risk.
VERDICT_MULTIPLIER = {
    "FORWARDED": 1.0,   # connection was allowed -> full risk
    "DROPPED": 0.3,     # blocked by policy -> much lower, defence worked
}
DEFAULT_MULTIPLIER = 0.5


def match_flows(indicators: list, flows: list) -> list:
    """Correlate scored indicators with observed flows.

    Args:
        indicators: scored indicators (each should have 'ip' and 'risk_score';
            run correlation.risk_score.score_indicators first).
        flows: observed network flows (see synthetic_flows.get_synthetic_flows).

    Returns:
        One hit per (indicator IP, workload, namespace) seen in traffic,
        enriched with the workload, flow count, whether any flow was allowed,
        and a workload-specific risk. Sorted highest workload_risk first.
    """
    by_ip = {i["ip"]: i for i in indicators if "ip" in i}
    accumulators = {}

    for flow in flows:
        # An indicator IP is always a public peer, never a pod, so check both
        # ends: whichever end matches an indicator is the malicious peer, and
        # the other end identifies the workload involved.
        for peer_ip, workload_side in (
            (flow.get("dst_ip"), "src"),
            (flow.get("src_ip"), "dst"),
        ):
            indicator = by_ip.get(peer_ip)
            if indicator is None:
                continue

            workload = flow.get(f"{workload_side}_workload", "unknown")
            namespace = flow.get(f"{workload_side}_namespace", "unknown")
            key = (peer_ip, workload, namespace)

            acc = accumulators.setdefault(
                key,
                {
                    "indicator": indicator,
                    "workload": workload,
                    "namespace": namespace,
                    "flow_count": 0,
                    "allowed": False,
                },
            )
            acc["flow_count"] += 1
            if str(flow.get("verdict", "")).upper() == "FORWARDED":
                acc["allowed"] = True

    hits = []
    for acc in accumulators.values():
        base_risk = acc["indicator"].get("risk_score", 0)
        verdict = "FORWARDED" if acc["allowed"] else "DROPPED"
        multiplier = VERDICT_MULTIPLIER.get(verdict, DEFAULT_MULTIPLIER)
        workload_risk = round(base_risk * multiplier, 1)

        hits.append(
            {
                **acc["indicator"],
                "workload": acc["workload"],
                "namespace": acc["namespace"],
                "flow_count": acc["flow_count"],
                "traffic_allowed": acc["allowed"],
                "workload_risk": workload_risk,
            }
        )

    hits.sort(key=lambda h: h["workload_risk"], reverse=True)
    return hits
