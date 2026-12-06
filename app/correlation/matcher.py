VERDICT_MULTIPLIER = {
    "FORWARDED": 1.0,  # connection was allowed -> full risk
    "DROPPED": 0.3,  # blocked by policy -> much lower, defence worked
}
DEFAULT_MULTIPLIER = 0.5


def match_flows(indicators: list, flows: list) -> list:
    by_ip = {i["ip"]: i for i in indicators if "ip" in i}
    accumulators = {}

    for flow in flows:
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
