"""Honeypot -> intel -> correlation demo.

Reads Hubble flow JSON (from a file argument or stdin), promotes honeypot
visitors into suspicious indicators, scores them, correlates them against the
same flows, and prints the workload-specific risk findings.

Usage:
    hubble observe --namespace honeypot --output jsonpb > flows.json
    python scripts/honeypot_demo.py flows.json
    # or:  hubble observe ... --output jsonpb | python scripts/honeypot_demo.py
"""

import sys

from app.correlation.honeypot_intel import indicators_from_honeypot_flows
from app.correlation.hubble import parse_hubble_output
from app.correlation.matcher import match_flows
from app.correlation.risk_score import score_indicators


def main():
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as fh:
            raw = fh.read()
    else:
        raw = sys.stdin.read()

    flows = parse_hubble_output(raw)
    indicators = indicators_from_honeypot_flows(flows)
    scored = score_indicators(indicators)
    hits = match_flows(scored, flows)

    print(f"Flows parsed:          {len(flows)}")
    print(f"Honeypot visitors:     {len(indicators)} (promoted to indicators)")
    print(f"Correlated findings:   {len(hits)}\n")

    if not hits:
        print("No external visitors correlated yet. Has anyone hit the honeypot?")
        return

    for h in hits:
        print(
            f"  {h['ip']:16} -> {h['workload']}/{h['namespace']}  "
            f"allowed={h['traffic_allowed']}  flows={h['flow_count']}  "
            f"risk={h['risk_score']} -> workload_risk={h['workload_risk']}  "
            f"[{h['severity']}]"
        )


if __name__ == "__main__":
    main()
