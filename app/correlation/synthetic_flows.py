"""Synthetic Kubernetes network flows for developing and testing correlation.

This stands in for Cilium Hubble flow logs until live collection exists. A
flow records one observed connection between a workload (pod) and a peer IP,
and whether the connection was allowed (FORWARDED) or blocked by policy
(DROPPED).

Shape of a flow (a subset of Hubble's fields, enough to correlate on):

    {
        "src_ip":        "10.244.1.5",       # internal pod IP
        "src_workload":  "threatshield",
        "src_namespace": "threatshield",
        "dst_ip":        "203.0.113.10",      # external peer (maybe malicious)
        "dst_port":      443,
        "verdict":       "FORWARDED",          # or "DROPPED"
        "direction":     "egress",
    }
"""


def get_synthetic_flows() -> list:
    """A mix of flows: some touching known-bad IPs, some benign."""
    return [
        # threatshield egressed to a malicious IP, and it was ALLOWED - worst case
        {
            "src_ip": "10.244.1.5",
            "src_workload": "threatshield",
            "src_namespace": "threatshield",
            "dst_ip": "203.0.113.10",
            "dst_port": 443,
            "verdict": "FORWARDED",
            "direction": "egress",
        },
        # juice-shop tried to reach a malicious IP, but policy BLOCKED it
        {
            "src_ip": "10.244.2.9",
            "src_workload": "juice-shop",
            "src_namespace": "honeypot",
            "dst_ip": "198.51.100.25",
            "dst_port": 80,
            "verdict": "DROPPED",
            "direction": "egress",
        },
        # benign egress to a normal IP (no indicator should match this)
        {
            "src_ip": "10.244.1.5",
            "src_workload": "threatshield",
            "src_namespace": "threatshield",
            "dst_ip": "8.8.8.8",
            "dst_port": 53,
            "verdict": "FORWARDED",
            "direction": "egress",
        },
        # a second allowed flow to the same malicious IP (tests flow counting)
        {
            "src_ip": "10.244.1.5",
            "src_workload": "threatshield",
            "src_namespace": "threatshield",
            "dst_ip": "203.0.113.10",
            "dst_port": 8443,
            "verdict": "FORWARDED",
            "direction": "egress",
        },
    ]
