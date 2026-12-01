"""Correlation of threat indicators against observed workload network activity.

STUB — not implemented yet.

Correlation needs Kubernetes network flow data (e.g. Cilium Hubble flow logs)
to match threat IPs against what the workloads are actually talking to. That
collection does not exist in the repo yet, so there is nothing to match
against. Build the Hubble flow collection first, then implement match_flows()
here to join flows with scored indicators.
"""


def match_flows(indicators: list, flows: list) -> list:
    """Match scored indicators against observed network flows.

    Args:
        indicators: scored threat indicators (see correlation.risk_score).
        flows: observed egress/ingress flows from the cluster (Hubble).

    Returns:
        indicators that were seen in actual cluster traffic.

    Raises:
        NotImplementedError: until Hubble flow collection is in place.
    """
    raise NotImplementedError(
        "Correlation requires Kubernetes flow collection (Hubble), "
        "which is not yet implemented."
    )