"""Parse Hubble flow logs into the flow dict the matcher expects.

This replaces synthetic_flows as the real data source once ACNS/Hubble is
enabled on the cluster. Feed it the output of:

    hubble observe --namespace honeypot --output jsonpb

Each line of that output is one flow. parse_hubble_output turns the whole
blob into a list of flow dicts shaped exactly like synthetic_flows, so the
matcher and honeypot_intel consume them unchanged.
"""

import json


def _endpoint_identity(endpoint):
    """Return (workload, namespace) for a Hubble source/destination endpoint.

    An external peer (your visitor) has no namespace or workload, so it falls
    back to 'external'.
    """
    endpoint = endpoint or {}
    namespace = endpoint.get("namespace") or "external"
    workloads = endpoint.get("workloads") or []
    if workloads:
        workload = workloads[0].get("name") or "unknown"
    else:
        workload = endpoint.get("pod_name") or "external"
    return workload, namespace


def parse_hubble_flow(obj):
    """Map one Hubble flow object to our flow dict, or None if it has no IPs."""
    flow = obj.get("flow", obj)  # jsonpb wraps each flow under "flow"
    ip = flow.get("IP") or {}
    src_ip = ip.get("source")
    dst_ip = ip.get("destination")
    if not src_ip or not dst_ip:
        return None

    src_workload, src_namespace = _endpoint_identity(flow.get("source"))
    dst_workload, dst_namespace = _endpoint_identity(flow.get("destination"))

    l4 = flow.get("l4") or {}
    tcp = l4.get("TCP") or {}
    udp = l4.get("UDP") or {}
    dst_port = tcp.get("destination_port") or udp.get("destination_port")

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_workload": src_workload,
        "src_namespace": src_namespace,
        "dst_workload": dst_workload,
        "dst_namespace": dst_namespace,
        "dst_port": dst_port,
        "verdict": flow.get("verdict", ""),
        "direction": (flow.get("traffic_direction") or "").lower(),
    }


def parse_hubble_output(raw):
    """Parse newline-delimited Hubble JSON into a list of flow dicts."""
    flows = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue  # skip non-JSON lines (banners, warnings)
        parsed = parse_hubble_flow(obj)
        if parsed:
            flows.append(parsed)
    return flows
