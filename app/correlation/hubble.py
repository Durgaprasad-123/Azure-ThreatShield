import json


def _endpoint_identity(endpoint):
    endpoint = endpoint or {}
    namespace = endpoint.get("namespace") or "external"
    workloads = endpoint.get("workloads") or []
    if workloads:
        workload = workloads[0].get("name") or "unknown"
    else:
        workload = endpoint.get("pod_name") or "external"
    return workload, namespace


def parse_hubble_flow(obj):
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
