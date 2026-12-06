from app.remediation.blocklist import build_blocklist_policy, cidrs_from_findings


def test_cidrs_dedupes_and_adds_prefix():
    findings = [
        {"ip": "45.33.32.156"},
        {"ip": "45.33.32.156"},   # duplicate
        {"ip": "150.129.158.251"},
    ]
    assert cidrs_from_findings(findings) == ["150.129.158.251/32", "45.33.32.156/32"]


def test_cidrs_skips_bad_ip():
    assert cidrs_from_findings([{"ip": "not-an-ip"}, {"ip": "8.8.8.8"}]) == ["8.8.8.8/32"]


def test_cidrs_empty():
    assert cidrs_from_findings([]) == []


def test_build_blocklist_policy_shape():
    policy = build_blocklist_policy(["8.8.8.8/32", "1.1.1.1/32"])
    assert policy["kind"] == "CiliumClusterwideNetworkPolicy"
    assert policy["spec"]["endpointSelector"] == {}
    assert policy["spec"]["egressDeny"][0]["toCIDR"] == ["1.1.1.1/32", "8.8.8.8/32"]


def test_build_blocklist_policy_dedupes():
    policy = build_blocklist_policy(["8.8.8.8/32", "8.8.8.8/32"])
    assert policy["spec"]["egressDeny"][0]["toCIDR"] == ["8.8.8.8/32"]


def test_build_blocklist_policy_is_pure_denylist():
    # Must NOT enable default-deny, or it blocks all egress (incl. DNS) cluster-wide.
    policy = build_blocklist_policy(["8.8.8.8/32"])
    assert policy["spec"]["enableDefaultDeny"] == {"egress": False, "ingress": False}