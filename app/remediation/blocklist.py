"""Turn correlation findings into a Cilium egress blocklist policy.

When correlation flags suspicious IPs (e.g. anything that hit the honeypot),
the remediation is to stop every workload in the cluster from egressing to
those IPs. Cilium's `egressDeny` is a deny-list that overrides allow rules, so
a single CiliumClusterwideNetworkPolicy acts as a surgical blocklist without
changing any existing allow policy.

The output is a plain dict (and its YAML) so it is easy to unit-test and to
write into the repo for a GitHub PR.
"""

import ipaddress

BLOCKLIST_NAME = "threat-egress-blocklist"


def cidrs_from_findings(findings):
    """Collect unique /32 CIDRs from correlation findings.

    Only well-formed IPs are included; anything unparseable is skipped.
    """
    cidrs = set()
    for finding in findings:
        ip = finding.get("ip")
        if not ip:
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        prefix = 32 if addr.version == 4 else 128
        cidrs.add(f"{ip}/{prefix}")
    return sorted(cidrs)


def build_blocklist_policy(cidrs, name=BLOCKLIST_NAME):
    """Build a CiliumClusterwideNetworkPolicy denying egress to the given CIDRs.

    endpointSelector {} applies to every endpoint; egressDeny only denies the
    listed CIDRs, so all other egress is unaffected.
    """
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumClusterwideNetworkPolicy",
        "metadata": {
            "name": name,
            "labels": {"app.kubernetes.io/managed-by": "threatshield-auto-remediation"},
        },
        "spec": {
            # Pure deny-list: do NOT switch endpoints into default-deny egress.
            # A clusterwide deny-only policy with endpointSelector {} otherwise
            # flips EVERY pod to default-deny egress, which blocks all traffic
            # (including DNS) except explicit allows — breaking the whole cluster.
            # enableDefaultDeny=false keeps default-allow and only adds the denies.
            "enableDefaultDeny": {"egress": False, "ingress": False},
            "endpointSelector": {},
            "egressDeny": [{"toCIDR": sorted(set(cidrs))}],
        },
    }