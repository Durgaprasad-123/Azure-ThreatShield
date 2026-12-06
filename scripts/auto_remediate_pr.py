"""Auto-remediation: correlation findings -> Cilium blocklist -> GitHub PR.

Reads Hubble flows, runs the same scoring+correlation chain, collects the
flagged IPs, writes a CiliumClusterwideNetworkPolicy egress blocklist into the
repo, and (with --open-pr) opens a GitHub pull request for human review.

Usage:
    python -m scripts.auto_remediate_pr flows.json             # write manifest, print next steps
    python -m scripts.auto_remediate_pr flows.json --open-pr   # also branch/commit/push + gh pr create

--open-pr requires git and an authenticated gh CLI (gh auth login).
"""

import subprocess
import sys
from datetime import UTC, datetime

import yaml

from app.correlation.honeypot_intel import indicators_from_honeypot_flows
from app.correlation.hubble import parse_hubble_output
from app.correlation.matcher import match_flows
from app.correlation.risk_score import score_indicators
from app.remediation.blocklist import build_blocklist_policy, cidrs_from_findings

MANIFEST_PATH = "k8s/network-policies/threat-egress-blocklist.yaml"


def findings_from_flows(raw):
    flows = parse_hubble_output(raw)
    scored = score_indicators(indicators_from_honeypot_flows(flows))
    return match_flows(scored, flows)


def _run(cmd):
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)


def open_pr(cidrs):
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    branch = f"auto/threat-blocklist-{stamp}"
    body = (
        "Automated remediation from ThreatShield correlation.\n\n"
        f"Blocking egress to {len(cidrs)} flagged IP(s):\n"
        + "\n".join(f"- {c}" for c in cidrs)
        + "\n\nReview before merge. Applied by Cilium on merge (GitOps)."
    )
    _run(["git", "checkout", "-b", branch])
    _run(["git", "add", MANIFEST_PATH])
    _run(["git", "commit", "-m", f"Auto-remediation: block {len(cidrs)} flagged IP(s)"])
    _run(["git", "push", "-u", "origin", branch])
    _run(
        [
            "gh",
            "pr",
            "create",
            "--title",
            f"Auto-remediation: block {len(cidrs)} flagged IP(s)",
            "--body",
            body,
        ]
    )


def main():
    args = sys.argv[1:]
    open_pr_flag = "--open-pr" in args
    paths = [a for a in args if not a.startswith("--")]
    raw = ""
    if paths:
        with open(paths[0], encoding="utf-8") as fh:
            raw = fh.read()
    else:
        raw = sys.stdin.read()

    findings = findings_from_flows(raw)
    cidrs = cidrs_from_findings(findings)

    if not cidrs:
        print("No flagged IPs in findings - nothing to remediate.")
        return

    policy = build_blocklist_policy(cidrs)
    with open(MANIFEST_PATH, "w", encoding="utf-8") as fh:
        yaml.safe_dump(policy, fh, sort_keys=False)
    print(f"Wrote {MANIFEST_PATH} blocking {len(cidrs)} IP(s): {', '.join(cidrs)}")

    if open_pr_flag:
        open_pr(cidrs)
    else:
        print("\nTo open the PR:")
        print(
            f"  python -m scripts.auto_remediate_pr {paths[0] if paths else '-'} --open-pr"
        )


if __name__ == "__main__":
    main()
