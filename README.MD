# 🛡️ Azure ThreatShield

**A threat-aware Kubernetes defense platform that goes from detection to enforced, human-approved remediation — automatically.**

ThreatShield runs a honeypot to catch attackers, scores every visitor against live threat intelligence, correlates them against real workload traffic, and — with a human approval through GitOps — blocks confirmed-bad IPs at the eBPF layer with Cilium. All wrapped in a full DevSecOps CI/CD pipeline.

![Platform](https://img.shields.io/badge/platform-AKS-blue)
![CNI](https://img.shields.io/badge/CNI-Cilium%20%2F%20eBPF-success)
![IaC](https://img.shields.io/badge/IaC-Terraform-7B42BC)
![GitOps](https://img.shields.io/badge/GitOps-Argo%20CD-EF7B4D)
![CI/CD](https://img.shields.io/badge/CI%2FCD-Azure%20DevOps-0078D7)
![Python](https://img.shields.io/badge/python-3.12-3776AB)

![Azure ThreatShield architecture](docs/images/architecture.png)

---

## The idea

A honeypot has **no legitimate users**, so anyone who connects to it is suspicious by definition. ThreatShield turns that signal into an enforced, reviewed action:

```
 Attacker ─▶ Juice Shop honeypot ─▶ Cilium Hubble flows ─▶ honeypot_intel
                                                               │
                                                     ThreatFox enrichment + risk scoring
                                                               │
                                                        correlation (matcher)
                                                               │
                                                    auto-remediation  ──▶  GitHub PR
                                                               │              │
                                                               ▼          (human merges)
                                                  CiliumClusterwideNetworkPolicy
                                                               │
                                           Argo CD  ──(human approves Sync)──▶  Cilium enforces (eBPF)
```

**Detection → scoring → correlation → human-approved GitOps → eBPF enforcement.** End to end.

---

## Key features

- **🪤 Honeypot-driven detection** — an OWASP Juice Shop decoy; every external IP that reaches it becomes a threat indicator.
- **🧠 Explainable risk scoring** — each indicator is scored `confidence × threat-type weight × recency decay`, mapped to a severity band (critical/high/medium/low).
- **🌐 Threat intelligence** — live indicators enriched from the ThreatFox (abuse.ch) feed.
- **🔗 Workload correlation** — matches flagged IPs against observed Hubble network flows to find traffic that actually matters.
- **✅ Human-approved GitOps remediation** — remediation opens a pull request; a human approves the Argo CD sync before any block is enforced. No silent auto-blocking.
- **🔒 eBPF enforcement** — blocks are applied cluster-wide via Cilium `CiliumClusterwideNetworkPolicy` (egress deny-list).
- **📊 Live dashboard** — a real-time console of indicators, correlations and enforcement state.
- **🛠️ Full DevSecOps pipeline** — SAST, SCA, secret scanning, container + IaC scanning, SBOMs, image signing, and policy-as-code — security built into every build.
- **🧱 Zero-trust networking** — default-deny NetworkPolicies isolate the honeypot so a compromise can't pivot into the cluster.

---

## Screenshots

| Live threat console | DevSecOps pipeline (Azure DevOps) |
|:---:|:---:|
| ![Live dashboard](docs/images/dashboard.png) | ![Pipeline](docs/images/pipeline.png) |

| Auto-remediation pull request | Argo CD — synced & enforced |
|:---:|:---:|
| ![Remediation PR](docs/images/remediation-pr.png) | ![Argo CD synced](docs/images/argocd-synced.png) |

---

## Tech stack

| Area | Tools |
|---|---|
| **Cloud / Orchestration** | Azure Kubernetes Service (AKS) |
| **Networking / Enforcement** | Azure CNI Powered by Cilium, eBPF, Hubble, Kubernetes NetworkPolicies |
| **Application** | Python 3.12, FastAPI, Uvicorn |
| **Threat intel** | ThreatFox (abuse.ch) |
| **GitOps** | Argo CD |
| **IaC** | Terraform (remote state in Azure Storage) |
| **CI/CD** | Azure DevOps Pipelines |
| **Security scanning** | Gitleaks (secrets), pip-audit (SCA), SonarCloud (SAST), Trivy (containers), Checkov (IaC), OWASP ZAP (DAST) |
| **Supply chain** | Syft (SBOM), cosign (image signing & verification) |
| **Policy as code** | OPA / Conftest |

---

## Repository layout

```
.
├── app/
│   ├── api/              # FastAPI app + live dashboard (main.py, dashboard.html)
│   ├── collector/        # ThreatFox client, IP validator, deduplicator
│   ├── correlation/      # honeypot_intel, Hubble parser, matcher, risk scoring
│   ├── remediation/      # Cilium blocklist generator
│   └── tests/            # pytest suite (mocked ThreatFox, FastAPI TestClient)
├── infra/terraform/      # AKS + supporting infra
├── k8s/
│   ├── base/             # Deployments, Services, namespaces
│   └── network-policies/ # default-deny + allow rules, auto-remediation blocklist
├── gitops/argocd/        # Argo CD Application (watches k8s/network-policies)
├── pipelines/            # azure-pipelines.yml (full DevSecOps pipeline)
├── policy/               # OPA/Conftest policies for k8s manifests
├── scripts/              # auto_remediate_pr.py (flows → blocklist → PR)
└── docs/                 # DEMO.md runbook
```

---

## API

The FastAPI service (served at port `8000`) exposes:

| Endpoint | Purpose |
|---|---|
| `GET /` | Live dashboard (HTML console) |
| `GET /health` | Health check (shallow — no upstream calls) |
| `GET /indicators/live` | Raw ThreatFox indicators |
| `GET /indicators/validated` | Public, deduplicated indicators |
| `GET /indicators/scored` | Risk-scored indicators, highest first |
| `GET /indicators/correlated` | Indicators correlated against observed flows |

---

## CI/CD pipeline

The Azure DevOps pipeline (`pipelines/azure-pipelines.yml`) runs, in order:

`Validation` (pytest + ruff) → `Secrets & SCA` (Gitleaks, pip-audit) → `SAST` (SonarCloud) → `Terraform validate` → `IaC scan` (Checkov) → `K8s policy` (OPA/Conftest) → `DAST` (OWASP ZAP baseline) → `Terraform apply` → `Install Argo CD` → `Docker build + SBOM + Trivy` → `Push to ACR` → `Sign (cosign)` → `Verify signature` → `Deploy to AKS`.

Security scanning runs on every build — security is a property of the pipeline, not a final step. Images are signed with cosign and the signature is verified before deploy.

---

## How remediation works (GitOps)

1. `scripts/auto_remediate_pr.py` reads Hubble flows, scores + correlates them, and writes a `CiliumClusterwideNetworkPolicy` egress deny-list to `k8s/network-policies/`.
2. It opens a **pull request** — nothing is auto-applied.
3. A human reviews and merges into `feature/integrate-threatshield`.
4. **Argo CD** (manual sync) shows the app `OutOfSync`; a human clicks **Sync** — the governance gate.
5. **Cilium** enforces the block cluster-wide.

```bash
# capture flows (requires ACNS/Hubble) and open a remediation PR
hubble observe --to-namespace honeypot --output jsonpb > flows.json
python -m scripts.auto_remediate_pr flows.json --open-pr
```

---

## Quick start

> Prerequisites: an AKS cluster with **Azure CNI Powered by Cilium** and **Advanced Container Networking Services (ACNS)** enabled, `kubectl`, and a ThreatFox API key.

```bash
# 1. provision infra
cd infra/terraform && terraform init && terraform apply

# 2. provide the ThreatFox key as a secret
kubectl create secret generic threatfox -n threatshield \
  --from-literal=THREATFOX_API_KEY=<your-key>

# 3. deploy (handled by the pipeline, or manually)
kubectl apply -f k8s/base/
kubectl apply -f k8s/network-policies/

# 4. open the dashboard
kubectl port-forward -n threatshield svc/threatshield 8080:80
#   → http://localhost:8080
```

See [`docs/DEMO.md`](docs/DEMO.md) for the full end-to-end demo runbook.

---

## Engineering notes / lessons learned

- **Cilium deny-only policies enable default-deny.** A `CiliumClusterwideNetworkPolicy` with `endpointSelector: {}` and only an `egressDeny` rule silently switches **every pod** into default-deny egress — which took down cluster-wide DNS. The fix is `enableDefaultDeny: {egress: false, ingress: false}`, which makes it a surgical block-list instead of a cluster kill-switch. The remediation generator sets this by default.
- **GitOps vs. CI separation.** Policy changes flow through Argo CD, not the full CI/CD pipeline, so a remediation PR doesn't trigger a full rebuild/redeploy.
- **SonarCloud as report-only.** The SAST quality gate reports findings without blocking deploys, keeping the pipeline moving while still surfacing issues.
- **Coverage realism.** SonarCloud counts un-imported files as 0% covered; genuine unit tests (mocked ThreatFox client + FastAPI `TestClient`) keep real coverage honest.

---

## Roadmap

- Surface the live enforced blocklist in the dashboard (read the CCNP via the Kubernetes API).
- Wire `/indicators/correlated` to live Hubble flows (currently synthetic for the API path).
- Optional auto-sync tiers for low-risk, high-confidence blocks.

---

## Disclaimer

This is a lab / portfolio project. The honeypot (OWASP Juice Shop) is **intentionally vulnerable** — run it only in an isolated environment, restrict its exposure, and don't leave it publicly reachable longer than needed.
