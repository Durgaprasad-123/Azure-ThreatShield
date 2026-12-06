# Argo CD — approved policy sync

GitOps for the ThreatShield **policy layer**. Argo CD watches
`k8s/network-policies/` in Git and syncs it to the cluster on a **manual
(approved) sync** — a human clicks Sync, which is the governance gate that
pairs with the auto-remediation PR flow.

## 1. Install Argo CD (needs the cluster live)

```bash
kubectl create namespace argocd
kubectl apply -n argocd -f https://raw.githubusercontent.com/argoproj/argo-cd/stable/manifests/install.yaml
kubectl -n argocd rollout status deploy/argocd-server
```

## 2. Access the UI

```bash
# admin password (initial)
kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath="{.data.password}" | base64 -d; echo
# port-forward the UI
kubectl -n argocd port-forward svc/argocd-server 8080:443
# open https://localhost:8080  (user: admin)
```

## 3. Register the app

```bash
kubectl apply -f gitops/argocd/application.yaml
```

The app appears **OutOfSync** (manifests in Git not yet applied by Argo).

## 4. Approved sync

In the UI (or CLI) click **Sync** to apply the policies. Because there's no
`automated:` policy, nothing applies until a human approves it.

```bash
# CLI equivalent
argocd app sync threatshield-policies
```

## The full loop

1. Correlation flags an attacker IP.
2. `auto_remediate_pr.py` opens a PR adding the IP to the Cilium blocklist.
3. A human reviews and **merges** the PR.
4. Argo CD detects the change → app goes **OutOfSync**.
5. A human **approves the sync** → Cilium enforces the block.

Two human gates (PR merge + Argo sync), fully auditable in Git.