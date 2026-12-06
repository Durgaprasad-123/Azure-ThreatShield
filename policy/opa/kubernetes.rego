package main

import rego.v1

# OPA/conftest policies for Azure ThreatShield Kubernetes manifests.
#
# Two tiers:
#   Universal rules apply to every workload, including the honeypot.
#   Hardening rules apply to everything EXCEPT the honeypot namespace, which
#   is intentionally vulnerable (Juice Shop) and must not be blocked.

workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod"}

is_workload if input.kind in workload_kinds

# Container list differs between a bare Pod and a controller.
containers contains c if {
	input.kind == "Pod"
	c := input.spec.containers[_]
}

containers contains c if {
	input.kind != "Pod"
	c := input.spec.template.spec.containers[_]
}

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.template.spec if input.kind != "Pod"

name := input.metadata.name

is_honeypot if input.metadata.namespace == "honeypot"

# ---------------------------------------------------------------------------
# Universal rules (apply everywhere, honeypot included)
# ---------------------------------------------------------------------------

# No mutable ':latest' image tags - you can't verify what you deployed.
deny contains msg if {
	is_workload
	c := containers[_]
	endswith(c.image, ":latest")
	msg := sprintf("[%s/%s] container '%s' uses mutable ':latest' tag", [input.kind, name, c.name])
}

# No privileged containers.
deny contains msg if {
	is_workload
	c := containers[_]
	c.securityContext.privileged == true
	msg := sprintf("[%s/%s] container '%s' runs as privileged", [input.kind, name, c.name])
}

# No host network namespace sharing.
deny contains msg if {
	is_workload
	pod_spec.hostNetwork == true
	msg := sprintf("[%s/%s] shares the host network namespace", [input.kind, name])
}

# ---------------------------------------------------------------------------
# Hardening rules (skip the honeypot namespace)
# ---------------------------------------------------------------------------

# CPU and memory limits are required.
deny contains msg if {
	is_workload
	not is_honeypot
	c := containers[_]
	not c.resources.limits.cpu
	msg := sprintf("[%s/%s] container '%s' is missing a CPU limit", [input.kind, name, c.name])
}

deny contains msg if {
	is_workload
	not is_honeypot
	c := containers[_]
	not c.resources.limits.memory
	msg := sprintf("[%s/%s] container '%s' is missing a memory limit", [input.kind, name, c.name])
}

# Must run as non-root (pod-level or container-level is fine).
deny contains msg if {
	is_workload
	not is_honeypot
	not runs_as_non_root
	msg := sprintf("[%s/%s] must set runAsNonRoot: true", [input.kind, name])
}

runs_as_non_root if pod_spec.securityContext.runAsNonRoot == true

runs_as_non_root if {
	c := containers[_]
	c.securityContext.runAsNonRoot == true
}

# Privilege escalation must be explicitly disabled on every container.
deny contains msg if {
	is_workload
	not is_honeypot
	c := containers[_]
	not escalation_disabled(c)
	msg := sprintf("[%s/%s] container '%s' must set allowPrivilegeEscalation: false", [input.kind, name, c.name])
}

escalation_disabled(c) if c.securityContext.allowPrivilegeEscalation == false
