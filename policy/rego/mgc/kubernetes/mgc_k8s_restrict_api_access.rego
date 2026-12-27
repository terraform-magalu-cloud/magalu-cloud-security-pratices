package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.K8S.001",
	"title": "Restrict Kubernetes Cluster API access",
	"description": "Detects Kubernetes clusters ('mgc_kubernetes_cluster') that do not define 'allowed_cidrs' or that allow unrestricted access.",
	"severity": "HIGH",
	"category": "Kubernetes",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_cluster"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "allowed_cidrs", false)

	not is_array(object.get(config, "allowed_cidrs", null))

	msg := sprintf("[MGC.K8S.001][HIGH] Kubernetes cluster '%s' does not define 'allowed_cidrs', defaulting to open access.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_cluster"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "allowed_cidrs", false)

	is_array(config.allowed_cidrs)
	count(config.allowed_cidrs) == 0

	msg := sprintf("[MGC.K8S.001][HIGH] Kubernetes cluster '%s' does not define 'allowed_cidrs', defaulting to open access.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_cluster"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	cidr := config.allowed_cidrs[_]
	cidr in {"0.0.0.0/0", "::/0"}

	msg := sprintf("[MGC.K8S.001][HIGH] Kubernetes cluster '%s' allows unrestricted API access from '%s'.", [resource_change.address, cidr])
}
