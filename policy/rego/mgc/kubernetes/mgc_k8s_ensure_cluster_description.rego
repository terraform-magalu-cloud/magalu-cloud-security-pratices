package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.K8S.002",
	"title": "Ensure Kubernetes Clusters have a description",
	"description": "Detects Kubernetes clusters ('mgc_kubernetes_cluster') created without a description.",
	"severity": "LOW",
	"category": "Kubernetes",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_cluster"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	not is_string(object.get(config, "description", null))

	msg := sprintf("[MGC.K8S.002][LOW] Kubernetes cluster '%s' does not have a description.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_cluster"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	is_string(config.description)
	trim_space(config.description) == ""

	msg := sprintf("[MGC.K8S.002][LOW] Kubernetes cluster '%s' does not have a description.", [resource_change.address])
}
