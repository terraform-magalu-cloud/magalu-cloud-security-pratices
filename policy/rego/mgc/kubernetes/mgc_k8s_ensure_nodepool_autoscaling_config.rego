package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.K8S.004",
	"title": "Ensure logical Nodepool autoscaling configuration",
	"description": "Detects nodepools ('mgc_kubernetes_nodepool') where 'min_replicas' is greater than or equal to 'max_replicas'.",
	"severity": "MEDIUM",
	"category": "Kubernetes",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_nodepool"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_number(config.min_replicas)
	is_number(config.max_replicas)
	config.min_replicas >= config.max_replicas

	msg := sprintf("[MGC.K8S.004][MEDIUM] Nodepool '%s' has 'min_replicas' (%v) greater than or equal to 'max_replicas' (%v).", [resource_change.address, config.min_replicas, config.max_replicas])
}
