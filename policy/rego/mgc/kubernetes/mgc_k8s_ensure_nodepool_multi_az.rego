package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.K8S.005",
	"title": "Ensure Nodepools use multiple Availability Zones (AZ)",
	"description": "Detects nodepools ('mgc_kubernetes_nodepool') that specify 'availability_zones' but list fewer than two zones.",
	"severity": "MEDIUM",
	"category": "Kubernetes",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_nodepool"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_array(config.availability_zones)
	count(config.availability_zones) < 2

	msg := sprintf("Nodepool '%s' is configured for high availability but is in fewer than 2 Availability Zones.", [resource_change.address])
}
