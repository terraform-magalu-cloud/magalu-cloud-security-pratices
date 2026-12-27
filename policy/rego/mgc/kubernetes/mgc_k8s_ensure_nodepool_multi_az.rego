package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.K8S.005",
	"title": "Ensure Kubernetes Clusters and Nodepools use multiple Availability Zones or Subnets",
	"description": "Detects Kubernetes clusters ('mgc_kubernetes_cluster') and nodepools ('mgc_kubernetes_nodepool') that specify 'subnet_ids' or deprecated 'availability_zones' with fewer than two entries.",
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

	msg := sprintf("[MGC.K8S.005][MEDIUM] Nodepool '%s' is configured for high availability but is in fewer than 2 Availability Zones.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type in {"mgc_kubernetes_cluster", "mgc_kubernetes_nodepool"}
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_array(config.subnet_ids)
	count(config.subnet_ids) < 2

	msg := sprintf("[MGC.K8S.005][MEDIUM] Kubernetes resource '%s' specifies 'subnet_ids' with fewer than 2 subnets for high availability.", [resource_change.address])
}
