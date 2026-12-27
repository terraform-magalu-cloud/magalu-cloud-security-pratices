package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.DB.008",
	"title": "Ensure DBaaS Instances and Clusters do not disable deletion protection",
	"description": "Detects DBaaS instances ('mgc_dbaas_instances') and clusters ('mgc_dbaas_clusters') that explicitly set 'deletion_protected = false'.",
	"severity": "MEDIUM",
	"category": "Database",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type in {"mgc_dbaas_instances", "mgc_dbaas_clusters"}
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "deletion_protected", true) == false

	msg := sprintf("[MGC.DB.008][MEDIUM] DBaaS resource '%s' explicitly disables deletion protection ('deletion_protected = false').", [resource_change.address])
}
