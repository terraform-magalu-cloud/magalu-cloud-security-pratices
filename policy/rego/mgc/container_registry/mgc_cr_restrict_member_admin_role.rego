package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.CR.003",
	"title": "Enforce least-privilege roles for Container Registry members",
	"description": "Detects Container Registry members ('mgc_container_registry_member') assigned overly permissive roles instead of 'guest' or 'developer'.",
	"severity": "MEDIUM",
	"category": "Container Registry",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_container_registry_member"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.role)
	not lower(config.role) in {"guest", "developer"}

	msg := sprintf("[MGC.CR.003][MEDIUM] Container Registry member '%s' is assigned role '%s'. Restrict registry member roles to 'guest' or 'developer' following least privilege.", [resource_change.address, config.role])
}
