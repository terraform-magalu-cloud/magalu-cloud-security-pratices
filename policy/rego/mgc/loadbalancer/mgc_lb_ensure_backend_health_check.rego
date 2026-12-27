package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.LB.003",
	"title": "Ensure Load Balancer backends have Health Checks",
	"description": "Detects backends ('mgc_lbaas_network') that do not have a 'health_check_name' associated.",
	"severity": "MEDIUM",
	"category": "Load Balancer",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_lbaas_network"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	backend := config.backends[_]
	not is_string(object.get(backend, "health_check_name", null))

	msg := sprintf("[MGC.LB.003][MEDIUM] Backend '%s' in Load Balancer '%s' does not have an associated 'health_check_name'.", [backend.name, resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_lbaas_network"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	backend := config.backends[_]
	is_string(backend.health_check_name)
	trim_space(backend.health_check_name) == ""

	msg := sprintf("[MGC.LB.003][MEDIUM] Backend '%s' in Load Balancer '%s' does not have an associated 'health_check_name'.", [backend.name, resource_change.address])
}
