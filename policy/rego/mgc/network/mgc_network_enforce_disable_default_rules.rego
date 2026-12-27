package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.009",
	"title": "Ensure Security Groups disable default rules",
	"description": "Detects 'mgc_network_security_groups' that do not set 'disable_default_rules = true'.",
	"severity": "MEDIUM",
	"category": "Network",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_security_groups"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "disable_default_rules", false) != true

	msg := sprintf("[MGC.NET.009][MEDIUM] Security Group '%s' does not explicitly set 'disable_default_rules = true'.", [resource_change.address])
}
