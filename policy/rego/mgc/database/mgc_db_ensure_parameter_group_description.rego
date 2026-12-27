package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.DB.004",
	"title": "Ensure DBaaS Parameter Groups have a description",
	"description": "Detects DBaaS parameter groups ('mgc_dbaas_parameter_groups') created without a description.",
	"severity": "LOW",
	"category": "Database",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_dbaas_parameter_groups"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	not is_string(object.get(config, "description", null))

	msg := sprintf("[MGC.DB.004][LOW] DBaaS parameter group '%s' does not have a description.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_dbaas_parameter_groups"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	is_string(config.description)
	trim_space(config.description) == ""

	msg := sprintf("[MGC.DB.004][LOW] DBaaS parameter group '%s' does not have a description.", [resource_change.address])
}
