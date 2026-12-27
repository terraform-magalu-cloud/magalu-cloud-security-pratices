package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.DB.005",
	"title": "Ensure DBaaS Instances use custom Parameter Groups",
	"description": "Detects DBaaS instances ('mgc_dbaas_instances') that do not specify a 'parameter_group', thus using the system default.",
	"severity": "LOW",
	"category": "Database",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_dbaas_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "parameter_group", false)

	not is_string(object.get(config, "parameter_group", null))

	msg := sprintf("[MGC.DB.005][LOW] DBaaS instance '%s' does not specify a 'parameter_group', and will use the system default.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_dbaas_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "parameter_group", false)

	is_string(config.parameter_group)
	trim_space(config.parameter_group) == ""

	msg := sprintf("[MGC.DB.005][LOW] DBaaS instance '%s' does not specify a 'parameter_group', and will use the system default.", [resource_change.address])
}
