package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.DB.005",
	"title": "Ensure DBaaS Instances use custom Parameter Groups",
	"description": "Detects DBaaS instances ('mgc_dbaas_instances') that do not specify a 'parameter_group', thus using the system default.",
	"severity": "LOW",
	"category": "Database",
}

db005_has_config_expr(address) if {
	base_addr := regex.replace(address, `\[[^\]]+\]`, "")
	some _, node in walk(input.configuration)
	is_object(node)
	res := node.resources[_]
	res.type == "mgc_dbaas_instances"
	endswith(base_addr, res.address)
	object.get(res.expressions, "parameter_group", null) != null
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
	object.get(after_unknown, "parameter_group", false) == true
	is_object(object.get(input, "configuration", null))
	not db005_has_config_expr(resource_change.address)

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
