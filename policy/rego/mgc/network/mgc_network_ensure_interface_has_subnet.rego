package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.016",
	"title": "Ensure VPC Interfaces are associated with a Subnet",
	"description": "Detects 'mgc_network_vpcs_interfaces' created without an association to 'subnet_ids'.",
	"severity": "MEDIUM",
	"category": "Network",
}

net016_has_subnets_in_config(address) if {
	base_addr := regex.replace(address, `\[[^\]]+\]`, "")
	some _, node in walk(input.configuration)
	is_object(node)
	res := node.resources[_]
	res.type == "mgc_network_vpcs_interfaces"
	endswith(base_addr, res.address)
	expr := object.get(res.expressions, "subnet_ids", null)
	is_object(expr)
	net016_expr_has_values(expr)
}

net016_expr_has_values(expr) if {
	is_array(expr.constant_value)
	count(expr.constant_value) > 0
}

net016_expr_has_values(expr) if {
	is_array(expr.references)
	count(expr.references) > 0
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_vpcs_interfaces"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "subnet_ids", false)

	not is_array(object.get(config, "subnet_ids", null))
	not net016_has_subnets_in_config(resource_change.address)

	msg := sprintf("[MGC.NET.016][MEDIUM] VPC Interface '%s' is being created without an association to 'subnet_ids'.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_vpcs_interfaces"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "subnet_ids", false)

	is_array(config.subnet_ids)
	count(config.subnet_ids) == 0

	msg := sprintf("[MGC.NET.016][MEDIUM] VPC Interface '%s' is being created without an association to 'subnet_ids'.", [resource_change.address])
}
