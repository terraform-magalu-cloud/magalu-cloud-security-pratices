package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.LB.004",
	"title": "Ensure external Load Balancers have a Public IP",
	"description": "Detects external Load Balancers ('mgc_lbaas_network') that do not have a 'public_ip_id' associated.",
	"severity": "HIGH",
	"category": "Load Balancer",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_lbaas_network"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "public_ip_id", false)

	config.visibility == "external"
	not is_string(object.get(config, "public_ip_id", null))

	msg := sprintf("[MGC.LB.004][HIGH] External Load Balancer '%s' does not have a 'public_ip_id' associated.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_lbaas_network"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "public_ip_id", false)

	config.visibility == "external"
	is_string(config.public_ip_id)
	trim_space(config.public_ip_id) == ""

	msg := sprintf("[MGC.LB.004][HIGH] External Load Balancer '%s' does not have a 'public_ip_id' associated.", [resource_change.address])
}
