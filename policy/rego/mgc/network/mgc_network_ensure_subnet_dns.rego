package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.015",
	"title": "Ensure Subnets have explicit DNS servers",
	"description": "Detects 'mgc_network_vpcs_subnets' that do not define 'dns_nameservers' explicitly.",
	"severity": "LOW",
	"category": "Network",
}

net015_has_config_expr(address) if {
	base_addr := regex.replace(address, `\[[^\]]+\]`, "")
	some _, node in walk(input.configuration)
	is_object(node)
	res := node.resources[_]
	res.type == "mgc_network_vpcs_subnets"
	endswith(base_addr, res.address)
	object.get(res.expressions, "dns_nameservers", null) != null
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_vpcs_subnets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "dns_nameservers", false)

	not is_array(object.get(config, "dns_nameservers", null))

	msg := sprintf("[MGC.NET.015][LOW] Subnet '%s' does not explicitly define 'dns_nameservers'.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_vpcs_subnets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	object.get(after_unknown, "dns_nameservers", false) == true
	is_object(object.get(input, "configuration", null))
	not net015_has_config_expr(resource_change.address)

	msg := sprintf("[MGC.NET.015][LOW] Subnet '%s' does not explicitly define 'dns_nameservers'.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_vpcs_subnets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "dns_nameservers", false)

	is_array(config.dns_nameservers)
	count(config.dns_nameservers) == 0

	msg := sprintf("[MGC.NET.015][LOW] Subnet '%s' does not explicitly define 'dns_nameservers'.", [resource_change.address])
}
