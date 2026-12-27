package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.015",
	"title": "Ensure Subnets have explicit DNS servers",
	"description": "Detects 'mgc_network_vpcs_subnets' that do not define 'dns_nameservers' explicitly.",
	"severity": "LOW",
	"category": "Network",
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
	not object.get(after_unknown, "dns_nameservers", false)

	is_array(config.dns_nameservers)
	count(config.dns_nameservers) == 0

	msg := sprintf("[MGC.NET.015][LOW] Subnet '%s' does not explicitly define 'dns_nameservers'.", [resource_change.address])
}
