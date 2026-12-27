package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.014",
	"title": "Restrict Subnets with overly large network masks",
	"description": "Detects 'mgc_network_vpcs_subnets' with a CIDR mask larger than /20.",
	"severity": "MEDIUM",
	"category": "Network",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_vpcs_subnets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.cidr_block)
	split_cidr := split(config.cidr_block, "/")
	count(split_cidr) == 2
	mask_size := to_number(split_cidr[1])
	mask_size < 20

	msg := sprintf("[MGC.NET.014][MEDIUM] Subnet '%s' has a CIDR (%s) with a mask /%d, which is larger than the recommended /20.", [resource_change.address, config.cidr_block, mask_size])
}
