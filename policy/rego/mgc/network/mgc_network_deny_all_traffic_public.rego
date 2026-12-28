package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.008",
	"title": "Block 'Allow All' public security rules",
	"description": "Detects security rules that allow all traffic from all ports from the public internet (omitted protocol/ports or protocol = 'all').",
	"severity": "CRITICAL",
	"category": "Network",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_security_groups_rules"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.direction)
	lower(config.direction) == "ingress"
	config.remote_ip_prefix in {"0.0.0.0/0", "::/0"}
	object.get(config, "protocol", null) == null
	object.get(config, "port_range_min", null) == null
	object.get(config, "port_range_max", null) == null

	msg := sprintf("[MGC.NET.008][CRITICAL] Security Group Rule '%s' allows unrestricted access (All Ports/All Protocols) from %s.", [resource_change.address, config.remote_ip_prefix])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_security_groups_rules"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.direction)
	lower(config.direction) == "ingress"
	config.remote_ip_prefix in {"0.0.0.0/0", "::/0"}
	is_string(config.protocol)
	lower(config.protocol) == "all"

	msg := sprintf("[MGC.NET.008][CRITICAL] Security Group Rule '%s' allows unrestricted access (protocol = 'all') from %s.", [resource_change.address, config.remote_ip_prefix])
}
