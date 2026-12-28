package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.007",
	"title": "Block publicly exposed port ranges",
	"description": "Detects security rules that expose a range of ports (more than one) to the public internet.",
	"severity": "HIGH",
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
	config.port_range_min != null
	config.port_range_max != null
	port_min := to_number(config.port_range_min)
	port_max := to_number(config.port_range_max)
	port_max > port_min

	msg := sprintf("[MGC.NET.007][HIGH] Security Group Rule '%s' exposes a port range (%v-%v) publicly to %s.", [resource_change.address, port_min, port_max, config.remote_ip_prefix])
}
