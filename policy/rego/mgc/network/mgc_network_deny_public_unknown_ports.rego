package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.010",
	"title": "Block unknown ports exposed publicly",
	"description": "Detects security rules that expose non-standard web ports (other than 80, 443) to the public internet.",
	"severity": "MEDIUM",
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
	port_min == port_max
	not port_min in {80, 443}

	msg := sprintf("[MGC.NET.010][MEDIUM] Security Group Rule '%s' exposes non-standard port %v publicly to %s.", [resource_change.address, port_min, config.remote_ip_prefix])
}
