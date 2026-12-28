package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.006",
	"title": "Block unrestricted public access to sensitive ports",
	"description": "Detects rules that expose a list of well-known sensitive ports to the public internet.",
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

	sensitive_ports := {20, 21, 23, 25, 110, 135, 143, 445, 1433, 1434, 3306, 5432, 6379, 27017}
	some port in sensitive_ports
	port >= to_number(config.port_range_min)
	port <= to_number(config.port_range_max)

	msg := sprintf("[MGC.NET.006][HIGH] Security Group Rule '%s' exposes sensitive port %d publicly to %s.", [resource_change.address, port, config.remote_ip_prefix])
}
