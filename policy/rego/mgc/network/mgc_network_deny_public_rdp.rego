package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.002",
	"title": "Public RDP access is not allowed",
	"description": "Detects security group ingress rules that allow unrestricted access to RDP (port 3389).",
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
	is_string(config.protocol)
	lower(config.protocol) == "tcp"
	config.remote_ip_prefix in {"0.0.0.0/0", "::/0"}
	config.port_range_min != null
	config.port_range_max != null
	to_number(config.port_range_min) <= 3389
	to_number(config.port_range_max) >= 3389

	msg := sprintf("[MGC.NET.002][CRITICAL] Resource '%s' exposes RDP (port 3389) to the public internet.", [resource_change.address])
}
