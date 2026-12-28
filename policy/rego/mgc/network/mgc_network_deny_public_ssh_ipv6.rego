package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.003",
	"title": "Public SSH access over IPv6 is not allowed",
	"description": "Detects security group ingress rules that allow unrestricted access from any IPv6 address (::/0) to SSH (port 22).",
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
	config.remote_ip_prefix == "::/0"
	config.port_range_min != null
	config.port_range_max != null
	to_number(config.port_range_min) <= 22
	to_number(config.port_range_max) >= 22

	msg := sprintf("[MGC.NET.003][CRITICAL] Resource '%s' exposes SSH (port 22) to the public internet over IPv6.", [resource_change.address])
}
