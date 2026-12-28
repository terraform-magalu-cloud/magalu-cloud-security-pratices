package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.NET.011",
	"title": "Detect overly broad internal access to database ports",
	"description": "Detects rules that allow access from very wide private CIDRs to database ports.",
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
	config.remote_ip_prefix in {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	config.port_range_min != null
	config.port_range_max != null

	sensitive_db_ports := {3306, 5432, 1433, 27017, 6379}
	some port in sensitive_db_ports
	port >= to_number(config.port_range_min)
	port <= to_number(config.port_range_max)

	msg := sprintf("[MGC.NET.011][MEDIUM] Security Group Rule '%s' allows access to DB port %d from an overly broad internal CIDR (%s).", [resource_change.address, port, config.remote_ip_prefix])
}
