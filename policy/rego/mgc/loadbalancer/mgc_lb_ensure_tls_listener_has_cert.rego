package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.LB.002",
	"title": "Ensure TLS listeners have an associated certificate",
	"description": "Detects listeners ('mgc_lbaas_network.listeners') with 'protocol = tls' that do not have a 'tls_certificate_name' defined.",
	"severity": "MEDIUM",
	"category": "Load Balancer",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_lbaas_network"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	listener := config.listeners[_]
	listener.protocol == "tls"
	not is_string(object.get(listener, "tls_certificate_name", null))

	msg := sprintf("[MGC.LB.002][MEDIUM] TLS listener '%s' in Load Balancer '%s' does not have an associated 'tls_certificate_name'.", [listener.name, resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_lbaas_network"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	listener := config.listeners[_]
	listener.protocol == "tls"
	is_string(listener.tls_certificate_name)
	trim_space(listener.tls_certificate_name) == ""

	msg := sprintf("[MGC.LB.002][MEDIUM] TLS listener '%s' in Load Balancer '%s' does not have an associated 'tls_certificate_name'.", [listener.name, resource_change.address])
}
