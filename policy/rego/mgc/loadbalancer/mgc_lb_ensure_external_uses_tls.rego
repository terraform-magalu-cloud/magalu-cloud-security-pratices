package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.LB.001",
	"title": "Ensure external Load Balancers use TLS (HTTPS)",
	"description": "Detects Load Balancers ('mgc_lbaas_network') with 'visibility = external' that do not have any 'tls' listener configured.",
	"severity": "HIGH",
	"category": "Load Balancer",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_lbaas_network"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	config.visibility == "external"

	listener_protocols := {l.protocol | l := config.listeners[_]}
	not "tls" in listener_protocols

	msg := sprintf("[MGC.LB.001][HIGH] External Load Balancer '%s' does not have any listener configured for 'tls'.", [resource_change.address])
}
