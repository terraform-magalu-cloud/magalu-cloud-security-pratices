package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VM.005",
	"title": "Disallow attaching public IPs directly to VM network interfaces",
	"description": "Detects 'mgc_network_public_ips_attach' resources that directly expose VM network interfaces to the public internet instead of routing through a Load Balancer or Bastion.",
	"severity": "HIGH",
	"category": "Virtual Machine",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_network_public_ips_attach"
	resource_change.change.actions != ["delete"]

	msg := sprintf("[MGC.VM.005][HIGH] Resource '%s' attaches a public IP directly to a network interface. Prefer exposing workloads behind a Load Balancer or private access.", [resource_change.address])
}
