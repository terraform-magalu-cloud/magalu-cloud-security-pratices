package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VM.001",
	"title": "Disallow public IP allocation on VM instances",
	"description": "Detects 'mgc_virtual_machine_instances' that are configured to allocate a public IP on boot.",
	"severity": "HIGH",
	"category": "Virtual Machine",
}

vm_config_matches_active_change(config_address) if {
	rc := input.resource_changes[_]
	rc.type == "mgc_virtual_machine_instances"
	rc.change.actions != ["delete"]
	base_addr := regex.replace(rc.address, `\[[^\]]+\]$`, "")
	endswith(base_addr, config_address)
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_virtual_machine_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "allocate_public_ipv4", false) == true

	msg := sprintf("[MGC.VM.001][HIGH] VM instance '%s' is configured to allocate a public IP.", [resource_change.address])
}

# Fallback for write-only attribute 'allocate_public_ipv4' when omitted from resource_changes.change.after
deny contains msg if {
	walk(input.configuration, [_, resource])
	is_object(resource)
	resource.type == "mgc_virtual_machine_instances"
	vm_config_matches_active_change(resource.address)
	config := resource.expressions
	object.get(config, "allocate_public_ipv4", {"constant_value": false}).constant_value == true

	msg := sprintf("[MGC.VM.001][HIGH] VM instance '%s' is configured to allocate a public IP.", [resource.address])
}
