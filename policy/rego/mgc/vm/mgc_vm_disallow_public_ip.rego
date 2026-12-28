package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VM.001",
	"title": "Disallow public IP allocation on VM instances",
	"description": "Detects 'mgc_virtual_machine_instances' that are configured to allocate a public IP on boot.",
	"severity": "HIGH",
	"category": "Virtual Machine",
}

vm001_module_prefix(path) := concat(".", [sprintf("module.%s", [path[i + 1]]) |
	some i, seg in path
	seg == "module_calls"
	is_string(path[i + 1])
])

vm001_config_full_address(path, res_address) := sprintf("%s.%s", [prefix, res_address]) if {
	prefix := vm001_module_prefix(path)
	prefix != ""
} else := res_address

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_virtual_machine_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "allocate_public_ipv4", false) == true

	msg := sprintf("[MGC.VM.001][HIGH] VM instance '%s' is configured to allocate a public IP.", [resource_change.address])
}

# Fallback for write-only attribute 'allocate_public_ipv4' when omitted/null in resource_changes.change.after
deny contains msg if {
	walk(input.configuration, [path, resource])
	is_object(resource)
	resource.type == "mgc_virtual_machine_instances"
	full_addr := vm001_config_full_address(path, resource.address)

	rc := input.resource_changes[_]
	rc.type == "mgc_virtual_machine_instances"
	rc.change.actions != ["delete"]
	regex.replace(rc.address, `\[[^\]]+\]`, "") == full_addr

	after := object.get(rc.change, "after", {})
	is_object(after)
	object.get(after, "allocate_public_ipv4", null) == null

	config := resource.expressions
	object.get(config, "allocate_public_ipv4", {"constant_value": false}).constant_value == true

	msg := sprintf("[MGC.VM.001][HIGH] VM instance '%s' is configured to allocate a public IP.", [rc.address])
}
