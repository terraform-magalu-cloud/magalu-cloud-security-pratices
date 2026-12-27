package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VM.003",
	"title": "Ensure non-Windows VM instances have an associated SSH Key",
	"description": "Detects non-Windows 'mgc_virtual_machine_instances' (including instances created from snapshots) that do not define a 'ssh_key_name'.",
	"severity": "MEDIUM",
	"category": "Virtual Machine",
}

vm_is_windows_image(config) if {
	is_string(config.image)
	contains(lower(config.image), "windows")
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_virtual_machine_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "ssh_key_name", false)

	not vm_is_windows_image(config)
	not is_string(object.get(config, "ssh_key_name", null))

	msg := sprintf("[MGC.VM.003][MEDIUM] VM instance '%s' is being created without an associated 'ssh_key_name'.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_virtual_machine_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "ssh_key_name", false)

	not vm_is_windows_image(config)
	is_string(config.ssh_key_name)
	trim_space(config.ssh_key_name) == ""

	msg := sprintf("[MGC.VM.003][MEDIUM] VM instance '%s' is being created without an associated 'ssh_key_name'.", [resource_change.address])
}
