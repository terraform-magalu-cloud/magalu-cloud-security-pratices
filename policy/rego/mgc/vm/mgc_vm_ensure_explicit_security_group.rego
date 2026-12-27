package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VM.002",
	"title": "Ensure VM instances explicitly define Security Groups",
	"description": "Detects 'mgc_virtual_machine_instances' that do not define 'creation_security_groups', resulting in using the VPC default.",
	"severity": "MEDIUM",
	"category": "Virtual Machine",
}

vm_has_creation_sg_in_config(change_address) if {
	walk(input.configuration, [_, resource])
	is_object(resource)
	resource.type == "mgc_virtual_machine_instances"
	base_addr := regex.replace(change_address, `\[[^\]]+\]$`, "")
	endswith(base_addr, resource.address)
	resource.expressions.creation_security_groups
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_virtual_machine_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "creation_security_groups", false)
	not vm_has_creation_sg_in_config(resource_change.address)

	not is_array(object.get(config, "creation_security_groups", null))

	msg := sprintf("[MGC.VM.002][MEDIUM] VM instance '%s' does not explicitly define 'creation_security_groups' and will use the VPC's default security group.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_virtual_machine_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "creation_security_groups", false)

	is_array(config.creation_security_groups)
	count(config.creation_security_groups) == 0

	msg := sprintf("[MGC.VM.002][MEDIUM] VM instance '%s' does not explicitly define 'creation_security_groups' and will use the VPC's default security group.", [resource_change.address])
}
