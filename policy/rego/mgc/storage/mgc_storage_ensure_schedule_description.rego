package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.003",
	"title": "Ensure snapshot schedules have a description",
	"description": "Detects snapshot schedules ('mgc_block_storage_schedule') created without a description.",
	"severity": "LOW",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_schedule"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	not is_string(object.get(config, "description", null))

	msg := sprintf("[MGC.STORAGE.003][LOW] Snapshot schedule '%s' does not have a description.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_schedule"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	is_string(config.description)
	trim_space(config.description) == ""

	msg := sprintf("[MGC.STORAGE.003][LOW] Snapshot schedule '%s' does not have a description.", [resource_change.address])
}
