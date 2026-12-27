package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.001",
	"title": "Ensure Storage volumes are encrypted",
	"description": "Detects volumes ('mgc_block_storage_volumes') that are not configured for encryption at rest.",
	"severity": "HIGH",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_volumes"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "encrypted", false) != true

	msg := sprintf("[MGC.STORAGE.001][HIGH] Block Storage volume '%s' is not configured for encryption ('encrypted = true').", [resource_change.address])
}
