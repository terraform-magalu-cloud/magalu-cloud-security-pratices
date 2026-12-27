package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.005",
	"title": "Discourage creating volumes from snapshots via Terraform",
	"description": "Detects volumes ('mgc_block_storage_volumes') created from a snapshot, which can indicate a manual recovery process coded into infrastructure.",
	"severity": "LOW",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_volumes"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.snapshot_id)
	trim_space(config.snapshot_id) != ""

	msg := sprintf("[MGC.STORAGE.005][LOW] Volume '%s' is created from a snapshot. Prefer provisioning from a golden image or use database restore mechanisms.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_volumes"
	resource_change.change.actions != ["delete"]
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	object.get(after_unknown, "snapshot_id", false) == true

	msg := sprintf("[MGC.STORAGE.005][LOW] Volume '%s' is created from a snapshot. Prefer provisioning from a golden image or use database restore mechanisms.", [resource_change.address])
}
