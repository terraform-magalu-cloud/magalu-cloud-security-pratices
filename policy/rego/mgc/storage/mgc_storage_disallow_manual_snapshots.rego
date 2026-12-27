package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.004",
	"title": "Disallow manual Block Storage snapshots",
	"description": "Detects the use of manual snapshots ('mgc_block_storage_snapshots'). Use 'mgc_block_storage_schedule' for automation.",
	"severity": "LOW",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_snapshots"
	resource_change.change.actions != ["delete"]

	msg := sprintf("[MGC.STORAGE.004][LOW] Resource '%s' is a manual snapshot. Use 'mgc_block_storage_schedule' for automation.", [resource_change.address])
}
