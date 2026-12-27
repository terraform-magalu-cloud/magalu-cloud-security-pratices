package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.010",
	"title": "Ensure Block Storage volumes have an attached backup schedule",
	"description": "Detects plans that provision Block Storage volumes ('mgc_block_storage_volumes') without any automated backup schedule attachment ('mgc_block_storage_schedule_attach').",
	"severity": "MEDIUM",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_volumes"
	resource_change.change.actions != ["delete"]

	attached_schedules := [rc |
		rc := input.resource_changes[_]
		rc.type == "mgc_block_storage_schedule_attach"
		rc.change.actions != ["delete"]
	]
	count(attached_schedules) == 0

	msg := sprintf("[MGC.STORAGE.010][MEDIUM] Block Storage volume '%s' has no automated backup schedule attachment ('mgc_block_storage_schedule_attach') in the plan.", [resource_change.address])
}
