package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.002",
	"title": "Ensure minimum snapshot retention",
	"description": "Detects snapshot schedules ('mgc_block_storage_schedule') with a retention period of less than 7 days.",
	"severity": "MEDIUM",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_schedule"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	retention := to_number(config.policy_retention_in_days)
	retention < 7

	msg := sprintf("Snapshot schedule '%s' has a retention of %v days, which is less than the minimum of 7 days.", [resource_change.address, retention])
}
