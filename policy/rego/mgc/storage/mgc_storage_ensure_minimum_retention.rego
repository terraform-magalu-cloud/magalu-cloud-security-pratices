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
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "policy_retention_in_days", false)

	object.get(config, "policy_retention_in_days", null) == null

	msg := sprintf("[MGC.STORAGE.002][MEDIUM] Snapshot schedule '%s' does not configure 'policy_retention_in_days'. Set at least 7 days.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_block_storage_schedule"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	config.policy_retention_in_days != null
	retention := to_number(config.policy_retention_in_days)
	retention < 7

	msg := sprintf("[MGC.STORAGE.002][MEDIUM] Snapshot schedule '%s' has a retention of %v days, which is less than the minimum of 7 days.", [resource_change.address, retention])
}
