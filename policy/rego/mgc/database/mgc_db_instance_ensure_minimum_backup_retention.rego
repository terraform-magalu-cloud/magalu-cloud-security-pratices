package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.DB.001",
	"title": "Ensure minimum backup retention for DBaaS Instances",
	"description": "Detects DBaaS instances ('mgc_dbaas_instances') with backups disabled or a backup retention period of less than 7 days.",
	"severity": "HIGH",
	"category": "Database",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_dbaas_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "backup_retention_days", false)

	object.get(config, "backup_retention_days", null) == null

	msg := sprintf("[MGC.DB.001][HIGH] DBaaS instance '%s' does not configure 'backup_retention_days' (backups may be disabled). Set at least 7 days.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_dbaas_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	config.backup_retention_days != null
	retention := to_number(config.backup_retention_days)
	retention < 7

	msg := sprintf("[MGC.DB.001][HIGH] DBaaS instance '%s' has a retention period of %v days, which is less than the minimum of 7 days.", [resource_change.address, retention])
}
