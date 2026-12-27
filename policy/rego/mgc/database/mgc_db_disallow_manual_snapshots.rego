package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.DB.003",
	"title": "Disallow manual snapshots of DBaaS Instances",
	"description": "Detects the use of manual snapshots ('mgc_dbaas_instances_snapshots'). Automated backups are preferred.",
	"severity": "MEDIUM",
	"category": "Database",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_dbaas_instances_snapshots"
	resource_change.change.actions != ["delete"]

	msg := sprintf("[MGC.DB.003][MEDIUM] Resource '%s' represents a manual snapshot. Prefer automated backup schedules.", [resource_change.address])
}
