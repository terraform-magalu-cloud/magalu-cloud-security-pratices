package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.DB.007",
	"title": "Ensure DBaaS Instances and Clusters define an explicit backup window",
	"description": "Detects DBaaS instances ('mgc_dbaas_instances') and clusters ('mgc_dbaas_clusters') that do not explicitly configure 'backup_start_at'.",
	"severity": "LOW",
	"category": "Database",
}

db007_has_config_expr(address) if {
	base_addr := regex.replace(address, `\[[^\]]+\]`, "")
	some _, node in walk(input.configuration)
	is_object(node)
	res := node.resources[_]
	res.type in {"mgc_dbaas_instances", "mgc_dbaas_clusters"}
	endswith(base_addr, res.address)
	object.get(res.expressions, "backup_start_at", null) != null
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type in {"mgc_dbaas_instances", "mgc_dbaas_clusters"}
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "backup_start_at", false)

	not is_string(object.get(config, "backup_start_at", null))

	msg := sprintf("[MGC.DB.007][LOW] DBaaS resource '%s' does not define an explicit 'backup_start_at' window.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type in {"mgc_dbaas_instances", "mgc_dbaas_clusters"}
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	object.get(after_unknown, "backup_start_at", false) == true
	is_object(object.get(input, "configuration", null))
	not db007_has_config_expr(resource_change.address)

	msg := sprintf("[MGC.DB.007][LOW] DBaaS resource '%s' does not define an explicit 'backup_start_at' window.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type in {"mgc_dbaas_instances", "mgc_dbaas_clusters"}
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "backup_start_at", false)

	is_string(config.backup_start_at)
	trim_space(config.backup_start_at) == ""

	msg := sprintf("[MGC.DB.007][LOW] DBaaS resource '%s' does not define an explicit 'backup_start_at' window.", [resource_change.address])
}
