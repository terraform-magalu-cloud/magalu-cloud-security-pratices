package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.K8S.003",
	"title": "Ensure anti-affinity for Kubernetes control plane",
	"description": "Detects clusters ('mgc_kubernetes_cluster') that explicitly disable anti-affinity ('enabled_server_group = false').",
	"severity": "MEDIUM",
	"category": "Kubernetes",
}

k8s003_module_prefix(path) := concat(".", [sprintf("module.%s", [path[i + 1]]) |
	some i, seg in path
	seg == "module_calls"
	is_string(path[i + 1])
])

k8s003_config_full_address(path, res_address) := sprintf("%s.%s", [prefix, res_address]) if {
	prefix := k8s003_module_prefix(path)
	prefix != ""
} else := res_address

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_cluster"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "enabled_server_group", true) == false

	msg := sprintf("[MGC.K8S.003][MEDIUM] Kubernetes cluster '%s' disables control plane anti-affinity ('enabled_server_group = false').", [resource_change.address])
}

# Fallback for write-only attribute 'enabled_server_group' when omitted/null in resource_changes.change.after
deny contains msg if {
	walk(input.configuration, [path, resource])
	is_object(resource)
	resource.type == "mgc_kubernetes_cluster"
	full_addr := k8s003_config_full_address(path, resource.address)

	rc := input.resource_changes[_]
	rc.type == "mgc_kubernetes_cluster"
	rc.change.actions != ["delete"]
	regex.replace(rc.address, `\[[^\]]+\]`, "") == full_addr

	after := object.get(rc.change, "after", {})
	is_object(after)
	object.get(after, "enabled_server_group", null) == null

	config := resource.expressions
	object.get(config, "enabled_server_group", {"constant_value": true}).constant_value == false

	msg := sprintf("[MGC.K8S.003][MEDIUM] Kubernetes cluster '%s' disables control plane anti-affinity ('enabled_server_group = false').", [rc.address])
}
