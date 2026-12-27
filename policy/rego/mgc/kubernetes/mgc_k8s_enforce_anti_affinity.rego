package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.K8S.003",
	"title": "Ensure anti-affinity for Kubernetes control plane",
	"description": "Detects clusters ('mgc_kubernetes_cluster') that explicitly disable anti-affinity ('enabled_server_group = false').",
	"severity": "MEDIUM",
	"category": "Kubernetes",
}

k8s_config_matches_active_change(config_address) if {
	rc := input.resource_changes[_]
	rc.type == "mgc_kubernetes_cluster"
	rc.change.actions != ["delete"]
	base_addr := regex.replace(rc.address, `\[[^\]]+\]$`, "")
	endswith(base_addr, config_address)
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_kubernetes_cluster"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "enabled_server_group", true) == false

	msg := sprintf("[MGC.K8S.003][MEDIUM] Kubernetes cluster '%s' disables control plane anti-affinity ('enabled_server_group = false').", [resource_change.address])
}

# Fallback for write-only attribute 'enabled_server_group' when omitted from resource_changes.change.after
deny contains msg if {
	walk(input.configuration, [_, resource])
	is_object(resource)
	resource.type == "mgc_kubernetes_cluster"
	k8s_config_matches_active_change(resource.address)
	config := resource.expressions
	object.get(config, "enabled_server_group", {"constant_value": true}).constant_value == false

	msg := sprintf("[MGC.K8S.003][MEDIUM] Kubernetes cluster '%s' disables control plane anti-affinity ('enabled_server_group = false').", [resource.address])
}
