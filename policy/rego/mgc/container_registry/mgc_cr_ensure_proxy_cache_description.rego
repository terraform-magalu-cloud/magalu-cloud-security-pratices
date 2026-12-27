package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.CR.002",
	"title": "Ensure Container Registry Proxy Cache has a description",
	"description": "Detects Container Registry proxy caches ('mgc_container_registry_proxy_cache') created without a description.",
	"severity": "LOW",
	"category": "Container Registry",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_container_registry_proxy_cache"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	not is_string(object.get(config, "description", null))

	msg := sprintf("[MGC.CR.002][LOW] Container Registry proxy cache '%s' does not have a description.", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_container_registry_proxy_cache"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)
	after_unknown := object.get(resource_change.change, "after_unknown", {})
	not object.get(after_unknown, "description", false)

	is_string(config.description)
	trim_space(config.description) == ""

	msg := sprintf("[MGC.CR.002][LOW] Container Registry proxy cache '%s' does not have a description.", [resource_change.address])
}
