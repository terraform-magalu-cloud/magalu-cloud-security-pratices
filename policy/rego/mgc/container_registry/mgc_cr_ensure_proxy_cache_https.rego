package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.CR.001",
	"title": "Ensure Container Registry Proxy Cache uses HTTPS",
	"description": "Detects Container Registry proxy caches ('mgc_container_registry_proxy_cache') configured with an upstream URL that does not use HTTPS.",
	"severity": "HIGH",
	"category": "Container Registry",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_container_registry_proxy_cache"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.url)
	not startswith(lower(trim_space(config.url)), "https://")

	msg := sprintf("[MGC.CR.001][HIGH] Container Registry proxy cache '%s' uses a non-HTTPS upstream URL ('%s'). Use 'https://' to protect image pulls in transit.", [resource_change.address, config.url])
}
