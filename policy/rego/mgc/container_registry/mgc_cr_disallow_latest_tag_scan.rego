package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.CR.004",
	"title": "Avoid scanning mutable 'latest' tag in Container Registry",
	"description": "Detects Container Registry vulnerability scans ('mgc_container_registry_scan') targeting the mutable 'latest' tag instead of an immutable version tag or digest.",
	"severity": "LOW",
	"category": "Container Registry",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_container_registry_scan"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.digest_or_tag)
	lower(trim_space(config.digest_or_tag)) == "latest"

	msg := sprintf("[MGC.CR.004][LOW] Container Registry scan '%s' targets the mutable 'latest' tag. Pin an immutable image tag or digest for reproducible vulnerability scanning.", [resource_change.address])
}
