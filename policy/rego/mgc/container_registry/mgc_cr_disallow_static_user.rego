package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.CR.005",
	"title": "Audit static Container Registry user creation via Terraform",
	"description": "Detects 'mgc_container_registry_user' resources creating static registry users in Terraform state. Prefer short-lived or federated credentials.",
	"severity": "LOW",
	"category": "Container Registry",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_container_registry_user"
	resource_change.change.actions != ["delete"]

	msg := sprintf("[MGC.CR.005][LOW] Resource '%s' creates a static Container Registry user. Prefer ephemeral credentials or managed identity roles.", [resource_change.address])
}
