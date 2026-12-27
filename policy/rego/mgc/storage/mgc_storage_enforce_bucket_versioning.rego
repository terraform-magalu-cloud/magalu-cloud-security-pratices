package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.008",
	"title": "Ensure versioning is enabled on Object Storage Buckets",
	"description": "Detects 'mgc_object_storage_buckets' that do not have versioning enabled ('versioning = true' or legacy 'enable_versioning = true').",
	"severity": "MEDIUM",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "versioning", false) != true
	object.get(config, "enable_versioning", false) != true

	msg := sprintf("[MGC.STORAGE.008][MEDIUM] Object Storage Bucket '%s' does not have versioning enabled ('versioning = true').", [resource_change.address])
}
