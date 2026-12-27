package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.009",
	"title": "Ensure Object Lock is enabled on Object Storage Buckets",
	"description": "Detects Object Storage buckets ('mgc_object_storage_buckets') that do not enable Object Lock ('lock = true') for WORM immutability and ransomware protection.",
	"severity": "MEDIUM",
	"category": "Storage",
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "lock", false) != true

	msg := sprintf("[MGC.STORAGE.009][MEDIUM] Object Storage Bucket '%s' does not have Object Lock enabled ('lock = true').", [resource_change.address])
}
