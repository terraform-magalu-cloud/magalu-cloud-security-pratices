package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.006",
	"title": "Disallow public read access on Object Storage Buckets",
	"description": "Detects 'mgc_object_storage_buckets' that allow public read access via bucket policy or legacy ACL attributes.",
	"severity": "CRITICAL",
	"category": "Storage",
}

# Legacy provider attributes (< 0.56.0)
deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "public_read", false) == true

	msg := sprintf("[MGC.STORAGE.006][CRITICAL] Object Storage Bucket '%s' allows public read access ('public_read = true').", [resource_change.address])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "public_read_write", false) == true

	msg := sprintf("[MGC.STORAGE.006][CRITICAL] Object Storage Bucket '%s' allows public read access via 'public_read_write = true'.", [resource_change.address])
}

# Current provider schema (>= 0.56.0): bucket policy JSON with public Principal and read actions
deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_string(config.policy)
	policy_doc := json.unmarshal(config.policy)
	stmt := policy_doc.Statement[_]
	lower(stmt.Effect) == "allow"

	principal := stmt.Principal
	is_public_principal_read(principal)

	actions := normalize_actions_read(stmt.Action)
	action := actions[_]
	lower(action) in {"*", "s3:*", "s3:get*", "s3:getobject", "s3:list*", "s3:listbucket"}

	msg := sprintf("[MGC.STORAGE.006][CRITICAL] Object Storage Bucket '%s' allows public read access via bucket 'policy' (action '%s' for Principal '*').", [resource_change.address, action])
}

is_public_principal_read(p) if {
	p == "*"
}

is_public_principal_read(p) if {
	is_object(p)
	p.AWS == "*"
}

is_public_principal_read(p) if {
	is_object(p)
	p.AWS[_] == "*"
}

normalize_actions_read(a) := [a] if {
	is_string(a)
}

normalize_actions_read(a) := a if {
	is_array(a)
}
