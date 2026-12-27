package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.STORAGE.007",
	"title": "Disallow public write access on Object Storage Buckets",
	"description": "Detects 'mgc_object_storage_buckets' that allow public write access via bucket policy, CORS, or legacy ACL attributes.",
	"severity": "CRITICAL",
	"category": "Storage",
}

# Legacy provider attribute (< 0.56.0)
deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	object.get(config, "public_read_write", false) == true

	msg := sprintf("[MGC.STORAGE.007][CRITICAL] Object Storage Bucket '%s' allows public write access ('public_read_write = true').", [resource_change.address])
}

# Current provider schema (>= 0.56.0): bucket policy JSON with public Principal and write actions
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
	is_public_principal_write(principal)

	actions := normalize_actions_write(stmt.Action)
	action := actions[_]
	lower(action) in {"*", "s3:*", "s3:put*", "s3:putobject", "s3:delete*", "s3:deleteobject"}

	msg := sprintf("[MGC.STORAGE.007][CRITICAL] Object Storage Bucket '%s' allows public write access via bucket 'policy' (action '%s' for Principal '*').", [resource_change.address, action])
}

# Current provider schema (>= 0.56.0): overly permissive CORS allowing write methods from any origin
deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	is_object(config.cors)
	config.cors.allowed_origins[_] == "*"
	method := config.cors.allowed_methods[_]
	upper(method) in {"PUT", "POST", "DELETE"}

	msg := sprintf("[MGC.STORAGE.007][CRITICAL] Object Storage Bucket '%s' allows public write CORS method '%s' from origin '*'.", [resource_change.address, method])
}

is_public_principal_write(p) if {
	p == "*"
}

is_public_principal_write(p) if {
	is_object(p)
	p.AWS == "*"
}

is_public_principal_write(p) if {
	is_object(p)
	p.AWS[_] == "*"
}

normalize_actions_write(a) := [a] if {
	is_string(a)
}

normalize_actions_write(a) := a if {
	is_array(a)
}
