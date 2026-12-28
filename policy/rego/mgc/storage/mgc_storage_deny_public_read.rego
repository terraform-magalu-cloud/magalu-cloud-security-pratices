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
	stmt := storage006_statements(policy_doc)[_]
	is_string(stmt.Effect)
	lower(stmt.Effect) == "allow"

	storage006_is_public_principal(stmt.Principal)

	actions := storage006_normalize_actions(stmt.Action)
	action := actions[_]
	storage006_is_read_action(action)

	msg := sprintf("[MGC.STORAGE.006][CRITICAL] Object Storage Bucket '%s' allows public read access via bucket 'policy' (action '%s' for Principal '*').", [resource_change.address, action])
}

storage006_statements(doc) := [doc.Statement] if {
	is_object(doc.Statement)
} else := [s | some s in doc.Statement; is_object(s)] if {
	is_array(doc.Statement)
} else := []

storage006_is_public_aws_principal(v) if {
	is_string(v)
	lower(trim_space(v)) in {"*", "arn:aws:iam::*:root"}
}

storage006_is_public_aws_principal(v) if {
	is_array(v)
	some item in v
	is_string(item)
	lower(trim_space(item)) in {"*", "arn:aws:iam::*:root"}
}

storage006_is_public_principal(p) if {
	is_string(p)
	trim_space(p) == "*"
}

storage006_is_public_principal(p) if {
	is_array(p)
	some item in p
	is_string(item)
	trim_space(item) == "*"
}

storage006_is_public_principal(p) if {
	is_object(p)
	storage006_is_public_aws_principal(object.get(p, "AWS", null))
}

storage006_normalize_actions(a) := [a] if {
	is_string(a)
} else := a if {
	is_array(a)
} else := []

storage006_is_read_action(action) if {
	is_string(action)
	a := lower(trim_space(action))
	a in {"*", "s3:*"}
}

storage006_is_read_action(action) if {
	is_string(action)
	a := lower(trim_space(action))
	startswith(a, "s3:get")
}

storage006_is_read_action(action) if {
	is_string(action)
	a := lower(trim_space(action))
	startswith(a, "s3:list")
}
