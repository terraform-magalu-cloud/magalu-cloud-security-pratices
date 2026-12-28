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
	stmt := storage007_statements(policy_doc)[_]
	is_string(stmt.Effect)
	lower(stmt.Effect) == "allow"

	storage007_is_public_principal(stmt.Principal)

	actions := storage007_normalize_actions(stmt.Action)
	action := actions[_]
	storage007_is_write_action(action)

	msg := sprintf("[MGC.STORAGE.007][CRITICAL] Object Storage Bucket '%s' allows public write access via bucket 'policy' (action '%s' for Principal '*').", [resource_change.address, action])
}

# Current provider schema (>= 0.56.0): overly permissive CORS allowing write methods from any origin
deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_object_storage_buckets"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	cors_rule := storage007_cors_rules(object.get(config, "cors", null))[_]
	cors_rule.allowed_origins[_] == "*"
	method := cors_rule.allowed_methods[_]
	is_string(method)
	upper(trim_space(method)) in {"PUT", "POST", "DELETE"}

	msg := sprintf("[MGC.STORAGE.007][CRITICAL] Object Storage Bucket '%s' allows public write CORS method '%s' from origin '*'.", [resource_change.address, method])
}

storage007_statements(doc) := [doc.Statement] if {
	is_object(doc.Statement)
} else := [s | some s in doc.Statement; is_object(s)] if {
	is_array(doc.Statement)
} else := []

storage007_cors_rules(cors) := [cors] if {
	is_object(cors)
} else := [r | some r in cors; is_object(r)] if {
	is_array(cors)
} else := []

storage007_is_public_aws_principal(v) if {
	is_string(v)
	lower(trim_space(v)) in {"*", "arn:aws:iam::*:root"}
}

storage007_is_public_aws_principal(v) if {
	is_array(v)
	some item in v
	is_string(item)
	lower(trim_space(item)) in {"*", "arn:aws:iam::*:root"}
}

storage007_is_public_principal(p) if {
	is_string(p)
	trim_space(p) == "*"
}

storage007_is_public_principal(p) if {
	is_array(p)
	some item in p
	is_string(item)
	trim_space(item) == "*"
}

storage007_is_public_principal(p) if {
	is_object(p)
	storage007_is_public_aws_principal(object.get(p, "AWS", null))
}

storage007_normalize_actions(a) := [a] if {
	is_string(a)
} else := a if {
	is_array(a)
} else := []

storage007_is_write_action(action) if {
	is_string(action)
	a := lower(trim_space(action))
	a in {"*", "s3:*", "s3:abortmultipartupload", "s3:restoreobject"}
}

storage007_is_write_action(action) if {
	is_string(action)
	a := lower(trim_space(action))
	startswith(a, "s3:put")
}

storage007_is_write_action(action) if {
	is_string(action)
	a := lower(trim_space(action))
	startswith(a, "s3:delete")
}
