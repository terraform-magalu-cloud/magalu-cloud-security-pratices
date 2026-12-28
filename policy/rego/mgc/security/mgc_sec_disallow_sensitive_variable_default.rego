package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.002",
	"title": "Disallow hardcoded default values on sensitive variables",
	"description": "Detects Terraform variables whose names indicate sensitive data that define a non-empty 'default' value in code.",
	"severity": "CRITICAL",
	"category": "Security",
}

sec002_is_sensitive_name(name) if {
	n := lower(name)
	regex.match(`(password|passwd|secret|token|api_key|private_key|access_key|client_secret|credential|dsn|conn_str)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate)_`, n)
	not regex.match(`_(name|id|ids|arn|path|ttl|length|enabled|count|rotation_days|version)$`, n)
}

deny contains msg if {
	walk(input.configuration, [_, mod])
	is_object(mod)
	some var_name, var_cfg in mod.variables
	sec002_is_sensitive_name(var_name)
	val := object.get(var_cfg, "default", null)
	val != null
	not is_boolean(val)
	val != ""

	msg := sprintf("[MGC.SEC.002][CRITICAL] Sensitive variable '%s' defines a non-empty 'default' value (hardcoded secret risk).", [var_name])
}
