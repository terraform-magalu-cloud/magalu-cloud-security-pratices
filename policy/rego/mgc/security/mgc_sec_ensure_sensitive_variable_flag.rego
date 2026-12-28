package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.001",
	"title": "Ensure sensitive variables set sensitive = true",
	"description": "Detects Terraform variables whose names indicate sensitive data (passwords, secrets, tokens, API keys, private keys) that do not set 'sensitive = true'.",
	"severity": "HIGH",
	"category": "Security",
}

sec001_is_sensitive_name(name) if {
	n := lower(name)
	regex.match(`(password|passwd|secret|token|api_key|private_key|access_key|client_secret|credential|dsn|conn_str)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate)_`, n)
	not regex.match(`_(name|id|ids|arn|path|ttl|length|enabled|count|rotation_days|version)$`, n)
}

deny contains msg if {
	walk(input.configuration, [_, mod])
	is_object(mod)
	some var_name, var_cfg in mod.variables
	sec001_is_sensitive_name(var_name)
	object.get(var_cfg, "sensitive", false) != true

	msg := sprintf("[MGC.SEC.001][HIGH] Variable '%s' appears to hold sensitive data but does not set 'sensitive = true'.", [var_name])
}
