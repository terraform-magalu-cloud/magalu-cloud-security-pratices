package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.003",
	"title": "Ensure sensitive outputs set sensitive = true",
	"description": "Detects Terraform outputs whose names indicate sensitive data that do not set 'sensitive = true', preventing plaintext exposure in CLI and CI logs.",
	"severity": "HIGH",
	"category": "Security",
}

sec003_is_sensitive_name(name) if {
	n := lower(name)
	regex.match(`(password|passwd|secret|token|api_key|private_key|access_key|client_secret|credential|dsn|conn_str|kubeconfig)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate)_`, n)
	not regex.match(`_(name|id|ids|arn|path|ttl|length|enabled|count|rotation_days|version)$`, n)
}

deny contains msg if {
	walk(input.configuration, [_, mod])
	is_object(mod)
	some out_name, out_cfg in mod.outputs
	sec003_is_sensitive_name(out_name)
	object.get(out_cfg, "sensitive", false) != true

	msg := sprintf("[MGC.SEC.003][HIGH] Output '%s' appears to expose sensitive data without 'sensitive = true'.", [out_name])
}
