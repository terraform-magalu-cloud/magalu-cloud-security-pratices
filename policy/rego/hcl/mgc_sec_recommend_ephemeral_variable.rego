package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.006",
	"title": "Recommend ephemeral = true for transient credential variables",
	"description": "Recommends setting 'ephemeral = true' (Terraform 1.10+) on variables holding transient credentials (passwords, tokens, API keys, secrets) so their values are never persisted to Terraform state or plan artifacts.",
	"severity": "LOW",
	"category": "HCL Static Analysis",
}

sec006_is_credential_name(name) if {
	n := lower(name)
	regex.match(`(password|passwd|secret|token|api_key|private_key|access_key|client_secret|credential|key_pair_secret)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate)_`, n)
	not regex.match(`_(name|id|ids|arn|path|ttl|length|enabled|count|rotation_days|version)$`, n)
}

sec006_var_configs(raw) := [raw] if {
	is_object(raw)
} else := [cfg | some cfg in raw; is_object(cfg)] if {
	is_array(raw)
} else := []

warn contains msg if {
	some var_name, raw_cfg in input.variable
	var_cfg := sec006_var_configs(raw_cfg)[_]
	sec006_is_credential_name(var_name)
	object.get(var_cfg, "ephemeral", false) != true

	msg := sprintf("[MGC.SEC.006][LOW] Credential variable '%s' does not set 'ephemeral = true'. Consider enabling ephemeral variables (Terraform 1.10+) to avoid persisting secrets in state/plan.", [var_name])
}
