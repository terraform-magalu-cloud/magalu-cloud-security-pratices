package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.004",
	"title": "Disallow hardcoded secrets inside VM user_data",
	"description": "Detects hardcoded private keys, API tokens, or credential assignments inside 'mgc_virtual_machine_instances.user_data' (plain text or Base64-encoded).",
	"severity": "CRITICAL",
	"category": "Security",
}

sec004_secret_regex := `(-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z\-_]{30,}|AKIA[0-9A-Z]{16}|(?i)(password|passwd|api_key|secret|token)\s*[:=]\s*["']?[A-Za-z0-9_\-\.!@#$%^&*]{8,})`

sec004_has_secret(raw) if {
	is_string(raw)
	regex.match(sec004_secret_regex, raw)
}

sec004_has_secret(raw) if {
	is_string(raw)
	base64.is_valid(raw)
	decoded := base64.decode(raw)
	regex.match(sec004_secret_regex, decoded)
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "mgc_virtual_machine_instances"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	sec004_has_secret(config.user_data)

	msg := sprintf("[MGC.SEC.004][CRITICAL] VM instance '%s' appears to contain hardcoded credentials or private keys inside 'user_data'.", [resource_change.address])
}
