package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.004",
	"title": "Disallow hardcoded secrets inside VM user_data",
	"description": "Detects hardcoded private keys, API tokens, or credential assignments inside 'mgc_virtual_machine_instances.user_data' (plain text or Base64-encoded).",
	"severity": "CRITICAL",
	"category": "Security",
}

sec004_secret_regex := `(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9\-_]{20,}|AIza[0-9A-Za-z\-_]{30,}|xox[baprs]-[0-9A-Za-z\-]{10,}|(sk|rk)_live_[0-9A-Za-z]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(postgres|postgresql|mysql|mariadb|mongodb(\+srv)?|redis|rediss|amqp|amqps)://[^/\s:@$]*:[^/\s@$]{4,}@|AKIA[0-9A-Z]{16}|(?i)(password|passwd|api_key|secret|token)\s*[:=]\s*["']?[A-Za-z0-9_\-\.!@#$%^&*]{8,})`

sec004_has_secret(raw) if {
	is_string(raw)
	regex.match(sec004_secret_regex, raw)
}

sec004_has_secret(raw) if {
	is_string(raw)
	cleaned := regex.replace(raw, `\s+`, "")
	cleaned != ""
	base64.is_valid(cleaned)
	decoded := base64.decode(cleaned)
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
