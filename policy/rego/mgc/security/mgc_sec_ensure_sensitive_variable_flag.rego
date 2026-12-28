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
	is_string(name)
	n := lower(trim_space(name))
	regex.match(`(^|[_-])(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|key[_-]?pair[_-]?secret|credential|credentials|dsn|conn[_-]?str)([_-]|$)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate|require|enforce|validate|check)[_-]`, n)
	not regex.match(`[_-](name|names|id|ids|arn|arns|path|paths|ttl|length|min[_-]?length|max[_-]?length|enabled|disabled|count|rotation[_-]?days|version|versions|ref|refs|key[_-]?id|type|format|policy|policies)$`, n)
}

deny contains msg if {
	walk(input.configuration, [_, mod])
	is_object(mod)
	some var_name, var_cfg in mod.variables
	sec001_is_sensitive_name(var_name)
	object.get(var_cfg, "sensitive", false) != true

	msg := sprintf("[MGC.SEC.001][HIGH] Variable '%s' appears to hold sensitive data but does not set 'sensitive = true'.", [var_name])
}
