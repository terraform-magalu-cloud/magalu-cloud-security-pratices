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
	sec002_is_sensitive_name(var_name)
	val := object.get(var_cfg, "default", null)
	val != null
	not is_boolean(val)
	val != ""

	msg := sprintf("[MGC.SEC.002][CRITICAL] Sensitive variable '%s' defines a non-empty 'default' value (hardcoded secret risk).", [var_name])
}
