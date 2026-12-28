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
	is_string(name)
	n := lower(trim_space(name))
	regex.match(`(^|[_-])(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|key[_-]?pair[_-]?secret|credential|credentials|dsn|conn[_-]?str|kubeconfig)([_-]|$)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate|require|enforce|validate|check)[_-]`, n)
	not regex.match(`[_-](name|names|id|ids|arn|arns|path|paths|ttl|length|min[_-]?length|max[_-]?length|enabled|disabled|count|rotation[_-]?days|version|versions|ref|refs|key[_-]?id|type|format|policy|policies)$`, n)
}

deny contains msg if {
	walk(input.configuration, [_, mod])
	is_object(mod)
	some out_name, out_cfg in mod.outputs
	sec003_is_sensitive_name(out_name)
	object.get(out_cfg, "sensitive", false) != true

	msg := sprintf("[MGC.SEC.003][HIGH] Output '%s' appears to expose sensitive data without 'sensitive = true'.", [out_name])
}
