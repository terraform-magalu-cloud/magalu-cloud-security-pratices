package main

import rego.v1

# Shared helpers for Layer 2 static HCL2 policies (policy/rego/hcl/).
# Intentionally defines no __rego_metadata__ so scripts/generate_docs.py ignores it.

# Normalizes a single HCL block object (Conftest <= 0.56 / mocks) or an array of
# block objects (Conftest >= 0.71 / multiple blocks) into an array of objects.
hcl_blocks_of(raw) := [raw] if {
	is_object(raw)
} else := [blk | some blk in raw; is_object(blk)] if {
	is_array(raw)
} else := []

# Returns true when val is a pure Terraform expression serialized by hcl2json,
# e.g. "${var.api_key}", "${data.mgc_secret.db.value}", "${format(\"%s\", var.x)}".
hcl_is_pure_expression(val) if {
	is_string(val)
	trimmed := trim_space(val)
	startswith(trimmed, "${")
	endswith(trimmed, "}")
	count(trimmed) > 3
	inner := trim_space(substring(trimmed, 2, count(trimmed) - 3))
	inner != ""
}

# Returns true when val is a string containing any Terraform interpolation "${...}".
hcl_contains_interpolation(val) if {
	is_string(val)
	regex.match(`\$\{[^}]+\}`, val)
}

# Returns true when val is a non-empty string that is not a pure Terraform expression.
hcl_is_hardcoded_literal(val) if {
	is_string(val)
	trimmed := trim_space(val)
	trimmed != ""
	not hcl_is_pure_expression(trimmed)
}

# Token-aware classification of credential-like variable/attribute names, with a
# centralized allowlist of boolean/action prefixes and non-secret suffixes.
hcl_is_credential_key(name) if {
	is_string(name)
	n := lower(trim_space(name))
	regex.match(`(^|[_-])(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|key[_-]?pair[_-]?secret|credential|credentials|auth[_-]?key|signing[_-]?key|encryption[_-]?key)([_-]|$)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate|require|enforce|validate|check)[_-]`, n)
	not regex.match(`[_-](name|names|id|ids|arn|arns|path|paths|ttl|length|min[_-]?length|max[_-]?length|enabled|disabled|count|rotation[_-]?days|version|versions|ref|refs|key[_-]?id|type|format|policy|policies|algorithm|uri|url|endpoint|file|filename)$`, n)
}

hcl_format_path_part(part, idx) := sprintf("%s", [part]) if {
	is_string(part)
	idx == 0
} else := sprintf(".%s", [part]) if {
	is_string(part)
	idx > 0
} else := sprintf("[%d]", [part]) if {
	is_number(part)
} else := sprintf("[%v]", [part])

# Formats a walk() path array into a human-readable dotted/indexed path,
# e.g. ["db", "credentials", "password"] -> "db.credentials.password",
#      ["items", 1, "token"]             -> "items[1].token".
hcl_format_path(parts) := concat("", [hcl_format_path_part(part, idx) | some idx, part in parts])

# Formats standardized policy diagnostic messages: "[ID][SEVERITY] <body>".
hcl_format_msg(id, severity, body) := sprintf("[%s][%s] %s", [id, severity, body])
