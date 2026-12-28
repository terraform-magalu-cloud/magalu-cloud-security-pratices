package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.007",
	"title": "Disallow hardcoded secrets in locals and provider blocks",
	"description": "Detects hardcoded literal credentials, API keys, tokens, or private keys inside Terraform 'locals' and 'provider mgc' blocks.",
	"severity": "CRITICAL",
	"category": "HCL Static Analysis",
}

sec007_sensitive_key(name) if {
	n := lower(name)
	regex.match(`(password|passwd|secret|token|api_key|private_key|access_key|client_secret|key_pair_secret|credential)`, n)
	not regex.match(`^(enable|disable|create|fetch|use|allow|skip|include|exclude|has|is|should|auto|manage|rotate|generate)_`, n)
	not regex.match(`_(name|id|ids|arn|path|ttl|length|enabled|count|rotation_days|version)$`, n)
}

sec007_secret_value_regex := `(-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z\-_]{30,}|AKIA[0-9A-Z]{16})`

sec007_is_hardcoded_literal(val) if {
	is_string(val)
	trimmed := trim_space(val)
	trimmed != ""
	not startswith(trimmed, "${")
}

sec007_local_blocks contains blk if {
	is_object(input.locals)
	blk := input.locals
}

sec007_local_blocks contains blk if {
	is_array(input.locals)
	blk := input.locals[_]
	is_object(blk)
}

sec007_mgc_provider_blocks contains blk if {
	p := object.get(input.provider, "mgc", null)
	is_object(p)
	blk := p
}

sec007_mgc_provider_blocks contains blk if {
	p := object.get(input.provider, "mgc", null)
	is_array(p)
	blk := p[_]
	is_object(blk)
}

deny contains msg if {
	blk := sec007_local_blocks[_]
	some k, v in blk
	sec007_sensitive_key(k)
	sec007_is_hardcoded_literal(v)

	msg := sprintf("[MGC.SEC.007][CRITICAL] Local value '%s' appears to contain a hardcoded secret literal. Pass secrets via sensitive/ephemeral variables or a secret manager.", [k])
}

deny contains msg if {
	blk := sec007_local_blocks[_]
	some k, v in blk
	not sec007_sensitive_key(k)
	sec007_is_hardcoded_literal(v)
	regex.match(sec007_secret_value_regex, v)

	msg := sprintf("[MGC.SEC.007][CRITICAL] Local value '%s' contains a hardcoded token or private key material.", [k])
}

deny contains msg if {
	blk := sec007_mgc_provider_blocks[_]
	some attr in {"api_key", "key_pair_secret"}
	v := object.get(blk, attr, null)
	sec007_is_hardcoded_literal(v)

	msg := sprintf("[MGC.SEC.007][CRITICAL] Provider 'mgc' attribute '%s' is set to a hardcoded literal. Use variables or environment variables instead.", [attr])
}
