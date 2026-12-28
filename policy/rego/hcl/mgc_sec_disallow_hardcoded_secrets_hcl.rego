package main

import rego.v1

# MGC.SEC.007 — Static HCL2 secret detection for Terraform 'locals' and 'provider "mgc"'.
# Limitation: static regex/key-based analysis cannot guarantee universal secret detection;
# run dedicated secret scanners (e.g., Gitleaks, TruffleHog) alongside this policy in CI/CD.

__rego_metadata__ contains {
	"id": "MGC.SEC.007",
	"title": "Disallow hardcoded secrets in locals and provider blocks",
	"description": "Recursively detects hardcoded literal credentials, API keys, tokens, credential URIs, or private keys inside Terraform 'locals' (including nested objects and arrays) and sensitive 'provider mgc' attributes ('api_key', 'key_pair_secret', 'object_storage.key_pair.key_secret'). Intended as a fast HCL guardrail complementary to dedicated secret scanners (e.g., Gitleaks, TruffleHog).",
	"severity": "CRITICAL",
	"category": "HCL Static Analysis",
}

# Effective secret material patterns (excludes non-secret credential identifiers such as AWS AKIA*).
sec007_secret_value_regex := `(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9\-_]{20,}|AIza[0-9A-Za-z\-_]{30,}|xox[baprs]-[0-9A-Za-z\-]{10,}|(sk|rk)_live_[0-9A-Za-z]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(postgres|postgresql|mysql|mariadb|mongodb(\+srv)?|redis|rediss|amqp|amqps)://[^/\s:@$]*:[^/\s@$]{4,}@)`

# Credential identifiers (not secret material on their own, reported as advisory WARN).
sec007_credential_identifier_regex := `\bAKIA[0-9A-Z]{16}\b`

sec007_strip_interpolations(val) := regex.replace(val, `\$\{[^}]+\}`, "")

sec007_has_secret_pattern(val) if {
	regex.match(sec007_secret_value_regex, sec007_strip_interpolations(val))
}

sec007_leaf_key(path) := key if {
	count(path) > 0
	key := path[count(path) - 1]
	is_string(key)
}

sec007_flagged_by_key(path, val) if {
	key := sec007_leaf_key(path)
	hcl_is_credential_key(key)
	hcl_is_hardcoded_literal(val)
	not hcl_contains_interpolation(val)
}

sec007_provider_label(blk) := sprintf("mgc.%s", [blk.alias]) if {
	is_string(blk.alias)
	trim_space(blk.alias) != ""
} else := "mgc"

# 1. Hardcoded literal assigned to a sensitive key anywhere inside locals (recursive).
deny contains msg if {
	blk := hcl_blocks_of(object.get(input, "locals", null))[_]
	walk(blk, [path, val])
	sec007_flagged_by_key(path, val)

	attr_path := hcl_format_path(path)
	msg := hcl_format_msg(
		"MGC.SEC.007",
		"CRITICAL",
		sprintf("Local value '%s' appears to contain a hardcoded secret literal. Pass secrets via sensitive/ephemeral variables or a secret manager.", [attr_path]),
	)
}

# 2. High-confidence secret material pattern anywhere inside locals (generic keys, nested arrays, or mixed interpolations).
deny contains msg if {
	blk := hcl_blocks_of(object.get(input, "locals", null))[_]
	walk(blk, [path, val])
	count(path) > 0
	hcl_is_hardcoded_literal(val)
	not sec007_flagged_by_key(path, val)
	sec007_has_secret_pattern(val)

	attr_path := hcl_format_path(path)
	msg := hcl_format_msg(
		"MGC.SEC.007",
		"CRITICAL",
		sprintf("Local value '%s' contains hardcoded secret material (token, private key, or credential URI). Never commit secrets in HCL.", [attr_path]),
	)
}

# 3. Advisory warning for hardcoded credential identifiers (e.g., AWS Access Key ID) separated from secret material.
warn contains msg if {
	blk := hcl_blocks_of(object.get(input, "locals", null))[_]
	walk(blk, [path, val])
	count(path) > 0
	hcl_is_hardcoded_literal(val)
	not sec007_flagged_by_key(path, val)
	not sec007_has_secret_pattern(val)
	regex.match(sec007_credential_identifier_regex, sec007_strip_interpolations(val))

	attr_path := hcl_format_path(path)
	msg := hcl_format_msg(
		"MGC.SEC.007",
		"LOW",
		sprintf("Local value '%s' contains a hardcoded credential identifier (e.g., AWS Access Key ID). Prefer variables or runtime identity federation instead of static identifiers.", [attr_path]),
	)
}

# 4. Sensitive top-level attributes in provider "mgc" (excludes non-secret 'key_pair_id').
deny contains msg if {
	mgc_raw := object.get(object.get(input, "provider", {}), "mgc", null)
	blk := hcl_blocks_of(mgc_raw)[_]
	some attr in {"api_key", "key_pair_secret"}
	val := object.get(blk, attr, null)
	hcl_is_hardcoded_literal(val)
	not hcl_contains_interpolation(val)

	msg := hcl_format_msg(
		"MGC.SEC.007",
		"CRITICAL",
		sprintf("Provider '%s' attribute '%s' is set to a hardcoded literal. Use variables or environment variables instead.", [sec007_provider_label(blk), attr]),
	)
}

# 5. Sensitive nested attribute 'object_storage.key_pair.key_secret' in provider "mgc" (excludes 'key_id').
deny contains msg if {
	mgc_raw := object.get(object.get(input, "provider", {}), "mgc", null)
	blk := hcl_blocks_of(mgc_raw)[_]
	os_blk := hcl_blocks_of(object.get(blk, "object_storage", null))[_]
	kp_blk := hcl_blocks_of(object.get(os_blk, "key_pair", null))[_]
	val := object.get(kp_blk, "key_secret", null)
	hcl_is_hardcoded_literal(val)
	not hcl_contains_interpolation(val)

	msg := hcl_format_msg(
		"MGC.SEC.007",
		"CRITICAL",
		sprintf("Provider '%s' attribute 'object_storage.key_pair.key_secret' is set to a hardcoded literal. Use variables or environment variables instead.", [sec007_provider_label(blk)]),
	)
}
