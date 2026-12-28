package main

import rego.v1

# =============================================================================
# Metadata & Shared Helper Tests
# =============================================================================

test_hcl_metadata_integrity if {
	valid_severities := {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	count(__rego_metadata__) == 5
	every meta in __rego_metadata__ {
		startswith(meta.id, "MGC.")
		is_string(meta.title)
		trim_space(meta.title) != ""
		is_string(meta.description)
		trim_space(meta.description) != ""
		meta.severity in valid_severities
		meta.category == "HCL Static Analysis"
	}
}

test_hcl_helpers_blocks_expressions_and_paths if {
	count(hcl_blocks_of({"a": 1})) == 1
	count(hcl_blocks_of([{"a": 1}, {"b": 2}, "ignore"])) == 2
	count(hcl_blocks_of("invalid")) == 0

	hcl_is_pure_expression("${var.api_key}")
	not hcl_is_pure_expression("literal-value")
	not hcl_is_pure_expression("${}")

	hcl_contains_interpolation("Bearer ${var.token}")
	not hcl_contains_interpolation("plain-text")

	hcl_is_hardcoded_literal("Hardcoded123!")
	not hcl_is_hardcoded_literal("${var.api_key}")
	not hcl_is_hardcoded_literal("   ")

	hcl_is_credential_key("db_password")
	hcl_is_credential_key("key_pair_secret")
	not hcl_is_credential_key("key_pair_id")
	not hcl_is_credential_key("access_key_id")
	not hcl_is_credential_key("fetch_credentials")
	not hcl_is_credential_key("ssh_key_name")
	not hcl_is_credential_key("password_min_length")

	hcl_format_path(["db", "credentials", "password"]) == "db.credentials.password"
	hcl_format_path(["items", 1, "token"]) == "items[1].token"
	hcl_format_path([true]) == "[true]"

	hcl_format_msg("MGC.SEC.007", "CRITICAL", "Hardcoded secret") == "[MGC.SEC.007][CRITICAL] Hardcoded secret"
}

# =============================================================================
# MGC.SEC.007 — Disallow Hardcoded Secrets (CRITICAL / deny + LOW identifier warn)
# =============================================================================

test_sec_007_fail_top_level_and_nested_objects_in_locals if {
	secret_top := "TopSecretPass987!"
	secret_nested := "NestedDbPass654!"
	msgs := deny with input as {"locals": [
		{
			"db_password": secret_top,
			"database": {"credentials": {"password": secret_nested}},
		},
		{"second_block_secret": "SecondBlockSecret321!"},
	]}
	some m1 in msgs
	contains(m1, "[MGC.SEC.007][CRITICAL] Local value 'db_password'")
	some m2 in msgs
	contains(m2, "[MGC.SEC.007][CRITICAL] Local value 'database.credentials.password'")
	some m3 in msgs
	contains(m3, "[MGC.SEC.007][CRITICAL] Local value 'second_block_secret'")

	# Ensure literal secret values are never leaked into diagnostic messages.
	every m in msgs {
		not contains(m, secret_top)
		not contains(m, secret_nested)
		not contains(m, "SecondBlockSecret321!")
	}
}

test_sec_007_fail_nested_arrays_and_generic_names_in_locals if {
	gh_pat := "ghp_ExampleHardcodedToken1234567890"
	gl_pat := "glpat-AbCdEfGhIjKlMnOpQrSt1234"
	db_uri := "postgres://admin:SuperSecretPass99@db.internal:5432/app"
	msgs := deny with input as {"locals": [{
		"endpoints": [
			"https://api.example.com",
			{"token": "HardcodedArrayToken!"},
			[gl_pat],
		],
		"raw_pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
		"generic_gh": gh_pat,
		"generic_google": "AIzaSyD-ExampleGoogleApiKey1234567890",
		"generic_uri": db_uri,
		"mixed_interp_secret": sprintf("%s-${var.env}", [gh_pat]),
	}]}
	some m1 in msgs
	contains(m1, "[MGC.SEC.007][CRITICAL] Local value 'endpoints[1].token'")
	some m2 in msgs
	contains(m2, "[MGC.SEC.007][CRITICAL] Local value 'endpoints[2][0]'")
	some m3 in msgs
	contains(m3, "[MGC.SEC.007][CRITICAL] Local value 'raw_pem'")
	some m4 in msgs
	contains(m4, "[MGC.SEC.007][CRITICAL] Local value 'generic_gh'")
	some m5 in msgs
	contains(m5, "[MGC.SEC.007][CRITICAL] Local value 'generic_google'")
	some m6 in msgs
	contains(m6, "[MGC.SEC.007][CRITICAL] Local value 'generic_uri'")
	some m7 in msgs
	contains(m7, "[MGC.SEC.007][CRITICAL] Local value 'mixed_interp_secret'")

	every m in msgs {
		not contains(m, gh_pat)
		not contains(m, gl_pat)
		not contains(m, db_uri)
	}
}

test_sec_007_fail_mgc_provider_credentials_and_alias if {
	msgs := deny with input as {"provider": {"mgc": [
		{
			"api_key": "00000000-0000-4000-8000-000000000000",
			"key_pair_id": "public-key-pair-id",
			"key_pair_secret": "hardcoded-pair-secret",
			"object_storage": [{"key_pair": [{
				"key_id": "nested-public-id",
				"key_secret": "hardcoded-nested-secret",
			}]}],
		},
		{
			"alias": "secondary",
			"api_key": "11111111-1111-4000-8000-111111111111",
		},
	]}}
	some m1 in msgs
	contains(m1, "[MGC.SEC.007][CRITICAL] Provider 'mgc' attribute 'api_key'")
	some m2 in msgs
	contains(m2, "[MGC.SEC.007][CRITICAL] Provider 'mgc' attribute 'key_pair_secret'")
	some m3 in msgs
	contains(m3, "[MGC.SEC.007][CRITICAL] Provider 'mgc' attribute 'object_storage.key_pair.key_secret'")
	some m4 in msgs
	contains(m4, "[MGC.SEC.007][CRITICAL] Provider 'mgc.secondary' attribute 'api_key'")

	# Non-secret identifiers must not trigger CRITICAL deny.
	count(msgs) == 4
}

test_sec_007_warn_aws_access_key_id_as_identifier_not_secret if {
	d_msgs := deny with input as {"locals": [{"aws_key_ref": "AKIAIOSFODNN7EXAMPLE"}]}
	count(d_msgs) == 0

	w_msgs := warn with input as {"locals": [{"aws_key_ref": "AKIAIOSFODNN7EXAMPLE"}]}
	some w in w_msgs
	contains(w, "[MGC.SEC.007][LOW] Local value 'aws_key_ref'")
	not contains(w, "AKIAIOSFODNN7EXAMPLE")
}

test_sec_007_pass_references_secret_manager_identifiers_and_empty if {
	payload := {
		"locals": [
			{
				"db_password": "${var.db_password}",
				"sm_secret": "${data.mgc_secret.db.value}",
				"eph_secret": "${ephemeral.mgc_secret.db.value}",
				"derived": "${local.other_value}",
				"formatted": "${format(\"user=%s\", var.db_user)}",
				"auth_header": "Bearer ${var.api_token}",
				"empty_password": "",
				"blank_token": "   ",
				"env": "production",
				"ssh_key_name": "prod-key",
				"key_pair_id": "00000000-0000-4000-8000-000000000001",
			},
			{"app_label": "orders-api"},
		],
		"provider": {"mgc": [{
			"api_key": "${var.api_key}",
			"key_pair_id": "00000000-0000-4000-8000-000000000001",
			"key_pair_secret": "${var.key_pair_secret}",
			"object_storage": [{"key_pair": [{
				"key_id": "00000000-0000-4000-8000-000000000001",
				"key_secret": "${var.key_pair_secret}",
			}]}],
			"region": "${var.region}",
		}]},
	}
	d_msgs := deny with input as payload
	w_msgs := warn with input as payload
	count(d_msgs) == 0
	count(w_msgs) == 0
}

# =============================================================================
# MGC.SEC.006 — Recommend Ephemeral & Sensitive Controls (LOW / warn)
# =============================================================================

test_sec_006_warn_missing_ephemeral_and_missing_sensitive if {
	msgs := warn with input as {"variable": {
		"db_password": [{
			"type": "${string}",
			"description": "Database password",
			"sensitive": true,
		}],
		"api_token": [{
			"type": "${string}",
			"description": "API token missing both flags",
		}],
	}}
	some m1 in msgs
	contains(m1, "[MGC.SEC.006][LOW] Credential variable 'variable.db_password' does not set 'ephemeral = true'")
	some m2 in msgs
	contains(m2, "[MGC.SEC.006][LOW] Credential variable 'variable.api_token' does not set 'sensitive = true'")
	some m3 in msgs
	contains(m3, "[MGC.SEC.006][LOW] Credential variable 'variable.api_token' does not set 'ephemeral = true'")
	count(msgs) == 3
}

test_sec_006_pass_ephemeral_sensitive_allowlisted_and_generic if {
	msgs := warn with input as {"variable": {
		"db_password": [{
			"type": "${string}",
			"description": "Ephemeral database password",
			"sensitive": true,
			"ephemeral": true,
		}],
		"fetch_credentials": [{
			"type": "${bool}",
			"description": "Whether to fetch credentials",
		}],
		"ssh_key_name": [{
			"type": "${string}",
			"description": "SSH key name",
		}],
		"password_min_length": [{
			"type": "${number}",
			"description": "Minimum password length",
		}],
		"key_pair_id": [{
			"type": "${string}",
			"description": "Object storage key pair identifier",
		}],
		"app_name": [{
			"type": "${string}",
			"description": "Application name",
		}],
	}}
	count(msgs) == 0
}

test_sec_006_suppress_ephemeral_on_incompatible_terraform_version if {
	# ~> 1.9.0 blocks 1.10+: suppresses ephemeral warning, keeps sensitive warning.
	msgs_pessimistic := warn with input as {
		"terraform": [{"required_version": "~> 1.9.0"}],
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass"}]},
	}
	count(msgs_pessimistic) == 1
	some ms in msgs_pessimistic
	contains(ms, "does not set 'sensitive = true'")

	# < 1.10.0 and 0.15.x also suppress ephemeral warning.
	msgs_lt := warn with input as {
		"terraform": [{"required_version": ">= 1.5.0, < 1.10.0"}],
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass", "sensitive": true}]},
	}
	count(msgs_lt) == 0

	msgs_v0 := warn with input as {
		"terraform": [{"required_version": "0.15.5"}],
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass", "sensitive": true}]},
	}
	count(msgs_v0) == 0

	msgs_eq := warn with input as {
		"terraform": [{"required_version": "= 1.8.5"}],
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass", "sensitive": true}]},
	}
	count(msgs_eq) == 0

	# >= 1.10.0 and ~> 1.9 allow 1.10+, so ephemeral warning still fires.
	msgs_compat := warn with input as {
		"terraform": [{"required_version": "~> 1.9"}],
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass", "sensitive": true}]},
	}
	count(msgs_compat) == 1
}

test_sec_006_suppress_ephemeral_on_non_ephemeral_contexts if {
	# Referenced in a non-ephemeral output -> ephemeral not applicable.
	msgs_out := warn with input as {
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass", "sensitive": true}]},
		"output": {"exported_pass": [{"description": "Exported", "value": "${var.db_password}", "sensitive": true}]},
	}
	count(msgs_out) == 0

	# Referenced in a persistent resource attribute -> ephemeral not applicable.
	msgs_res := warn with input as {
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass", "sensitive": true}]},
		"resource": {"mgc_dbaas_instances": {"db": [{"password": "${var.db_password}"}]}},
	}
	count(msgs_res) == 0

	# Referenced in a write-only attribute (*_wo) -> ephemeral IS applicable!
	msgs_wo := warn with input as {
		"variable": {"db_password": [{"type": "${string}", "description": "DB pass", "sensitive": true}]},
		"resource": {"mgc_dbaas_instances": {"db": [{"password_wo": "${var.db_password}"}]}},
	}
	count(msgs_wo) == 1
	some mw in msgs_wo
	contains(mw, "does not set 'ephemeral = true'")
}

# =============================================================================
# MGC.VAR.003 — Ensure Description (LOW / warn)
# =============================================================================

test_var_003_warn_missing_empty_whitespace_and_invalid_type if {
	msgs := warn with input as {
		"variable": {
			"no_desc": [{"type": "${string}"}],
			"empty_desc": [{"type": "${string}", "description": ""}],
			"blank_desc": [{"type": "${string}", "description": "   \t\n"}],
			"num_desc": [{"type": "${string}", "description": 123}],
			"bool_desc": [{"type": "${string}", "description": true}],
			"malformed": "not-a-block",
		},
		"output": {
			"out_no_desc": [{"value": "${var.no_desc}"}],
			"out_blank": [{"description": "   ", "value": "${var.no_desc}"}],
			"out_obj_desc": [{"description": {}, "value": "${var.no_desc}"}],
			"malformed_out": 42,
		},
	}
	some m1 in msgs
	contains(m1, "[MGC.VAR.003][LOW] Variable 'variable.no_desc' has a missing or non-string 'description'.")
	some m2 in msgs
	contains(m2, "[MGC.VAR.003][LOW] Variable 'variable.empty_desc' has a empty or whitespace-only 'description'.")
	some m3 in msgs
	contains(m3, "[MGC.VAR.003][LOW] Variable 'variable.blank_desc' has a empty or whitespace-only 'description'.")
	some m4 in msgs
	contains(m4, "[MGC.VAR.003][LOW] Variable 'variable.num_desc' has a missing or non-string 'description'.")
	some m5 in msgs
	contains(m5, "[MGC.VAR.003][LOW] Variable 'variable.bool_desc' has a missing or non-string 'description'.")
	some m6 in msgs
	contains(m6, "[MGC.VAR.003][LOW] Output 'output.out_no_desc' has a missing or non-string 'description'.")
	some m7 in msgs
	contains(m7, "[MGC.VAR.003][LOW] Output 'output.out_blank' has a empty or whitespace-only 'description'.")
	some m8 in msgs
	contains(m8, "[MGC.VAR.003][LOW] Output 'output.out_obj_desc' has a missing or non-string 'description'.")
	count(msgs) == 8
}

test_var_003_pass_valid_descriptions if {
	msgs := warn with input as {
		"variable": {
			"app_name": [{"type": "${string}", "description": "Application name"}],
			"legacy_obj_var": {"type": "${string}", "description": "Legacy single object"},
		},
		"output": {
			"vpc_id": [{"description": "Created VPC ID", "value": "${mgc_network_vpcs.this.id}"}],
			"legacy_obj_out": {"description": "Legacy output", "value": "${var.app_name}"},
		},
	}
	count(msgs) == 0
}

# =============================================================================
# MGC.VAR.002 — Ensure Explicit Type (LOW / warn)
# =============================================================================

test_var_002_warn_missing_empty_invalid_and_any if {
	msgs := warn with input as {"variable": {
		"untyped_var": [{"description": "Missing type"}],
		"empty_type": [{"description": "Empty string", "type": ""}],
		"blank_type": [{"description": "Whitespace", "type": "   "}],
		"empty_expr_type": [{"description": "Empty expr", "type": "${}"}],
		"num_type": [{"description": "Invalid number", "type": 123}],
		"any_var": [{"description": "Generic any", "type": "${any}"}],
	}}
	some m1 in msgs
	contains(m1, "[MGC.VAR.002][LOW] Variable 'variable.untyped_var' does not declare an explicit 'type' constraint.")
	some m2 in msgs
	contains(m2, "[MGC.VAR.002][LOW] Variable 'variable.empty_type' does not declare an explicit 'type' constraint.")
	some m3 in msgs
	contains(m3, "[MGC.VAR.002][LOW] Variable 'variable.blank_type' does not declare an explicit 'type' constraint.")
	some m4 in msgs
	contains(m4, "[MGC.VAR.002][LOW] Variable 'variable.empty_expr_type' does not declare an explicit 'type' constraint.")
	some m5 in msgs
	contains(m5, "[MGC.VAR.002][LOW] Variable 'variable.num_type' does not declare an explicit 'type' constraint.")
	some m6 in msgs
	contains(m6, "[MGC.VAR.002][LOW] Variable 'variable.any_var' uses the generic 'any' type constraint.")

	# 'any' must NOT trigger the missing-type warning.
	every m in msgs {
		not contains(m, "Variable 'variable.any_var' does not declare")
	}
	count(msgs) == 6
}

test_var_002_pass_all_valid_terraform_types if {
	msgs := warn with input as {"variable": {
		"t_string": [{"type": "${string}", "description": "Primitive string"}],
		"t_number": [{"type": "${number}", "description": "Primitive number"}],
		"t_bool": [{"type": "${bool}", "description": "Primitive bool"}],
		"t_list": [{"type": "${list(string)}", "description": "List type"}],
		"t_map": [{"type": "${map(number)}", "description": "Map type"}],
		"t_set": [{"type": "${set(string)}", "description": "Set type"}],
		"t_object": [{
			"type": "${object({\n    name = string\n    port = optional(number, 443)\n    tags = map(string)\n  })}",
			"description": "Object type",
		}],
		"t_tuple": [{"type": "${tuple([string, number, bool])}", "description": "Tuple type"}],
		"t_alt_obj": [{"type": {"name": "string"}, "description": "Alternative parser object"}],
		"t_alt_arr": [{"type": ["string", "number"], "description": "Alternative parser tuple"}],
	}}
	count(msgs) == 0
}

# =============================================================================
# MGC.VAR.001 — Ensure Validation Block (MEDIUM / deny)
# =============================================================================

test_var_001_fail_critical_vars_without_validation if {
	msgs := deny with input as {"variable": {
		"vpc_cidr": [{"type": "${string}", "description": "VPC CIDR"}],
		"region": [{"type": "${string}", "description": "Region"}],
		"az": [{"type": "${string}", "description": "AZ"}],
		"db_port": [{"type": "${number}", "description": "DB port"}],
		"environment": [{"type": "${string}", "description": "Env"}],
		"iam_role": [{"type": "${string}", "description": "Role"}],
		"db_engine": [{"type": "${string}", "description": "Engine"}],
		"retention_days": [{"type": "${number}", "description": "Retention"}],
	}}
	count(msgs) == 8
	every m in msgs {
		contains(m, "[MGC.VAR.001][MEDIUM]")
		contains(m, "does not define a 'validation {}' block")
	}
}

test_var_001_fail_invalid_and_empty_validation_blocks if {
	msgs := deny with input as {"variable": {
		"vpc_cidr": [{
			"type": "${string}",
			"description": "Empty validation block",
			"validation": [{}],
		}],
		"region": [{
			"type": "${string}",
			"description": "Missing condition",
			"validation": [{"error_message": "Invalid region."}],
		}],
		"db_port": [{
			"type": "${number}",
			"description": "Blank error_message",
			"validation": [{"condition": "${var.db_port > 0}", "error_message": "   "}],
		}],
		"environment": [{
			"type": "${string}",
			"description": "Multiple validations with second invalid",
			"validation": [
				{"condition": "${contains([\"dev\", \"prod\"], var.environment)}", "error_message": "Invalid env."},
				{"condition": "${}", "error_message": ""},
			],
		}],
	}}
	some m_cidr_c in msgs
	contains(m_cidr_c, "Critical variable 'variable.vpc_cidr' has an invalid 'validation[0]' block: missing or invalid 'condition'")
	some m_cidr_e in msgs
	contains(m_cidr_e, "Critical variable 'variable.vpc_cidr' has an invalid 'validation[0]' block: missing or empty 'error_message'")
	some m_reg in msgs
	contains(m_reg, "Critical variable 'variable.region' has an invalid 'validation[0]' block: missing or invalid 'condition'")
	some m_port in msgs
	contains(m_port, "Critical variable 'variable.db_port' has an invalid 'validation[0]' block: missing or empty 'error_message'")
	some m_env_c in msgs
	contains(m_env_c, "Critical variable 'variable.environment' has an invalid 'validation[1]' block: missing or invalid 'condition'")
	some m_env_e in msgs
	contains(m_env_e, "Critical variable 'variable.environment' has an invalid 'validation[1]' block: missing or empty 'error_message'")
	count(msgs) == 6
}

test_var_001_pass_valid_validations_and_non_critical_regex_guard if {
	msgs := deny with input as {"variable": {
		"vpc_cidr": [{
			"type": "${string}",
			"description": "VPC CIDR block",
			"validation": [{
				"condition": "${can(cidrhost(var.vpc_cidr, 0))}",
				"error_message": "Invalid CIDR.",
			}],
		}],
		"region": [{
			"type": "${string}",
			"description": "Region with multiple validations",
			"validation": [
				{"condition": "${contains([\"br-ne1\", \"br-se1\"], var.region)}", "error_message": "Invalid region."},
				{"condition": true, "error_message": "Structural boolean condition accepted."},
			],
		}],
		# Non-critical toggle and generic variables
		"enable_port_forwarding": [{"type": "${bool}", "description": "Toggle flag"}],
		"project_name": [{"type": "${string}", "description": "Project label"}],
		# Previously false-positive names (substring matches on port/role/env)
		"report_name": [{"type": "${string}", "description": "Report name"}],
		"support_email": [{"type": "${string}", "description": "Support contact"}],
		"controller": [{"type": "${string}", "description": "Controller identifier"}],
		"prevent_destroy": [{"type": "${bool}", "description": "Lifecycle flag"}],
		"passport": [{"type": "${string}", "description": "Document identifier"}],
		"export_path": [{"type": "${string}", "description": "Export destination"}],
		"payroll": [{"type": "${string}", "description": "Department label"}],
		"scroll": [{"type": "${string}", "description": "UI behavior"}],
		"inventory_id": [{"type": "${string}", "description": "Inventory ID"}],
		"revenue": [{"type": "${number}", "description": "Business metric"}],
	}}
	count(msgs) == 0
}
