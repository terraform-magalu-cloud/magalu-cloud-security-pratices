package main

import rego.v1

test_var_001_fail_critical_var_without_validation if {
	msgs := deny with input as {"variable": {
		"vpc_cidr": {
			"type": "${string}",
			"description": "VPC CIDR block",
		},
	}}
	some msg in msgs
	contains(msg, "[MGC.VAR.001][MEDIUM]")
}

test_var_001_pass_critical_var_with_validation_and_non_critical_var if {
	msgs := deny with input as {"variable": {
		"vpc_cidr": {
			"type": "${string}",
			"description": "VPC CIDR block",
			"validation": {
				"condition": "${can(cidrhost(var.vpc_cidr, 0))}",
				"error_message": "Invalid CIDR.",
			},
		},
		"region": {
			"type": "${string}",
			"description": "Magalu Cloud region",
			"validation": [{"condition": "${contains([\"br-ne1\", \"br-se1\"], var.region)}", "error_message": "Invalid region."}],
		},
		"enable_port_forwarding": {
			"type": "${bool}",
			"description": "Toggle flag",
		},
		"project_name": {
			"type": "${string}",
			"description": "Project label",
		},
	}}
	count(msgs) == 0
}

test_var_002_fail_missing_type if {
	msgs := deny with input as {"variable": {
		"untyped_var": {"description": "Missing type"},
	}}
	some msg in msgs
	contains(msg, "[MGC.VAR.002][LOW]")
}

test_var_003_fail_missing_variable_and_output_description if {
	msgs := deny with input as {
		"variable": {"app_name": {"type": "${string}"}},
		"output": {"vpc_id": {"value": "${mgc_network_vpcs.this.id}"}},
	}
	some m1 in msgs
	contains(m1, "[MGC.VAR.003][LOW] Variable 'app_name'")
	some m2 in msgs
	contains(m2, "[MGC.VAR.003][LOW] Output 'vpc_id'")
}

test_sec_006_warn_credential_var_without_ephemeral if {
	msgs := warn with input as {"variable": {
		"db_password": {
			"type": "${string}",
			"description": "Database password",
			"sensitive": true,
		},
	}}
	some msg in msgs
	contains(msg, "[MGC.SEC.006][LOW]")
}

test_sec_006_pass_ephemeral_and_allowlisted_names if {
	msgs := warn with input as {"variable": {
		"db_password": {
			"type": "${string}",
			"description": "Database password",
			"sensitive": true,
			"ephemeral": true,
		},
		"fetch_credentials": {
			"type": "${bool}",
			"description": "Whether to fetch credentials",
		},
		"ssh_key_name": {
			"type": "${string}",
			"description": "SSH key name",
		},
	}}
	count(msgs) == 0
}

test_sec_007_fail_hardcoded_local_and_provider_secrets if {
	msgs := deny with input as {
		"locals": {
			"db_password": "HardcodedPassword123!",
			"raw_pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
		},
		"provider": {"mgc": {
			"api_key": "00000000-0000-4000-8000-000000000000",
			"region": "br-ne1",
		}},
	}
	some m1 in msgs
	contains(m1, "[MGC.SEC.007][CRITICAL] Local value 'db_password'")
	some m2 in msgs
	contains(m2, "[MGC.SEC.007][CRITICAL] Local value 'raw_pem'")
	some m3 in msgs
	contains(m3, "[MGC.SEC.007][CRITICAL] Provider 'mgc' attribute 'api_key'")
}

test_sec_007_pass_dynamic_references_in_locals_and_provider if {
	msgs := deny with input as {
		"locals": [{
			"db_password": "${var.db_password}",
			"env": "production",
			"ssh_key_name": "prod-key",
		}],
		"provider": {"mgc": [{
			"api_key": "${var.api_key}",
			"key_pair_secret": "${var.key_pair_secret}",
			"region": "${var.region}",
		}]},
	}
	count(msgs) == 0
}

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

test_hcl_v071_array_wrapped_blocks_and_blank_values if {
	deny_msgs := deny with input as {
		"variable": {
			"vpc_cidr": [{
				"type": "   ",
				"description": "   ",
			}],
			"malformed_var": "not-a-block",
		},
		"output": {
			"out_blank": [{"description": "   ", "value": "${var.vpc_cidr}"}],
			"malformed_out": 123,
		},
	}
	some m1 in deny_msgs
	contains(m1, "[MGC.VAR.001][MEDIUM]")
	some m2 in deny_msgs
	contains(m2, "[MGC.VAR.002][LOW]")
	some m3 in deny_msgs
	contains(m3, "[MGC.VAR.003][LOW] Variable 'vpc_cidr'")
	some m4 in deny_msgs
	contains(m4, "[MGC.VAR.003][LOW] Output 'out_blank'")

	warn_msgs := warn with input as {
		"variable": {
			"api_token": [{
				"type": "${string}",
				"description": "API token",
				"sensitive": true,
			}],
			"malformed_var": 42,
		},
	}
	some w1 in warn_msgs
	contains(w1, "[MGC.SEC.006][LOW]")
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
	not hcl_is_credential_key("fetch_credentials")
	not hcl_is_credential_key("ssh_key_name")

	hcl_format_path(["db", "credentials", "password"]) == "db.credentials.password"
	hcl_format_path(["items", 1, "token"]) == "items[1].token"
	hcl_format_path([true]) == "[true]"

	hcl_format_msg("MGC.SEC.007", "CRITICAL", "Hardcoded secret") == "[MGC.SEC.007][CRITICAL] Hardcoded secret"
}
