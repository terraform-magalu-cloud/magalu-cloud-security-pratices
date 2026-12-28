package main

import rego.v1

test_sec_001_fail_sensitive_variable_without_flag if {
	msgs := deny with input as {"configuration": {"root_module": {"variables": {
		"db_password": {"description": "DB password"},
	}}}}
	some msg in msgs
	contains(msg, "[MGC.SEC.001][HIGH]")
}

test_sec_001_pass_sensitive_flag_and_allowlisted_names if {
	msgs := deny with input as {"configuration": {"root_module": {"variables": {
		"db_password": {"sensitive": true},
		"ssh_key_name": {"default": "my-key"},
		"key_pair_id": {"default": "kp-123"},
		"password_min_length": {"default": 12},
		"token_ttl": {"default": 3600},
		"fetch_credentials": {"default": false},
	}}}}
	count(msgs) == 0
}

test_sec_002_fail_sensitive_variable_with_default if {
	msgs := deny with input as {"configuration": {"root_module": {"variables": {
		"api_key": {"sensitive": true, "default": "hardcoded-secret-123"},
	}}}}
	some msg in msgs
	contains(msg, "[MGC.SEC.002][CRITICAL]")
}

test_sec_002_pass_sensitive_variable_null_or_empty_default if {
	msgs := deny with input as {"configuration": {"root_module": {"variables": {
		"api_key": {"sensitive": true, "default": null},
		"db_password": {"sensitive": true, "default": ""},
	}}}}
	count(msgs) == 0
}

test_sec_003_fail_sensitive_output_without_flag if {
	msgs := deny with input as {"configuration": {"root_module": {"outputs": {
		"cluster_kubeconfig": {"description": "Kubeconfig"},
	}}}}
	some msg in msgs
	contains(msg, "[MGC.SEC.003][HIGH]")
}

test_sec_003_pass_sensitive_output_with_flag if {
	msgs := deny with input as {"configuration": {"root_module": {"outputs": {
		"cluster_kubeconfig": {"sensitive": true},
		"ssh_key_name": {"sensitive": false},
	}}}}
	count(msgs) == 0
}

test_sec_004_fail_base64_secret_in_user_data if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_virtual_machine_instances.app",
		"type": "mgc_virtual_machine_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"image": "cloud-ubuntu-24.04 LTS",
				"allocate_public_ipv4": false,
				"creation_security_groups": ["sg-1"],
				"ssh_key_name": "key-1",
				"user_data": base64.encode("#!/bin/bash\nexport DB_PASSWORD=SuperSecret123!\n"),
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.SEC.004][CRITICAL]")
}

test_sec_004_pass_clean_user_data if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_virtual_machine_instances.app",
		"type": "mgc_virtual_machine_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"image": "cloud-ubuntu-24.04 LTS",
				"allocate_public_ipv4": false,
				"creation_security_groups": ["sg-1"],
				"ssh_key_name": "key-1",
				"user_data": base64.encode("#!/bin/bash\napt-get update && apt-get install -y nginx\n"),
			},
		},
	}]}
	count(msgs) == 0
}

test_sec_005_fail_local_file_private_key if {
	msgs := deny with input as {"resource_changes": [{
		"address": "local_file.ssh_private",
		"type": "local_file",
		"change": {
			"actions": ["create"],
			"after": {
				"filename": "./prod_ssh.key",
				"content": "key-bytes",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.SEC.005][MEDIUM]")
}

test_sec_005_pass_local_file_public_key if {
	msgs := deny with input as {"resource_changes": [{
		"address": "local_file.ssh_pub",
		"type": "local_file",
		"change": {
			"actions": ["create"],
			"after": {
				"filename": "./prod_ssh.pub",
				"content": "ssh-rsa AAAAB3Nza...",
			},
		},
	}]}
	count(msgs) == 0
}

test_sec_004_fail_multiline_base64_and_modern_secret_patterns if {
	b64_full := base64.encode("#!/bin/bash\nexport GITLAB_PAT=glpat-AbCdEfGhIjKlMnOpQrSt1234\n")
	b64_multiline := sprintf("%s\n%s\n", [substring(b64_full, 0, 24), substring(b64_full, 24, count(b64_full) - 24)])
	msgs := deny with input as {"resource_changes": [
		{
			"address": "mgc_virtual_machine_instances.multiline_b64",
			"type": "mgc_virtual_machine_instances",
			"change": {
				"actions": ["create"],
				"after": {
					"image": "cloud-ubuntu-24.04 LTS",
					"allocate_public_ipv4": false,
					"creation_security_groups": ["sg-1"],
					"ssh_key_name": "key-1",
					"user_data": b64_multiline,
				},
			},
		},
		{
			"address": "mgc_virtual_machine_instances.uri_secret",
			"type": "mgc_virtual_machine_instances",
			"change": {
				"actions": ["create"],
				"after": {
					"image": "cloud-ubuntu-24.04 LTS",
					"allocate_public_ipv4": false,
					"creation_security_groups": ["sg-1"],
					"ssh_key_name": "key-1",
					"user_data": "postgres://admin:SuperSecret99@db.internal:5432/app",
				},
			},
		},
	]}
	some m1 in msgs
	contains(m1, "multiline_b64")
	some m2 in msgs
	contains(m2, "uri_secret")
}

test_sec_001_002_003_pass_token_bounded_non_sensitive_names if {
	msgs := deny with input as {"configuration": {"root_module": {
		"variables": {
			"tokenizer_mode": {"default": "strict"},
			"secretarial_unit": {"default": "ops"},
			"access_key_id": {"default": "00000000-0000-4000-8000-000000000001"},
		},
		"outputs": {
			"tokenizer_status": {"sensitive": false},
		},
	}}}
	count(msgs) == 0
}
