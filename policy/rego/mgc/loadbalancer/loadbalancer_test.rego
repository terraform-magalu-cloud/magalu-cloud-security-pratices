package main

import rego.v1

test_lb_001_002_003_004_pass_compliant_external_lb if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_lbaas_network.external",
		"type": "mgc_lbaas_network",
		"change": {
			"actions": ["create"],
			"after": {
				"visibility": "external",
				"public_ip_id": "pub-ip-123",
				"listeners": [{"name": "https", "protocol": "tls", "tls_certificate_name": "cert-prod"}],
				"backends": [{"name": "app", "health_check_name": "hc-app"}],
			},
		},
	}]}
	count(msgs) == 0
}

test_lb_001_fail_external_without_tls if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_lbaas_network.external",
		"type": "mgc_lbaas_network",
		"change": {
			"actions": ["create"],
			"after": {
				"visibility": "external",
				"public_ip_id": "pub-ip-123",
				"listeners": [{"name": "http", "protocol": "tcp"}],
				"backends": [{"name": "app", "health_check_name": "hc-app"}],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "configured for 'tls'")
}

test_lb_003_fail_backend_missing_health_check if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_lbaas_network.internal",
		"type": "mgc_lbaas_network",
		"change": {
			"actions": ["create"],
			"after": {
				"visibility": "internal",
				"listeners": [{"name": "tcp", "protocol": "tcp"}],
				"backends": [{"name": "app", "health_check_name": null}],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "health_check_name")
}

test_lb_004_pass_computed_public_ip_id if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_lbaas_network.external",
		"type": "mgc_lbaas_network",
		"change": {
			"actions": ["create"],
			"after": {
				"visibility": "external",
				"public_ip_id": null,
				"listeners": [{"name": "https", "protocol": "tls", "tls_certificate_name": "cert-prod"}],
				"backends": [{"name": "app", "health_check_name": "hc-app"}],
			},
			"after_unknown": {"public_ip_id": true},
		},
	}]}
	count(msgs) == 0
}

test_lb_002_fail_tls_missing_cert if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_lbaas_network.external",
		"type": "mgc_lbaas_network",
		"change": {
			"actions": ["create"],
			"after": {
				"visibility": "external",
				"public_ip_id": "pub-ip-123",
				"listeners": [{"name": "https", "protocol": "tls", "tls_certificate_name": ""}],
				"backends": [{"name": "app", "health_check_name": "hc-app"}],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.LB.002][MEDIUM]")
}

test_lb_004_fail_external_missing_public_ip if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_lbaas_network.external",
		"type": "mgc_lbaas_network",
		"change": {
			"actions": ["create"],
			"after": {
				"visibility": "external",
				"public_ip_id": null,
				"listeners": [{"name": "https", "protocol": "tls", "tls_certificate_name": "cert-prod"}],
				"backends": [{"name": "app", "health_check_name": "hc-app"}],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.LB.004][HIGH]")
}
