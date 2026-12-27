package main

import rego.v1

test_cr_001_fail_http_proxy_cache if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.cr.mgc_container_registry_proxy_cache.this[0]",
		"type": "mgc_container_registry_proxy_cache",
		"change": {
			"actions": ["create"],
			"after": {
				"url": "http://registry-1.docker.io",
				"description": "Docker Hub proxy",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "non-HTTPS upstream URL")
}

test_cr_001_002_pass_https_with_description if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.cr.mgc_container_registry_proxy_cache.this[0]",
		"type": "mgc_container_registry_proxy_cache",
		"change": {
			"actions": ["create"],
			"after": {
				"url": "https://registry-1.docker.io",
				"description": "Docker Hub proxy",
			},
		},
	}]}
	count(msgs) == 0
}

test_cr_002_fail_missing_description if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_container_registry_proxy_cache.this",
		"type": "mgc_container_registry_proxy_cache",
		"change": {
			"actions": ["create"],
			"after": {
				"url": "https://registry-1.docker.io",
				"description": null,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "does not have a description")
}

test_cr_003_fail_admin_role if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.cr.mgc_container_registry_member.this[\"ops\"]",
		"type": "mgc_container_registry_member",
		"change": {
			"actions": ["create"],
			"after": {"role": "admin"},
		},
	}]}
	some msg in msgs
	contains(msg, "assigned role 'admin'")
}

test_cr_003_pass_developer_role if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.cr.mgc_container_registry_member.this[\"dev\"]",
		"type": "mgc_container_registry_member",
		"change": {
			"actions": ["create"],
			"after": {"role": "developer"},
		},
	}]}
	count(msgs) == 0
}

test_cr_004_fail_latest_tag_scan if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.cr.mgc_container_registry_scan.this[\"app\"]",
		"type": "mgc_container_registry_scan",
		"change": {
			"actions": ["create"],
			"after": {"digest_or_tag": "latest"},
		},
	}]}
	some msg in msgs
	contains(msg, "mutable 'latest' tag")
}

test_cr_004_pass_pinned_tag_scan if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.cr.mgc_container_registry_scan.this[\"app\"]",
		"type": "mgc_container_registry_scan",
		"change": {
			"actions": ["create"],
			"after": {"digest_or_tag": "v1.4.2"},
		},
	}]}
	count(msgs) == 0
}

test_cr_005_fail_static_user if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_container_registry_user.static",
		"type": "mgc_container_registry_user",
		"change": {"actions": ["create"], "after": {"username": "ci-user"}},
	}]}
	some msg in msgs
	contains(msg, "[MGC.CR.005][LOW]")
}
