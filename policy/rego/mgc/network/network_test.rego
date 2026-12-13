package main

import rego.v1

test_net_001_fail_public_ssh_in_child_module if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.sg.mgc_network_security_groups_rules.this[\"ssh\"]",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"protocol": "tcp",
				"remote_ip_prefix": "0.0.0.0/0",
				"port_range_min": 22,
				"port_range_max": 22,
				"description": "SSH rule",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "exposes SSH (port 22)")
}

test_net_001_pass_restricted_https if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.sg.mgc_network_security_groups_rules.this[\"https\"]",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"protocol": "tcp",
				"remote_ip_prefix": "0.0.0.0/0",
				"port_range_min": 443,
				"port_range_max": 443,
				"description": "Allow HTTPS",
			},
		},
	}]}
	count(msgs) == 0
}

test_net_008_fail_allow_all_public if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_network_security_groups_rules.allow_all",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"remote_ip_prefix": "0.0.0.0/0",
				"protocol": null,
				"port_range_min": null,
				"port_range_max": null,
				"description": "Allow all",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "All Ports/All Protocols")
}

test_net_009_fail_default_rules_not_disabled if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.sg.mgc_network_security_groups.this",
		"type": "mgc_network_security_groups",
		"change": {
			"actions": ["create"],
			"after": {
				"description": "App SG",
				"disable_default_rules": false,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "disable_default_rules = true")
}

test_net_014_fail_large_subnet_mask if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.vpc.mgc_network_vpcs_subnets.this[\"app\"]",
		"type": "mgc_network_vpcs_subnets",
		"change": {
			"actions": ["create"],
			"after": {
				"cidr_block": "10.0.0.0/16",
				"description": "Too large subnet",
				"dns_nameservers": ["1.1.1.1"],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "larger than the recommended /20")
}

test_net_017_fail_nat_missing_description if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.vpc.mgc_network_nat_gateway.this[\"nat\"]",
		"type": "mgc_network_nat_gateway",
		"change": {
			"actions": ["create"],
			"after": {"description": null},
		},
	}]}
	some msg in msgs
	contains(msg, "NAT Gateway")
}

test_net_018_pass_subnetpool_with_description if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.vpc.mgc_network_subnetpools.this[0]",
		"type": "mgc_network_subnetpools",
		"change": {
			"actions": ["create"],
			"after": {"description": "Prod pool"},
		},
	}]}
	count(msgs) == 0
}
