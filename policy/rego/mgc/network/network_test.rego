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

test_net_002_fail_public_rdp if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_network_security_groups_rules.rdp",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"protocol": "tcp",
				"remote_ip_prefix": "0.0.0.0/0",
				"port_range_min": 3389,
				"port_range_max": 3389,
				"description": "RDP",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.NET.002][CRITICAL]")
}

test_net_003_fail_public_ssh_ipv6 if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_network_security_groups_rules.ssh6",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"protocol": "tcp",
				"remote_ip_prefix": "::/0",
				"port_range_min": 22,
				"port_range_max": 22,
				"description": "SSH IPv6",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.NET.003][CRITICAL]")
}

test_net_004_005_fail_missing_descriptions if {
	msgs := deny with input as {"resource_changes": [
		{
			"address": "mgc_network_security_groups.no_desc",
			"type": "mgc_network_security_groups",
			"change": {"actions": ["create"], "after": {"description": "", "disable_default_rules": true}},
		},
		{
			"address": "mgc_network_security_groups_rules.no_desc",
			"type": "mgc_network_security_groups_rules",
			"change": {"actions": ["create"], "after": {"description": null, "direction": "egress"}},
		},
	]}
	some m1 in msgs
	contains(m1, "[MGC.NET.005][LOW]")
	some m2 in msgs
	contains(m2, "[MGC.NET.004][LOW]")
}

test_net_006_007_fail_sensitive_port_and_range if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_network_security_groups_rules.range",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"protocol": "tcp",
				"remote_ip_prefix": "0.0.0.0/0",
				"port_range_min": 3300,
				"port_range_max": 3310,
				"description": "MySQL range",
			},
		},
	}]}
	some m1 in msgs
	contains(m1, "[MGC.NET.006][HIGH]")
	some m2 in msgs
	contains(m2, "[MGC.NET.007][HIGH]")
}

test_net_010_fail_unknown_public_port if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_network_security_groups_rules.alt",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"protocol": "tcp",
				"remote_ip_prefix": "0.0.0.0/0",
				"port_range_min": 8080,
				"port_range_max": 8080,
				"description": "Alt HTTP",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.NET.010][MEDIUM]")
}

test_net_011_fail_wide_internal_db if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_network_security_groups_rules.db",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"protocol": "tcp",
				"remote_ip_prefix": "10.0.0.0/8",
				"port_range_min": 5432,
				"port_range_max": 5432,
				"description": "Wide DB",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.NET.011][MEDIUM]")
}

test_net_012_013_015_016_fail_vpc_subnet_iface if {
	msgs := deny with input as {"resource_changes": [
		{
			"address": "mgc_network_vpcs.no_desc",
			"type": "mgc_network_vpcs",
			"change": {"actions": ["create"], "after": {"description": null}},
		},
		{
			"address": "mgc_network_vpcs_subnets.bad",
			"type": "mgc_network_vpcs_subnets",
			"change": {"actions": ["create"], "after": {"description": "", "cidr_block": "10.0.1.0/24", "dns_nameservers": []}},
		},
		{
			"address": "mgc_network_vpcs_interfaces.no_sub",
			"type": "mgc_network_vpcs_interfaces",
			"change": {"actions": ["create"], "after": {"subnet_ids": []}},
		},
	]}
	some m1 in msgs
	contains(m1, "[MGC.NET.012][LOW]")
	some m2 in msgs
	contains(m2, "[MGC.NET.013][LOW]")
	some m3 in msgs
	contains(m3, "[MGC.NET.015][LOW]")
	some m4 in msgs
	contains(m4, "[MGC.NET.016][MEDIUM]")
}

test_net_008_fail_protocol_all_public if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.sg.mgc_network_security_groups_rules.this[\"all\"]",
		"type": "mgc_network_security_groups_rules",
		"change": {
			"actions": ["create"],
			"after": {
				"direction": "ingress",
				"remote_ip_prefix": "0.0.0.0/0",
				"protocol": "all",
				"port_range_min": null,
				"port_range_max": null,
				"description": "Allow all via protocol all",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.NET.008][CRITICAL]")
}

test_net_015_016_after_unknown_and_config_fallback if {
	fail_msgs := deny with input as {
		"resource_changes": [
			{
				"address": "mgc_network_vpcs_subnets.unknown_no_dns",
				"type": "mgc_network_vpcs_subnets",
				"change": {
					"actions": ["create"],
					"after": {"description": "Subnet with unknown dns", "cidr_block": "10.0.1.0/24"},
					"after_unknown": {"dns_nameservers": true},
				},
			},
			{
				"address": "mgc_network_vpcs_interfaces.null_subnets",
				"type": "mgc_network_vpcs_interfaces",
				"change": {
					"actions": ["create"],
					"after": {"subnet_ids": null},
				},
			},
		],
		"configuration": {"root_module": {"resources": [
			{
				"address": "mgc_network_vpcs_subnets.unknown_no_dns",
				"type": "mgc_network_vpcs_subnets",
				"expressions": {"cidr_block": {"constant_value": "10.0.1.0/24"}},
			},
			{
				"address": "mgc_network_vpcs_interfaces.null_subnets",
				"type": "mgc_network_vpcs_interfaces",
				"expressions": {},
			},
		]}},
	}
	some m15 in fail_msgs
	contains(m15, "[MGC.NET.015][LOW]")
	some m16 in fail_msgs
	contains(m16, "[MGC.NET.016][MEDIUM]")

	pass_msgs := deny with input as {
		"resource_changes": [
			{
				"address": "mgc_network_vpcs_subnets.unknown_with_dns",
				"type": "mgc_network_vpcs_subnets",
				"change": {
					"actions": ["create"],
					"after": {"description": "Subnet with ref dns", "cidr_block": "10.0.1.0/24"},
					"after_unknown": {"dns_nameservers": true},
				},
			},
			{
				"address": "mgc_network_vpcs_interfaces.ref_subnets",
				"type": "mgc_network_vpcs_interfaces",
				"change": {
					"actions": ["create"],
					"after": {"subnet_ids": null},
				},
			},
			{
				"address": "mgc_network_vpcs_interfaces.const_subnets",
				"type": "mgc_network_vpcs_interfaces",
				"change": {
					"actions": ["create"],
					"after": {"subnet_ids": null},
				},
			},
		],
		"configuration": {"root_module": {"resources": [
			{
				"address": "mgc_network_vpcs_subnets.unknown_with_dns",
				"type": "mgc_network_vpcs_subnets",
				"expressions": {"dns_nameservers": {"references": ["var.dns_servers"]}},
			},
			{
				"address": "mgc_network_vpcs_interfaces.ref_subnets",
				"type": "mgc_network_vpcs_interfaces",
				"expressions": {"subnet_ids": {"references": ["mgc_network_vpcs_subnets.app.id"]}},
			},
			{
				"address": "mgc_network_vpcs_interfaces.const_subnets",
				"type": "mgc_network_vpcs_interfaces",
				"expressions": {"subnet_ids": {"constant_value": ["subnet-123"]}},
			},
		]}},
	}
	count(pass_msgs) == 0
}

test_net_001_002_006_fail_uppercase_direction_and_protocol if {
	msgs := deny with input as {"resource_changes": [
		{
			"address": "mgc_network_security_groups_rules.upper_ssh",
			"type": "mgc_network_security_groups_rules",
			"change": {
				"actions": ["create"],
				"after": {
					"direction": "INGRESS",
					"protocol": "TCP",
					"remote_ip_prefix": "0.0.0.0/0",
					"port_range_min": 22,
					"port_range_max": 22,
					"description": "Uppercase SSH",
				},
			},
		},
		{
			"address": "mgc_network_security_groups_rules.upper_rdp",
			"type": "mgc_network_security_groups_rules",
			"change": {
				"actions": ["create"],
				"after": {
					"direction": "Ingress",
					"protocol": "Tcp",
					"remote_ip_prefix": "0.0.0.0/0",
					"port_range_min": 3389,
					"port_range_max": 3389,
					"description": "Mixed-case RDP",
				},
			},
		},
		{
			"address": "mgc_network_security_groups_rules.upper_db",
			"type": "mgc_network_security_groups_rules",
			"change": {
				"actions": ["create"],
				"after": {
					"direction": "INGRESS",
					"protocol": "TCP",
					"remote_ip_prefix": "0.0.0.0/0",
					"port_range_min": 5432,
					"port_range_max": 5432,
					"description": "Uppercase Postgres",
				},
			},
		},
	]}
	some m1 in msgs
	contains(m1, "[MGC.NET.001][CRITICAL]")
	some m2 in msgs
	contains(m2, "[MGC.NET.002][CRITICAL]")
	some m6 in msgs
	contains(m6, "[MGC.NET.006][HIGH]")
}
