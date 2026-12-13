package main

import rego.v1

test_k8s_001_fail_open_cidr if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.k8s.mgc_kubernetes_cluster.this[0]",
		"type": "mgc_kubernetes_cluster",
		"change": {
			"actions": ["create"],
			"after": {
				"allowed_cidrs": ["0.0.0.0/0"],
				"description": "Prod cluster",
				"enabled_server_group": true,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "unrestricted API access")
}

test_k8s_001_002_003_pass_compliant_cluster if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.k8s.mgc_kubernetes_cluster.this[0]",
		"type": "mgc_kubernetes_cluster",
		"change": {
			"actions": ["create"],
			"after": {
				"allowed_cidrs": ["10.0.0.0/24"],
				"description": "Prod cluster",
				"enabled_server_group": true,
			},
		},
	}]}
	count(msgs) == 0
}

test_k8s_004_fail_autoscaling_bounds if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.k8s.mgc_kubernetes_nodepool.this[\"default\"]",
		"type": "mgc_kubernetes_nodepool",
		"change": {
			"actions": ["create"],
			"after": {
				"min_replicas": 3,
				"max_replicas": 3,
				"availability_zones": ["br-ne1-a", "br-ne1-b"],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "min_replicas")
}

test_k8s_005_fail_single_az if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.k8s.mgc_kubernetes_nodepool.this[\"default\"]",
		"type": "mgc_kubernetes_nodepool",
		"change": {
			"actions": ["create"],
			"after": {
				"min_replicas": 2,
				"max_replicas": 5,
				"availability_zones": ["br-ne1-a"],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "fewer than 2 Availability Zones")
}
