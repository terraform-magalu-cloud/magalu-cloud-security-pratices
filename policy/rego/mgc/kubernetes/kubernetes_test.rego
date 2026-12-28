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

test_k8s_002_fail_missing_description if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_kubernetes_cluster.prod",
		"type": "mgc_kubernetes_cluster",
		"change": {
			"actions": ["create"],
			"after": {
				"allowed_cidrs": ["10.0.0.0/24"],
				"description": "",
				"enabled_server_group": true,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.K8S.002][LOW]")
}

test_k8s_003_fail_disabled_anti_affinity if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_kubernetes_cluster.prod",
		"type": "mgc_kubernetes_cluster",
		"change": {
			"actions": ["create"],
			"after": {
				"allowed_cidrs": ["10.0.0.0/24"],
				"description": "Prod",
				"enabled_server_group": false,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.K8S.003][MEDIUM]")
}

test_k8s_003_pass_count_zero_in_config if {
	msgs := deny with input as {
		"resource_changes": [],
		"configuration": {"root_module": {"resources": [{
			"address": "mgc_kubernetes_cluster.disabled",
			"type": "mgc_kubernetes_cluster",
			"expressions": {"enabled_server_group": {"constant_value": false}},
		}]}},
	}
	count(msgs) == 0
}

test_k8s_005_fail_single_subnet_id if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_kubernetes_nodepool.workers",
		"type": "mgc_kubernetes_nodepool",
		"change": {
			"actions": ["create"],
			"after": {
				"min_replicas": 2,
				"max_replicas": 5,
				"subnet_ids": ["subnet-a"],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.K8S.005][MEDIUM]")
}

test_k8s_005_fail_cluster_single_subnet_id if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.k8s.mgc_kubernetes_cluster.this[0]",
		"type": "mgc_kubernetes_cluster",
		"change": {
			"actions": ["create"],
			"after": {
				"allowed_cidrs": ["10.0.0.0/24"],
				"description": "Prod cluster",
				"enabled_server_group": true,
				"subnet_ids": ["subnet-only-one"],
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.K8S.005][MEDIUM]")
}

test_k8s_003_fail_write_only_disabled_in_config if {
	msgs := deny with input as {
		"resource_changes": [{
			"address": "mgc_kubernetes_cluster.wo_disabled",
			"type": "mgc_kubernetes_cluster",
			"change": {
				"actions": ["create"],
				"after": {
					"allowed_cidrs": ["10.0.0.0/24"],
					"description": "Cluster with write-only anti-affinity disabled",
					"subnet_ids": ["subnet-a", "subnet-b"],
				},
			},
		}],
		"configuration": {"root_module": {"resources": [{
			"address": "mgc_kubernetes_cluster.wo_disabled",
			"type": "mgc_kubernetes_cluster",
			"expressions": {"enabled_server_group": {"constant_value": false}},
		}]}},
	}
	some msg in msgs
	contains(msg, "[MGC.K8S.003][MEDIUM]")
}
