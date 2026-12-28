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

test_k8s_003_pass_no_cross_module_collision_and_no_duplicate_findings if {
	# module.safe is active (enabled_server_group = true); module.disabled has count = 0 -> 0 alerts.
	safe_msgs := deny with input as {
		"resource_changes": [{
			"address": "module.safe.mgc_kubernetes_cluster.this[0]",
			"type": "mgc_kubernetes_cluster",
			"change": {
				"actions": ["create"],
				"after": {
					"allowed_cidrs": ["10.0.0.0/24"],
					"description": "Safe cluster",
					"subnet_ids": ["subnet-a", "subnet-b"],
				},
			},
		}],
		"configuration": {"root_module": {"module_calls": {
			"safe": {"module": {"resources": [{
				"address": "mgc_kubernetes_cluster.this",
				"type": "mgc_kubernetes_cluster",
				"expressions": {"enabled_server_group": {"constant_value": true}},
			}]}},
			"disabled": {"module": {"resources": [{
				"address": "mgc_kubernetes_cluster.this",
				"type": "mgc_kubernetes_cluster",
				"expressions": {"enabled_server_group": {"constant_value": false}},
			}]}},
		}}},
	}
	count(safe_msgs) == 0

	# Active child module with enabled_server_group = false in both after and configuration -> exactly 1 alert.
	dup_msgs := deny with input as {
		"resource_changes": [{
			"address": "module.bad.mgc_kubernetes_cluster.this[0]",
			"type": "mgc_kubernetes_cluster",
			"change": {
				"actions": ["create"],
				"after": {
					"allowed_cidrs": ["10.0.0.0/24"],
					"description": "Bad cluster",
					"enabled_server_group": false,
					"subnet_ids": ["subnet-a", "subnet-b"],
				},
			},
		}],
		"configuration": {"root_module": {"module_calls": {
			"bad": {"module": {"resources": [{
				"address": "mgc_kubernetes_cluster.this",
				"type": "mgc_kubernetes_cluster",
				"expressions": {"enabled_server_group": {"constant_value": false}},
			}]}},
		}}},
	}
	count(dup_msgs) == 1
	some m in dup_msgs
	contains(m, "module.bad.mgc_kubernetes_cluster.this[0]")
}
