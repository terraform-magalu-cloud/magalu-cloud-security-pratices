package main

import rego.v1

test_db_001_fail_low_retention if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.dbaas.mgc_dbaas_instances.this[0]",
		"type": "mgc_dbaas_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": 3,
				"backup_start_at": "03:00:00",
				"parameter_group": "custom-pg",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "less than the minimum of 7 days")
}

test_db_001_fail_disabled_backups if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.dbaas.mgc_dbaas_instances.this[0]",
		"type": "mgc_dbaas_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": null,
				"backup_start_at": "03:00:00",
				"parameter_group": "custom-pg",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "does not configure 'backup_retention_days'")
}

test_db_001_005_007_pass_compliant_instance if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.dbaas.mgc_dbaas_instances.this[0]",
		"type": "mgc_dbaas_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": 7,
				"backup_start_at": "03:00:00",
				"parameter_group": "custom-pg",
			},
		},
	}]}
	count(msgs) == 0
}

test_db_ignore_delete_action if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_instances.legacy",
		"type": "mgc_dbaas_instances",
		"change": {
			"actions": ["delete"],
			"after": null,
		},
	}]}
	count(msgs) == 0
}

test_db_003_fail_manual_snapshot if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_instances_snapshots.manual",
		"type": "mgc_dbaas_instances_snapshots",
		"change": {"actions": ["create"], "after": {}},
	}]}
	some msg in msgs
	contains(msg, "manual snapshot")
}

test_db_004_fail_pg_missing_description if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_parameter_groups.pg",
		"type": "mgc_dbaas_parameter_groups",
		"change": {"actions": ["create"], "after": {"description": ""}},
	}]}
	some msg in msgs
	contains(msg, "does not have a description")
}

test_db_007_fail_missing_backup_window if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_clusters.prod",
		"type": "mgc_dbaas_clusters",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": 7,
				"backup_start_at": null,
				"parameter_group": "custom-pg",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "backup_start_at")
}

test_db_002_fail_cluster_low_retention if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_clusters.prod",
		"type": "mgc_dbaas_clusters",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": 3,
				"backup_start_at": "03:00:00",
				"parameter_group": "custom-pg",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.DB.002][HIGH]")
}

test_db_002_fail_cluster_disabled_backups if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_clusters.prod",
		"type": "mgc_dbaas_clusters",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": null,
				"backup_start_at": "03:00:00",
				"parameter_group": "custom-pg",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.DB.002][HIGH]")
}

test_db_005_fail_instance_missing_pg if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_instances.prod",
		"type": "mgc_dbaas_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": 7,
				"backup_start_at": "03:00:00",
				"parameter_group": null,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.DB.005][LOW]")
}

test_db_006_fail_cluster_missing_pg if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_clusters.prod",
		"type": "mgc_dbaas_clusters",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": 7,
				"backup_start_at": "03:00:00",
				"parameter_group": "",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.DB.006][LOW]")
}

test_db_008_fail_deletion_protected_false if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_dbaas_instances.prod",
		"type": "mgc_dbaas_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"backup_retention_days": 7,
				"backup_start_at": "03:00:00",
				"parameter_group": "custom-pg",
				"deletion_protected": false,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.DB.008][MEDIUM]")
}

test_db_005_007_fail_after_unknown_when_omitted_in_config if {
	msgs := deny with input as {
		"resource_changes": [{
			"address": "mgc_dbaas_instances.fail",
			"type": "mgc_dbaas_instances",
			"change": {
				"actions": ["create"],
				"after": {"backup_retention_days": 7},
				"after_unknown": {
					"backup_start_at": true,
					"parameter_group": true,
				},
			},
		}],
		"configuration": {"root_module": {"resources": [{
			"address": "mgc_dbaas_instances.fail",
			"type": "mgc_dbaas_instances",
			"expressions": {"backup_retention_days": {"constant_value": 7}},
		}]}},
	}
	some m5 in msgs
	contains(m5, "[MGC.DB.005][LOW]")
	some m7 in msgs
	contains(m7, "[MGC.DB.007][LOW]")
}

test_db_005_007_pass_after_unknown_when_referenced_in_config if {
	msgs := deny with input as {
		"resource_changes": [{
			"address": "module.dbaas.mgc_dbaas_instances.this[0]",
			"type": "mgc_dbaas_instances",
			"change": {
				"actions": ["create"],
				"after": {"backup_retention_days": 14},
				"after_unknown": {
					"backup_start_at": true,
					"parameter_group": true,
				},
			},
		}],
		"configuration": {"root_module": {"module_calls": {"dbaas": {"module": {"resources": [{
			"address": "mgc_dbaas_instances.this",
			"type": "mgc_dbaas_instances",
			"expressions": {
				"backup_start_at": {"references": ["var.backup_start_at"]},
				"parameter_group": {"references": ["mgc_dbaas_parameter_groups.this.id"]},
			},
		}]}}}}},
	}
	count(msgs) == 0
}

test_db_006_cluster_after_unknown_and_blank_pg if {
	fail_msgs := deny with input as {
		"resource_changes": [
			{
				"address": "mgc_dbaas_clusters.unknown_no_pg",
				"type": "mgc_dbaas_clusters",
				"change": {
					"actions": ["create"],
					"after": {"backup_retention_days": 14},
					"after_unknown": {"parameter_group": true},
				},
			},
			{
				"address": "mgc_dbaas_clusters.blank_pg",
				"type": "mgc_dbaas_clusters",
				"change": {
					"actions": ["create"],
					"after": {"backup_retention_days": 14, "parameter_group": "   "},
				},
			},
		],
		"configuration": {"root_module": {"resources": [{
			"address": "mgc_dbaas_clusters.unknown_no_pg",
			"type": "mgc_dbaas_clusters",
			"expressions": {"backup_retention_days": {"constant_value": 14}},
		}]}},
	}
	some m1 in fail_msgs
	contains(m1, "unknown_no_pg")
	some m2 in fail_msgs
	contains(m2, "blank_pg")

	pass_msgs := deny with input as {
		"resource_changes": [{
			"address": "mgc_dbaas_clusters.unknown_with_pg",
			"type": "mgc_dbaas_clusters",
			"change": {
				"actions": ["create"],
				"after": {"backup_retention_days": 14, "backup_start_at": "02:00:00", "deletion_protected": true},
				"after_unknown": {"parameter_group": true},
			},
		}],
		"configuration": {"root_module": {"resources": [{
			"address": "mgc_dbaas_clusters.unknown_with_pg",
			"type": "mgc_dbaas_clusters",
			"expressions": {"parameter_group": {"references": ["mgc_dbaas_parameter_groups.custom.id"]}},
		}]}},
	}
	count(pass_msgs) == 0
}
