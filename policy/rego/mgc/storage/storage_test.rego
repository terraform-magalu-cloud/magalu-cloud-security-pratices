package main

import rego.v1

test_storage_006_fail_public_read_policy if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.bucket.mgc_object_storage_buckets.this[0]",
		"type": "mgc_object_storage_buckets",
		"change": {
			"actions": ["create"],
			"after": {
				"versioning": true,
				"lock": true,
				"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":[\"s3:GetObject\"],\"Resource\":[\"my-bucket/*\"]}]}",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "allows public read access via bucket 'policy'")
}

test_storage_007_fail_public_write_cors if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.bucket.mgc_object_storage_buckets.this[0]",
		"type": "mgc_object_storage_buckets",
		"change": {
			"actions": ["create"],
			"after": {
				"versioning": true,
				"lock": true,
				"cors": {
					"allowed_origins": ["*"],
					"allowed_methods": ["GET", "PUT"],
				},
			},
		},
	}]}
	some msg in msgs
	contains(msg, "allows public write CORS method")
}

test_storage_006_007_008_009_pass_compliant_bucket if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.bucket.mgc_object_storage_buckets.this[0]",
		"type": "mgc_object_storage_buckets",
		"change": {
			"actions": ["create"],
			"after": {
				"versioning": true,
				"lock": true,
				"policy": null,
				"cors": null,
			},
		},
	}]}
	count(msgs) == 0
}

test_storage_009_fail_missing_object_lock if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_object_storage_buckets.unlocked",
		"type": "mgc_object_storage_buckets",
		"change": {
			"actions": ["create"],
			"after": {
				"versioning": true,
				"lock": false,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "Object Lock enabled")
}

test_storage_001_010_pass_encrypted_volume_with_schedule if {
	msgs := deny with input as {"resource_changes": [
		{
			"address": "module.vm.mgc_block_storage_volumes.this[\"data\"]",
			"type": "mgc_block_storage_volumes",
			"change": {
				"actions": ["create"],
				"after": {"encrypted": true, "snapshot_id": null},
			},
		},
		{
			"address": "module.vm.mgc_block_storage_schedule_attach.default_backup[\"data\"]",
			"type": "mgc_block_storage_schedule_attach",
			"change": {
				"actions": ["create"],
				"after": {"schedule_id": "sched-1", "volume_id": "vol-1"},
			},
		},
	]}
	count(msgs) == 0
}

test_storage_010_fail_volume_without_backup_schedule if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_block_storage_volumes.orphan",
		"type": "mgc_block_storage_volumes",
		"change": {
			"actions": ["create"],
			"after": {"encrypted": true, "snapshot_id": null},
		},
	}]}
	some msg in msgs
	contains(msg, "mgc_block_storage_schedule_attach")
}
