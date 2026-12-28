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

test_storage_001_005_fail_unencrypted_and_snapshot_vol if {
	msgs := deny with input as {"resource_changes": [
		{
			"address": "mgc_block_storage_volumes.bad",
			"type": "mgc_block_storage_volumes",
			"change": {"actions": ["create"], "after": {"encrypted": false, "snapshot_id": "snap-123"}},
		},
		{
			"address": "mgc_block_storage_schedule_attach.att",
			"type": "mgc_block_storage_schedule_attach",
			"change": {"actions": ["create"], "after": {"schedule_id": "s1", "volume_id": "v1"}},
		},
	]}
	some m1 in msgs
	contains(m1, "[MGC.STORAGE.001][HIGH]")
	some m2 in msgs
	contains(m2, "[MGC.STORAGE.005][LOW]")
}

test_storage_002_003_fail_schedule_retention_and_desc if {
	msgs := deny with input as {"resource_changes": [
		{
			"address": "mgc_block_storage_schedule.short",
			"type": "mgc_block_storage_schedule",
			"change": {"actions": ["create"], "after": {"policy_retention_in_days": 3, "description": ""}},
		},
		{
			"address": "mgc_block_storage_schedule.null_ret",
			"type": "mgc_block_storage_schedule",
			"change": {"actions": ["create"], "after": {"policy_retention_in_days": null, "description": "Valid"}},
		},
	]}
	some m1 in msgs
	contains(m1, "[MGC.STORAGE.002][MEDIUM]")
	some m2 in msgs
	contains(m2, "[MGC.STORAGE.003][LOW]")
}

test_storage_004_fail_manual_snapshot if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_block_storage_snapshots.manual",
		"type": "mgc_block_storage_snapshots",
		"change": {"actions": ["create"], "after": {}},
	}]}
	some msg in msgs
	contains(msg, "[MGC.STORAGE.004][LOW]")
}

test_storage_008_fail_no_versioning if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_object_storage_buckets.no_ver",
		"type": "mgc_object_storage_buckets",
		"change": {"actions": ["create"], "after": {"versioning": false, "lock": true}},
	}]}
	some msg in msgs
	contains(msg, "[MGC.STORAGE.008][MEDIUM]")
}

test_storage_006_007_fail_single_statement_wildcards_and_cors_array if {
	msgs := deny with input as {"resource_changes": [
		{
			"address": "mgc_object_storage_buckets.single_stmt_read",
			"type": "mgc_object_storage_buckets",
			"change": {
				"actions": ["create"],
				"after": {
					"versioning": true,
					"lock": true,
					"policy": "{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Allow\",\"Principal\":[\"*\"],\"Action\":\"s3:GetObjectVersion\",\"Resource\":\"b/*\"}}",
				},
			},
		},
		{
			"address": "mgc_object_storage_buckets.wildcard_write",
			"type": "mgc_object_storage_buckets",
			"change": {
				"actions": ["create"],
				"after": {
					"versioning": true,
					"lock": true,
					"policy": "{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[\"arn:aws:iam::*:root\"]},\"Action\":[\"s3:PutBucketPolicy\",\"s3:ListBucketVersions\"],\"Resource\":\"b/*\"}}",
				},
			},
		},
		{
			"address": "mgc_object_storage_buckets.cors_array",
			"type": "mgc_object_storage_buckets",
			"change": {
				"actions": ["create"],
				"after": {
					"versioning": true,
					"lock": true,
					"cors": [
						{"allowed_origins": ["https://app.example.com"], "allowed_methods": ["PUT"]},
						{"allowed_origins": ["*"], "allowed_methods": ["delete"]},
					],
				},
			},
		},
	]}
	some m1 in msgs
	contains(m1, "[MGC.STORAGE.006][CRITICAL] Object Storage Bucket 'mgc_object_storage_buckets.single_stmt_read'")
	some m2 in msgs
	contains(m2, "[MGC.STORAGE.007][CRITICAL] Object Storage Bucket 'mgc_object_storage_buckets.wildcard_write'")
	some m3 in msgs
	contains(m3, "[MGC.STORAGE.006][CRITICAL] Object Storage Bucket 'mgc_object_storage_buckets.wildcard_write'")
	some m4 in msgs
	contains(m4, "[MGC.STORAGE.007][CRITICAL] Object Storage Bucket 'mgc_object_storage_buckets.cors_array'")
}
