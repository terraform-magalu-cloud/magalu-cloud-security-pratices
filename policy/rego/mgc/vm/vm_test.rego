package main

import rego.v1

test_vm_001_fail_allocate_public_ip if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.vm.mgc_virtual_machine_instances.this[0]",
		"type": "mgc_virtual_machine_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"image": "cloud-ubuntu-24.04 LTS",
				"allocate_public_ipv4": true,
				"creation_security_groups": ["sg-1"],
				"ssh_key_name": "my-key",
			},
		},
	}]}
	some msg in msgs
	contains(msg, "allocate a public IP")
}

test_vm_001_002_003_pass_compliant_vm if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.vm.mgc_virtual_machine_instances.this[0]",
		"type": "mgc_virtual_machine_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"image": "cloud-ubuntu-24.04 LTS",
				"allocate_public_ipv4": false,
				"creation_security_groups": ["sg-1"],
				"ssh_key_name": "my-key",
			},
		},
	}]}
	count(msgs) == 0
}

test_vm_003_pass_windows_without_ssh_key if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_virtual_machine_instances.win",
		"type": "mgc_virtual_machine_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"image": "windows-server-2022",
				"allocate_public_ipv4": false,
				"creation_security_groups": ["sg-1"],
				"ssh_key_name": null,
			},
		},
	}]}
	count(msgs) == 0
}

test_vm_005_fail_public_ip_attach if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.vm.mgc_network_public_ips_attach.this[0]",
		"type": "mgc_network_public_ips_attach",
		"change": {
			"actions": ["create"],
			"after": {"public_ip_id": "ip-1", "interface_id": "nic-1"},
		},
	}]}
	some msg in msgs
	contains(msg, "attaches a public IP directly")
}

test_vm_001_pass_count_zero_in_config if {
	msgs := deny with input as {
		"resource_changes": [],
		"configuration": {"root_module": {"resources": [{
			"address": "mgc_virtual_machine_instances.disabled",
			"type": "mgc_virtual_machine_instances",
			"expressions": {"allocate_public_ipv4": {"constant_value": true}},
		}]}},
	}
	count(msgs) == 0
}

test_vm_002_pass_child_module_write_only_sg_in_config if {
	msgs := deny with input as {
		"resource_changes": [{
			"address": "module.vm.mgc_virtual_machine_instances.this[0]",
			"type": "mgc_virtual_machine_instances",
			"change": {
				"actions": ["create"],
				"after": {
					"image": "cloud-ubuntu-24.04 LTS",
					"allocate_public_ipv4": null,
					"creation_security_groups": null,
					"ssh_key_name": "my-key",
				},
			},
		}],
		"configuration": {"root_module": {"child_modules": [{
			"address": "module.vm",
			"resources": [{
				"address": "mgc_virtual_machine_instances.this",
				"type": "mgc_virtual_machine_instances",
				"expressions": {"creation_security_groups": {"references": ["local.sgs"]}},
			}],
		}]}},
	}
	count(msgs) == 0
}

test_vm_004_fail_manual_snapshot if {
	msgs := deny with input as {"resource_changes": [{
		"address": "mgc_virtual_machine_snapshots.manual",
		"type": "mgc_virtual_machine_snapshots",
		"change": {"actions": ["create"], "after": {}},
	}]}
	some msg in msgs
	contains(msg, "[MGC.VM.004][LOW]")
}

test_vm_003_fail_snapshot_vm_without_ssh_key if {
	msgs := deny with input as {"resource_changes": [{
		"address": "module.vm.mgc_virtual_machine_instances.this[0]",
		"type": "mgc_virtual_machine_instances",
		"change": {
			"actions": ["create"],
			"after": {
				"image": null,
				"snapshot_id": "snap-123",
				"allocate_public_ipv4": false,
				"creation_security_groups": ["sg-1"],
				"ssh_key_name": null,
			},
		},
	}]}
	some msg in msgs
	contains(msg, "[MGC.VM.003][MEDIUM]")
}

test_vm_001_pass_no_cross_module_collision_and_no_duplicate_findings if {
	# module.safe is active (allocate_public_ipv4 = false); module.disabled has count = 0
	# with allocate_public_ipv4 = true and same local address -> must NOT trigger false positive.
	safe_msgs := deny with input as {
		"resource_changes": [{
			"address": "module.safe.mgc_virtual_machine_instances.app[0]",
			"type": "mgc_virtual_machine_instances",
			"change": {
				"actions": ["create"],
				"after": {
					"image": "cloud-ubuntu-24.04 LTS",
					"allocate_public_ipv4": null,
					"creation_security_groups": ["sg-1"],
					"ssh_key_name": "my-key",
				},
			},
		}],
		"configuration": {"root_module": {"module_calls": {
			"safe": {"module": {"resources": [{
				"address": "mgc_virtual_machine_instances.app",
				"type": "mgc_virtual_machine_instances",
				"expressions": {"allocate_public_ipv4": {"constant_value": false}},
			}]}},
			"disabled": {"module": {"resources": [{
				"address": "mgc_virtual_machine_instances.app",
				"type": "mgc_virtual_machine_instances",
				"expressions": {"allocate_public_ipv4": {"constant_value": true}},
			}]}},
		}}},
	}
	count(safe_msgs) == 0

	# Active child module with allocate_public_ipv4 = true in both after and configuration -> exactly 1 alert.
	dup_msgs := deny with input as {
		"resource_changes": [{
			"address": "module.web.mgc_virtual_machine_instances.app[0]",
			"type": "mgc_virtual_machine_instances",
			"change": {
				"actions": ["create"],
				"after": {
					"image": "cloud-ubuntu-24.04 LTS",
					"allocate_public_ipv4": true,
					"creation_security_groups": ["sg-1"],
					"ssh_key_name": "my-key",
				},
			},
		}],
		"configuration": {"root_module": {"module_calls": {
			"web": {"module": {"resources": [{
				"address": "mgc_virtual_machine_instances.app",
				"type": "mgc_virtual_machine_instances",
				"expressions": {"allocate_public_ipv4": {"constant_value": true}},
			}]}},
		}}},
	}
	count(dup_msgs) == 1

	# Active child module with write-only null in after and constant_value = true in configuration -> detected with full address.
	wo_msgs := deny with input as {
		"resource_changes": [{
			"address": "module.web.mgc_virtual_machine_instances.app[0]",
			"type": "mgc_virtual_machine_instances",
			"change": {
				"actions": ["create"],
				"after": {
					"image": "cloud-ubuntu-24.04 LTS",
					"allocate_public_ipv4": null,
					"creation_security_groups": ["sg-1"],
					"ssh_key_name": "my-key",
				},
			},
		}],
		"configuration": {"root_module": {"module_calls": {
			"web": {"module": {"resources": [{
				"address": "mgc_virtual_machine_instances.app",
				"type": "mgc_virtual_machine_instances",
				"expressions": {"allocate_public_ipv4": {"constant_value": true}},
			}]}},
		}}},
	}
	count(wo_msgs) == 1
	some m in wo_msgs
	contains(m, "module.web.mgc_virtual_machine_instances.app[0]")
}
