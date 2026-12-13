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
