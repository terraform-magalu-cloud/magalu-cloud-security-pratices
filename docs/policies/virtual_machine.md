# Virtual Machine Policies

## MGC.VM.001: Disallow public IP allocation on VM instances

!!! danger "Severity: HIGH"

**Category:** `Virtual Machine`

**Description:**
Detects 'mgc_virtual_machine_instances' that are configured to allocate a public IP on boot.


!!! warning "Write-Only Attribute Limitation"
    `allocate_public_ipv4` is a `write-only` attribute in the `MagaluCloud/mgc` Terraform provider, so its resolved value is omitted from `resource_changes[].change.after`.
    Literal values (e.g. `allocate_public_ipv4 = true`) are detected via `input.configuration` fallback, while dynamic expressions or variables cannot be evaluated until the provider exposes the planned value.


**Source Code:** [mgc_vm_disallow_public_ip.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/vm/mgc_vm_disallow_public_ip.rego)
---

## MGC.VM.002: Ensure VM instances explicitly define Security Groups

!!! warning "Severity: MEDIUM"

**Category:** `Virtual Machine`

**Description:**
Detects 'mgc_virtual_machine_instances' that do not define 'creation_security_groups', resulting in using the VPC default.

**Source Code:** [mgc_vm_ensure_explicit_security_group.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/vm/mgc_vm_ensure_explicit_security_group.rego)
---

## MGC.VM.003: Ensure non-Windows VM instances have an associated SSH Key

!!! warning "Severity: MEDIUM"

**Category:** `Virtual Machine`

**Description:**
Detects non-Windows 'mgc_virtual_machine_instances' (including instances created from snapshots) that do not define a 'ssh_key_name'.

**Source Code:** [mgc_vm_ensure_ssh_key.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/vm/mgc_vm_ensure_ssh_key.rego)
---

## MGC.VM.004: Disallow manual snapshots of VM instances

!!! info "Severity: LOW"

**Category:** `Virtual Machine`

**Description:**
Detects the use of manual VM snapshots ('mgc_virtual_machine_snapshots'). Prefer automated block storage backup schedules.

**Source Code:** [mgc_vm_disallow_manual_snapshots.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/vm/mgc_vm_disallow_manual_snapshots.rego)
---

## MGC.VM.005: Disallow attaching public IPs directly to VM network interfaces

!!! danger "Severity: HIGH"

**Category:** `Virtual Machine`

**Description:**
Detects 'mgc_network_public_ips_attach' resources that directly expose VM network interfaces to the public internet instead of routing through a Load Balancer or Bastion.

**Source Code:** [mgc_vm_disallow_public_ip_attach.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/vm/mgc_vm_disallow_public_ip_attach.rego)
---
