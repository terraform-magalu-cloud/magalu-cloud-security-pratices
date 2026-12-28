# HCL Static Analysis Policies

## MGC.SEC.006: Recommend ephemeral = true for transient credential variables

!!! info "Severity: LOW"

**Category:** `HCL Static Analysis`

**Description:**
Recommends setting 'ephemeral = true' (Terraform 1.10+) on variables holding transient credentials (passwords, tokens, API keys, secrets) so their values are never persisted to Terraform state or plan artifacts.

**Source Code:** [mgc_sec_recommend_ephemeral_variable.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_sec_recommend_ephemeral_variable.rego)
---

## MGC.SEC.007: Disallow hardcoded secrets in locals and provider blocks

!!! failure "Severity: CRITICAL"

**Category:** `HCL Static Analysis`

**Description:**
Detects hardcoded literal credentials, API keys, tokens, or private keys inside Terraform 'locals' and 'provider mgc' blocks.

**Source Code:** [mgc_sec_disallow_hardcoded_secrets_hcl.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_sec_disallow_hardcoded_secrets_hcl.rego)
---

## MGC.VAR.001: Ensure critical Terraform variables define a validation block

!!! warning "Severity: MEDIUM"

**Category:** `HCL Static Analysis`

**Description:**
Detects Terraform variables whose names represent critical configuration inputs (CIDRs, regions, availability zones, ports, environments, roles, protocols, engines, retention) that do not define a 'validation' block.

**Source Code:** [mgc_var_ensure_validation_block.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_var_ensure_validation_block.rego)
---

## MGC.VAR.002: Ensure Terraform variables declare an explicit type

!!! info "Severity: LOW"

**Category:** `HCL Static Analysis`

**Description:**
Detects Terraform 'variable' blocks that omit an explicit 'type' constraint, which can lead to unintended type coercion or misconfiguration.

**Source Code:** [mgc_var_ensure_explicit_type.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_var_ensure_explicit_type.rego)
---

## MGC.VAR.003: Ensure Terraform variables and outputs define a description

!!! info "Severity: LOW"

**Category:** `HCL Static Analysis`

**Description:**
Detects Terraform 'variable' and 'output' blocks that do not define a non-empty 'description' for documentation and governance.

**Source Code:** [mgc_var_ensure_description.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_var_ensure_description.rego)
---
