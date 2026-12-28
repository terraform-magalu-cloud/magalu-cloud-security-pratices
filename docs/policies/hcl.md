# HCL Static Analysis Policies

## MGC.SEC.006: Recommend ephemeral = true for transient credential variables

!!! info "Severity: LOW"

**Category:** `HCL Static Analysis`

**Description:**
Recommends setting 'sensitive = true' (to prevent CLI/log exposure) and, where applicable on Terraform 1.10+, 'ephemeral = true' (to avoid state/plan persistence) on credential variables. Suppresses the ephemeral recommendation when the evaluated file declares Terraform < 1.10 or references the variable in non-ephemeral outputs/resources. Note: per-file static analysis cannot inspect cross-file references unless evaluated with '--combine'.

**Source Code:** [mgc_sec_recommend_ephemeral_variable.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_sec_recommend_ephemeral_variable.rego)
---

## MGC.SEC.007: Disallow hardcoded secrets in locals and provider blocks

!!! failure "Severity: CRITICAL"

**Category:** `HCL Static Analysis`

**Description:**
Recursively detects hardcoded literal credentials, API keys, tokens, credential URIs, or private keys inside Terraform 'locals' (including nested objects and arrays) and sensitive 'provider mgc' attributes ('api_key', 'key_pair_secret', 'object_storage.key_pair.key_secret'). Intended as a fast HCL guardrail complementary to dedicated secret scanners (e.g., Gitleaks, TruffleHog).

**Source Code:** [mgc_sec_disallow_hardcoded_secrets_hcl.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_sec_disallow_hardcoded_secrets_hcl.rego)
---

## MGC.VAR.001: Ensure critical Terraform variables define a validation block

!!! warning "Severity: MEDIUM"

**Category:** `HCL Static Analysis`

**Description:**
Detects Terraform variables classified as critical configuration inputs (CIDRs, regions, availability zones, ports, environments, roles, protocols, visibility, engines, retention) using token-bounded matching that omit a 'validation' block or define one with missing/invalid 'condition' or 'error_message'. Verifies structural presence only and does not assert semantic effectiveness of the condition expression.

**Source Code:** [mgc_var_ensure_validation_block.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_var_ensure_validation_block.rego)
---

## MGC.VAR.002: Ensure Terraform variables declare an explicit type

!!! info "Severity: LOW"

**Category:** `HCL Static Analysis`

**Description:**
Detects Terraform 'variable' blocks that omit an explicit 'type' constraint (or leave it empty/invalid) and emits an independent advisory warning when the generic 'any' type is used. Compatible with primitive, collection (list, map, set), structural (object, tuple), and 'any' Terraform type expressions.

**Source Code:** [mgc_var_ensure_explicit_type.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_var_ensure_explicit_type.rego)
---

## MGC.VAR.003: Ensure Terraform variables and outputs define a description

!!! info "Severity: LOW"

**Category:** `HCL Static Analysis`

**Description:**
Detects Terraform 'variable' and 'output' blocks whose 'description' attribute is missing, non-string, empty, or whitespace-only. Validates structural presence only without subjective semantic evaluation.

**Source Code:** [mgc_var_ensure_description.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/hcl/mgc_var_ensure_description.rego)
---
