# Security Policies

## MGC.SEC.001: Ensure sensitive variables set sensitive = true

!!! danger "Severity: HIGH"

**Category:** `Security`

**Description:**
Detects Terraform variables whose names indicate sensitive data (passwords, secrets, tokens, API keys, private keys) that do not set 'sensitive = true'.

**Source Code:** [mgc_sec_ensure_sensitive_variable_flag.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/security/mgc_sec_ensure_sensitive_variable_flag.rego)
---

## MGC.SEC.002: Disallow hardcoded default values on sensitive variables

!!! failure "Severity: CRITICAL"

**Category:** `Security`

**Description:**
Detects Terraform variables whose names indicate sensitive data that define a non-empty 'default' value in code.

**Source Code:** [mgc_sec_disallow_sensitive_variable_default.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/security/mgc_sec_disallow_sensitive_variable_default.rego)
---

## MGC.SEC.003: Ensure sensitive outputs set sensitive = true

!!! danger "Severity: HIGH"

**Category:** `Security`

**Description:**
Detects Terraform outputs whose names indicate sensitive data that do not set 'sensitive = true', preventing plaintext exposure in CLI and CI logs.

**Source Code:** [mgc_sec_ensure_sensitive_output_flag.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/security/mgc_sec_ensure_sensitive_output_flag.rego)
---

## MGC.SEC.004: Disallow hardcoded secrets inside VM user_data

!!! failure "Severity: CRITICAL"

**Category:** `Security`

**Description:**
Detects hardcoded private keys, API tokens, or credential assignments inside 'mgc_virtual_machine_instances.user_data' (plain text or Base64-encoded).

**Source Code:** [mgc_sec_disallow_hardcoded_secrets_user_data.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/security/mgc_sec_disallow_hardcoded_secrets_user_data.rego)
---

## MGC.SEC.005: Use local_sensitive_file for private keys and certificates

!!! warning "Severity: MEDIUM"

**Category:** `Security`

**Description:**
Detects 'local_file' resources writing private keys or certificate files (e.g., .key, .pem, id_rsa) instead of 'local_sensitive_file'.

**Source Code:** [mgc_sec_enforce_sensitive_local_file.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/security/mgc_sec_enforce_sensitive_local_file.rego)
---
