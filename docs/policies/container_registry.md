# Container Registry Policies

## MGC.CR.001: Ensure Container Registry Proxy Cache uses HTTPS

!!! danger "Severity: HIGH"

**Category:** `Container Registry`

**Description:**
Detects Container Registry proxy caches ('mgc_container_registry_proxy_cache') configured with an upstream URL that does not use HTTPS.

**Source Code:** [mgc_cr_ensure_proxy_cache_https.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/container_registry/mgc_cr_ensure_proxy_cache_https.rego)
---

## MGC.CR.002: Ensure Container Registry Proxy Cache has a description

!!! info "Severity: LOW"

**Category:** `Container Registry`

**Description:**
Detects Container Registry proxy caches ('mgc_container_registry_proxy_cache') created without a description.

**Source Code:** [mgc_cr_ensure_proxy_cache_description.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/container_registry/mgc_cr_ensure_proxy_cache_description.rego)
---

## MGC.CR.003: Enforce least-privilege roles for Container Registry members

!!! warning "Severity: MEDIUM"

**Category:** `Container Registry`

**Description:**
Detects Container Registry members ('mgc_container_registry_member') assigned overly permissive roles instead of 'guest' or 'developer'.

**Source Code:** [mgc_cr_restrict_member_admin_role.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/container_registry/mgc_cr_restrict_member_admin_role.rego)
---

## MGC.CR.004: Avoid scanning mutable 'latest' tag in Container Registry

!!! info "Severity: LOW"

**Category:** `Container Registry`

**Description:**
Detects Container Registry vulnerability scans ('mgc_container_registry_scan') targeting the mutable 'latest' tag instead of an immutable version tag or digest.

**Source Code:** [mgc_cr_disallow_latest_tag_scan.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/container_registry/mgc_cr_disallow_latest_tag_scan.rego)
---

## MGC.CR.005: Audit static Container Registry user creation via Terraform

!!! info "Severity: LOW"

**Category:** `Container Registry`

**Description:**
Detects 'mgc_container_registry_user' resources creating static registry users in Terraform state. Prefer short-lived or federated credentials.

**Source Code:** [mgc_cr_disallow_static_user.rego](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/policy/rego/mgc/container_registry/mgc_cr_disallow_static_user.rego)
---
