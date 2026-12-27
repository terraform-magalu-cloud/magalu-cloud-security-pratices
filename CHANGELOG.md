# Changelog

All notable changes to this project will be documented in this file.

## [0.3.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.2.0...v0.3.0) (2026-12-27)

### Features

* Add `MGC.DB.008` policy to prevent disabling `deletion_protected` on DBaaS instances and clusters.
* Add `MGC.CR.005` policy to audit static Container Registry user creation (`mgc_container_registry_user`).
* Prefix all 55 Rego violation messages with `[ID][SEVERITY]` for clearer triage in Conftest and CI outputs.
* Expand OPA unit test suite to 68 tests (~79.8% coverage) and enforce `--threshold 75` in CI.
* Add `terraform-examples` CI job to validate direct provider and `terraform-magalu-cloud` org module examples on every PR.
* Add `examples/modules-live/` and `make test-modules-live` for `terraform-mgc-virtual-machine@v3.3.0` and `terraform-mgc-kubernetes@v2.0.0`.
* Add `.github/workflows/gemini-code-assist.yaml` for automated defensive PR code reviews with full modified file context and secret sanitization.

### Bug Fixes

* **MGC.VM.002:** Fix child-module address matching in `vm_has_creation_sg_in_config` to prevent false positives on VMs created inside modules.
* **MGC.VM.001 & MGC.K8S.003:** Guard `input.configuration` write-only fallbacks against inactive (`count = 0`) resources.
* **MGC.NET.008:** Detect `protocol = "all"` from `0.0.0.0/0` and `::/0` (closing false negative with `terraform-mgc-security-group@v2.1.0`).
* **MGC.K8S.005:** Support `subnet_ids` on both `mgc_kubernetes_cluster` and `mgc_kubernetes_nodepool` (aligned with `terraform-mgc-kubernetes@v2.0.0` and `mgc >= 0.56.0`).
* **MGC.VM.003:** Enforce `ssh_key_name` even when VMs are created from snapshots (`image = null`).
* **MGC.STORAGE.002:** Guard against `policy_retention_in_days = null`.
* Update mock credentials in `examples/*/variables.tf` to valid UUIDv4 values for `MagaluCloud/mgc v0.56.0`.
* Fix `CODEOWNERS` syntax, `SECURITY.md` version table and formatting, MkDocs `favicon`, and remove malformed `docs/stylesheets/extra.css `.

### Documentation

* Rename Virtual Machine documentation page in MkDocs from `policies/vm.md` to `policies/virtual_machine.md`.
* Update `README.md` with 55-policy catalog, org module compatibility, and `Makefile` validation targets.
* Update `.github/PULL_REQUEST_TEMPLATE.md` and `.github/ISSUE_TEMPLATE/*` for OPA/Rego Policy-as-Code workflows.

## [0.2.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.1.0...v0.2.0) (2026-12-13)

### Features

* Modernize Rego policies, expand coverage, add org examples and CI ([b33c2c6](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/b33c2c64e692e635f1655376b61a41eb0c35f067))

## [0.1.0] - 2025-10-27

### Added

* Initial release with 43 Rego security policies across Database, Kubernetes, Load Balancer, Network, Storage, and Virtual Machine domains, Terraform test cases, and MkDocs documentation site.
