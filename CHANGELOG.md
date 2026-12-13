# Changelog

All notable changes to this project will be documented in this file.

## [0.2.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.1.0...v0.2.0) (2026-12-13)


### Features

* Modernize Rego policies, expand coverage, add org examples and CI ([b33c2c6](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/b33c2c64e692e635f1655376b61a41eb0c35f067))

## [Unreleased]

### Added
- **Container Registry domain (`MGC.CR.001` – `MGC.CR.004`)**: policies for HTTPS proxy cache URLs, proxy cache descriptions, least-privilege member roles (`guest`/`developer`), and avoiding mutable `latest` tag scans.
- **Expanded policy coverage (6 new rules across existing domains)**:
  - `MGC.STORAGE.009`: enforce Object Lock (`lock = true`) on Object Storage buckets.
  - `MGC.STORAGE.010`: ensure Block Storage volumes have an attached backup schedule (`mgc_block_storage_schedule_attach`).
  - `MGC.VM.005`: disallow attaching public IPs directly to VM interfaces (`mgc_network_public_ips_attach`).
  - `MGC.NET.017` / `MGC.NET.018`: require descriptions on NAT Gateways (`mgc_network_nat_gateway`) and Subnet Pools (`mgc_network_subnetpools`).
  - `MGC.DB.007`: require explicit `backup_start_at` window on DBaaS instances and clusters.
- **Offline OPA unit test suites (`*_test.rego`)**: 39 unit tests across all 7 domains (`container_registry`, `database`, `kubernetes`, `loadbalancer`, `network`, `storage`, `vm`).
- **Real Terraform examples (`examples/`)**:
  - Direct provider examples (`examples/compliant`, `examples/non-compliant`) targeting `MagaluCloud/mgc >= 0.56.0`.
  - Organization module examples (`examples/modules-compliant`, `examples/modules-non-compliant`) consuming the latest tagged releases of `terraform-mgc-virtual-vpc` (`v1.0.0`), `terraform-mgc-security-group` (`v2.1.0`), `terraform-mgc-object-storage` (`v1.1.0`), `terraform-mgc-container-registry` (`v1.0.0`), and `terraform-mgc-dbaas` (`v2.0.0`).
- **Org-standard CI/CD & developer workflows**:
  - `.github/workflows/test.yaml` (`opa check`, `opa fmt --fail`, `opa test`, MkDocs strict build).
  - `.github/workflows/pr-validate.yaml`, `.github/workflows/pre-commit.yaml` + `.pre-commit-config.yaml`, `.github/workflows/release.yaml` + `.releaserc.json` (`semantic-release`), and `.github/workflows/telegram.yaml`.
  - New `Makefile` targets: `help`, `tools-install`, `opa-check`, `fmt`, `fmt-check`, `test-unit`, `test-domain`, `validate-rego`, `validate-plan`, `plan-example`, `test-example*`, `validate-examples`, `validate-modules-examples`, `examples-clean`, `pre-commit`.

### Changed
- Migrated all Rego policies to `import rego.v1` and `input.resource_changes` (with `actions != ["delete"]` filtering and `after_unknown` guards), enabling full compatibility with child modules (`terraform-magalu-cloud/*`), variables, `locals`, and both OPA v1.x and Conftest.
- Converted `__rego_metadata__` to a partial set rule (`__rego_metadata__ contains { ... }`) so all 53 policies compile together cleanly under `package main`.
- Updated Object Storage policies (`MGC.STORAGE.006`, `MGC.STORAGE.007`, `MGC.STORAGE.008`) for `MagaluCloud/mgc >= 0.56.0` (`policy` JSON, `cors`, `versioning`) while retaining backwards compatibility with legacy attributes.
- Hardened `MGC.DB.001` and `MGC.DB.002` to detect disabled backups (`backup_retention_days = null`).
- Added `input.configuration` fallbacks for write-only attributes (`allocate_public_ipv4`, `creation_security_groups`, `enabled_server_group`) in `MGC.VM.001`, `MGC.VM.002`, and `MGC.K8S.003`.
- Updated `scripts/generate_docs.py` to support trailing commas from `opa fmt`, render MkDocs Material severity admonitions properly, align `Virtual Machine` to `docs/policies/vm.md`, and include Container Registry.
- Updated `README.md` (Apache-2.0 license alignment, fixed Conftest GitHub Actions snippet), `CONTRIBUTING.md` (aligned with `Makefile`), `docs/index.md`, and `.gitignore`.

### Fixed
- Fixed `MGC.VM.001` ordering bug and silent `terraform plan` failure handling in `test/run_tests.sh`.
- Removed committed MkDocs static build artifacts (`site/`, root HTML/JS/CSS/search files) and orphaned `docs/policies/virtualmachine.md`.
- Removed legacy `release-drafter` workflow in favor of `semantic-release`.

## [0.1.0] - 2025-10-27

### Added
- Initial release with 43 Rego security policies across Database, Kubernetes, Load Balancer, Network, Storage, and Virtual Machine domains, Terraform test cases, and MkDocs documentation site.
