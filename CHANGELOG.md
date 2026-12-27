# Changelog

All notable changes to this project will be documented in this file.

## [0.3.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.2.0...v0.3.0) (2026-12-27)


### Features

* add new security policies and test cases for magalu cloud infrastructure ([42de3be](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/42de3becf44f836eacda971843363b06d4dc0c79))
* add request logging and transient error retry logic to gemini workflow ([1531dc9](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1531dc9173b737ac951265118b98cb018d4a300c))
* fallback to fetch associated PR number on push and add main branch trigger ([1dfd279](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1dfd2791cd7a6e072b050d2395a1e84e7466831e))


### Bug Fixes

* handle empty model responses and increase max output tokens in gemini workflow ([fcb92ed](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/fcb92ede3b5c2b3c7668ed02c337f2afc7965a09))
* update default mock UUIDs to conform to valid format in example variables ([d0b2100](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/d0b210078c9181a907959db27e08175384c1bc69))

## [0.3.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.2.0...v0.3.0) (2026-12-27)

### Policy Updates & New Rules

* **Database (`MGC.DB.008`):** Add policy to prevent explicitly disabling `deletion_protected` on DBaaS instances and clusters (`mgc_dbaas_instances`, `mgc_dbaas_clusters`).
* **Container Registry (`MGC.CR.005`):** Add policy to audit static Container Registry user creation (`mgc_container_registry_user`).
* **All 55 policies:** Prefix every violation message with `[ID][SEVERITY]` (e.g., `[MGC.NET.001][CRITICAL]`) for immediate triage in Conftest and CI logs.
* **MGC.VM.002:** Fix child-module address matching in `vm_has_creation_sg_in_config` to eliminate false positives on VMs created inside modules (`terraform-mgc-virtual-machine@v3.3.0`).
* **MGC.VM.001 & MGC.K8S.003:** Guard `input.configuration` write-only fallbacks against inactive (`count = 0`) resources.
* **MGC.NET.008:** Detect `protocol = "all"` from `0.0.0.0/0` and `::/0` (closing false negative with `terraform-mgc-security-group@v2.1.0`).
* **MGC.K8S.005:** Support `subnet_ids` on both `mgc_kubernetes_cluster` and `mgc_kubernetes_nodepool` (aligned with `terraform-mgc-kubernetes@v2.0.0` and `MagaluCloud/mgc >= 0.56.0`).
* **MGC.VM.003:** Enforce `ssh_key_name` even when VMs are created from snapshots (`image = null`).
* **MGC.STORAGE.002:** Guard against `policy_retention_in_days = null`.

### MkDocs & Documentation

* Rename Virtual Machine documentation page in MkDocs from `policies/vm.md` to `policies/virtual_machine.md` (keeping `policy/rego/mgc/vm/` intact).
* Fix MkDocs `favicon` path (`assets/magalu-cloud-logo.png`), remove malformed `docs/stylesheets/extra.css `, and enforce `git diff --exit-code docs/` in CI to prevent stale generated docs.
* Update `README.md` with updated status badges (`Policy Tests`, `Pre-commit`, `Docs`, `55 rules | 7 domains`, `License`), current tool prerequisites, 55-policy catalog, and `Makefile` validation commands.
* Fix `CODEOWNERS` syntax, clean up `SECURITY.md` version table/formatting, and update `.github/PULL_REQUEST_TEMPLATE.md` and `.github/ISSUE_TEMPLATE/*` (with generic `vX.Y.Z` placeholder) for Policy-as-Code workflows.

### Testing, Examples & CI/CD Improvements

* Expand OPA unit test suite to **68 tests** (~79.8% coverage) and enforce `--threshold 75` with pinned OPA `v1.23.2` in `.github/workflows/test.yaml`.
* Add `terraform-examples` CI job validating direct provider examples and `terraform-magalu-cloud` org module examples (`v1.0.0`/`v1.1.0`/`v2.0.0`/`v2.1.0`), using valid UUIDv4 mock credentials for `MagaluCloud/mgc v0.56.0`.
* Add `examples/modules-live/` and `make test-modules-live` for `terraform-mgc-virtual-machine@v3.3.0` and `terraform-mgc-kubernetes@v2.0.0`.
* Add `.github/workflows/gemini-code-assist.yaml` for automated defensive PR code reviews with:
  * Native `system_instruction` payload field and strict public-repo security guardrails.
  * Standard-library `urllib.request` (zero unpinned `pip install`), `x-goog-api-key` header, retry backoff (`time.sleep`), and `timeout=30` on GitHub API calls.
  * Per-job least-privilege `permissions`, `...` PR delta diff + full modified file context, refined secret `sanitize()` regex (no false redaction on code identifiers), and `$GITHUB_STEP_SUMMARY` fallback.
* Harden `Makefile`: `curl -fsSL` with pinned OPA `v1.23.2` in `tools-install`, `opa-check` prerequisite on example validation targets, and consistent non-zero exit code in `validate-plan` OPA fallback.

## [0.2.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.1.0...v0.2.0) (2026-12-13)

### Features

* Modernize Rego policies, expand coverage, add org examples and CI ([b33c2c6](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/b33c2c64e692e635f1655376b61a41eb0c35f067))

## [0.1.0] - 2025-10-27

### Added

* Initial release with 43 Rego security policies across Database, Kubernetes, Load Balancer, Network, Storage, and Virtual Machine domains, Terraform test cases, and MkDocs documentation site.
