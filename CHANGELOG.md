# Changelog

All notable changes to this project will be documented in this file.

## [0.5.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.4.0...v0.5.0) (2026-12-28)


### Features

* add 75% test coverage threshold and improve HCL validation checks ([eb08c46](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/eb08c46d6d263be75d8fd846dbfcda74f14a46f8))
* add individual HCL2 test cases to Makefile validation and update documentation ([c96a71d](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/c96a71dd7454ee7839e4ec2df4af71519ebeb15b))
* **ci:** add weekly workflow to detect new MagaluCloud/mgc stable releases and open validation issues ([7975df4](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7975df4032c34531340503c9ac0b478dac9f4f75))
* new policys to validate security and best pratices ([ff9bcc2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ff9bcc240f4fc8fb0062a53e672e6435983fdf35))
* release v0.5.0 with HCL static analysis policies and documentation updates ([eacc78d](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/eacc78d3e210435a7047b76d4c275fa70bcb8d69))
* release v0.5.0 with Layer 2 HCL static analysis policies and automation ([cccd81e](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/cccd81ed733caf8924208147713d40e2df74dc85))


### Bug Fixes

* **ci:** enforce least-privilege permissions in pr-validate and restore semantic-release CI guard ([179ccfd](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/179ccfd117153c1907a3170b204f68a15dce830a))
* **ci:** expand secret redaction patterns in gemini-code-assist workflow ([f26e042](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/f26e042941bcadc05a102f36abef06f0ab1bb476))
* **compat:** support array-wrapped HCL2 blocks in Conftest v0.71.1 ([ff509ce](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ff509ce8aff9c5d3f19023ebb3163251b1c3c5e1))
* **docs:** replace non-greedy regex with string-aware brace parser in generate_docs.py ([59c88a8](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/59c88a8827d71e49ca6c5dd82328c8792b81c157))
* **hcl:** add recursive inspection and refine secret detection in MGC.SEC.007 ([2f317f0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/2f317f0eec6e336308df2c7a4248fe61fe41c6b0))
* **hcl:** enforce token-bounded critical variable matching and structural validation checks in MGC.VAR.001 ([215a347](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/215a34767b77decd097c939eed067ddbe5ed658f))
* **hcl:** harden input contract, improve block path messages, and align enforcement in MGC.VAR.003 ([31b5507](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/31b550762ca1ab404326cc824d3758e6b2ead54f))
* **hcl:** harden type contract checks, add advisory warn for any, and align enforcement in MGC.VAR.002 ([e157f3d](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e157f3dfeccbefd4bccace5cb226e105981c3023))
* **hcl:** separate sensitive/ephemeral checks and add version/context guards in MGC.SEC.006 ([e2ca728](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e2ca728a626717dc205735738f44f781717d2757))
* **network:** normalize direction and protocol case-insensitively across security group policies ([565f008](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/565f008d54d05464a017a102eb2f9e64c490ed2c))
* **security:** handle multiline Base64 in MGC.SEC.004 and adopt token-bounded matching in MGC.SEC.001-003 ([5827d14](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/5827d149cdf3f46b797074288148a6d2ba1fca61))
* **storage:** prevent public bucket policy bypasses for single Statement and wildcard S3 actions ([1b12ba3](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1b12ba3f843f7dd41f94a3cd4b6a3ec8d25533e4))
* **vm,k8s:** match exact module paths in write-only fallbacks and prevent duplicate findings ([13d98b9](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/13d98b940f6607c20a9e3dfa8c3d66a52274560e))

## [0.5.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.4.0...v0.5.0) (2026-12-28)

### Features

* **Layer 2 — HCL Static Analysis (`policy/rego/hcl/`, `MGC.VAR.001` – `MGC.VAR.003`, `MGC.SEC.006` – `MGC.SEC.007`):** Add 5 static HCL2 policies evaluated directly on `*.tf` files via `conftest test --parser hcl2`, expanding total coverage to **65 policies across 9 domains** ([ff9bcc2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ff9bcc240f4fc8fb0062a53e672e6435983fdf35)):
  * `MGC.VAR.001` (`MEDIUM`, `deny`): Require structurally valid `validation {}` blocks (`condition` + non-empty `error_message`) on critical variables using token-bounded matching (CIDRs, regions, AZs, ports, roles, engines, visibility, protocols, retention) ([215a347](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/215a34767b77decd097c939eed067ddbe5ed658f)).
  * `MGC.VAR.002` (`LOW`, `warn`): Require an explicit `type` constraint on all `variable` blocks (compatible with primitives, `list`, `map`, `set`, `object`, `tuple`, and `any`), with an independent advisory warning when `any` is used ([e157f3d](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e157f3dfeccbefd4bccace5cb226e105981c3023)).
  * `MGC.VAR.003` (`LOW`, `warn`): Require a non-empty string `description` on all `variable` and `output` blocks with canonical block paths (`variable.*` / `output.*`) ([31b5507](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/31b550762ca1ab404326cc824d3758e6b2ead54f)).
  * `MGC.SEC.006` (`LOW`, `warn`): Separate `sensitive = true` and `ephemeral = true` recommendations for credential variables, suppressing `ephemeral` alerts on Terraform `< 1.10` or non-ephemeral output/resource contexts ([e2ca728](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e2ca728a626717dc205735738f44f781717d2757)).
  * `MGC.SEC.007` (`CRITICAL`, `deny` + `LOW` identifier `warn`): Recursively detect hardcoded secret literals in `locals` (nested objects/arrays with full path diagnostics and no secret leakage) and sensitive `provider "mgc"` attributes (`api_key`, `key_pair_secret`, `object_storage.key_pair.key_secret`), separating non-secret identifiers (`AKIA*`, `key_pair_id`) from effective secret material ([2f317f0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/2f317f0eec6e336308df2c7a4248fe61fe41c6b0)).
* **Shared HCL Helper Module (`policy/rego/hcl/hcl_helpers.rego`):** Centralize block normalization (`hcl_blocks_of`), expression/interpolation detection, token-aware credential classification, recursive path formatting, and standardized message formatting across Layer 2 policies ([304d4ca](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/304d4ca19e92af4ccdb3ea831bc9f2e05826681a)).

### Tooling, Compatibility & CI/CD

* **Conftest `v0.71.1` (OPA `1.21.1`) Upgrade & HCL2 Compatibility:** Upgrade Conftest from `v0.56.0` to `v0.71.1` across `Makefile` and `README.md`, and support array-wrapped HCL2 blocks produced by Conftest `v0.71.1` while maintaining backward compatibility with `v0.56.x` ([81d2138](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/81d213809750d6906b7ab78a0b093a7d43dc3760), [b9cce83](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/b9cce8314c72ccde635ae7d10b719c0994b31bee), [ff509ce](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ff509ce8aff9c5d3f19023ebb3163251b1c3c5e1)).
* **Supply-Chain & Runner Hardening:** Add `PATH` precedence for `~/.local/bin`, version checks and SHA-256 verification (including Conftest tarball verification before extraction) in `make tools-install`, dynamic `__rego_metadata__` policy/helper discovery in `Makefile` and `test/run_tests.sh` (`--hcl-only` / `--plan-only`), and delegate CI `opa-test` to `make validate-rego` ([095b9c7](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/095b9c797c87a5dfbbc9f230b502f31d8a47ae53), [0213fac](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/0213facfda35dce50729eeb4be30aed4f375de04), [ce17235](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ce1723568bab1a5687db58d607c0b2c45d793f91)).
* **Secret Scanning Pre-commit Hook:** Add `gitleaks` hook to `.pre-commit-config.yaml` with scoped `.gitleaks.toml` allowlist strictly for synthetic security test fixtures ([7dc02c5](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7dc02c54e9c0162263e4bb8f756a18ef7a874b55), [ce17235](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ce1723568bab1a5687db58d607c0b2c45d793f91)).
* **CI, Makefile & Documentation Automation:** Add `make validate-hcl`, integrate `policy/rego/hcl/` into `opa-check`, `fmt`, `test-unit`, `test-domain`, and `.github/workflows/test.yaml`, and update `scripts/generate_docs.py` to scan both `policy/rego/mgc` and `policy/rego/hcl` ([f6851cd](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/f6851cd664c82055b6f0973395a5635cfcb85542)).

### Testing, Examples & Documentation

* **90% Coverage Gate & Expanded OPA Unit Tests:** Raise OPA coverage threshold from 75% to **90%** in `Makefile` and CI, add metadata integrity tests (`metadata_test.rego`), and expand Layer 1 + Layer 2 suites to **102 OPA unit tests** (84 MGC at 97.27% coverage + 18 HCL at 100.00% coverage) ([1f4d365](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1f4d36503ea88d765da616dee7f787265f90f3bc), [891b47a](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/891b47aec99f6d5e4aecfe098cf1088b2a98e661)).
* **HCL2 Integration Fixtures & Examples:** Add and expand 10 real HCL2 test scenarios (`test/cases/MGC.VAR.001` – `003`, `MGC.SEC.006` – `007`) with nested structures, complex types, and edge cases (**130 total scenarios** in `make test`), plus `examples/hcl-compliant/main.tf` and `examples/hcl-non-compliant/main.tf` ([6f62824](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/6f62824e7cc6e4cbefb7d4ece7627a14c62586a4), [e017468](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e01746840852cd054519d35e9b69ac12d00f847b), [05ffd52](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/05ffd52307dac82e8919edb030047a8bf8398478), [85018e9](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/85018e95f45aa84b3c361ea4480f5071134b7d17)).
* **Documentation & Governance Guidance:** Regenerate `docs/policies/hcl.md`, register **HCL Static Analysis** in `mkdocs.yml`, and update `README.md` with Layer 2 `Severity × Enforcement` governance (`CRITICAL/MEDIUM → deny`, `LOW → warn`) and complementary secret scanner guidance (Gitleaks / TruffleHog) ([7cc3521](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7cc3521d448abf999c9021611e1d2a750202cbc2), [0c38260](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/0c382607351bd7e580db3a6c5be390b61353b845), [1bfba74](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1bfba74372df5f63dcdf7b5d5e092fafe87ce2d4)).

## [0.4.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.3.0...v0.4.0) (2026-12-27)

### Features & New Security Domain (`MGC.SEC.*`)

* **Security Domain (`MGC.SEC.001` – `MGC.SEC.005`):** Add 5 new OPA/Rego policies for sensitive data protection in `tfplan.json`, expanding total coverage to **60 policies across 8 domains** ([e4c9a8a](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e4c9a8ae79c0d9341b0952bd29a33678b322f3aa), [c8a15e2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/c8a15e27a113249adab7b0d34658194dc1d7e497)):
  * `MGC.SEC.001` (`HIGH`): Require `sensitive = true` on variables with sensitive names (with allowlist for non-sensitive suffixes such as `*_name`, `*_id`, `*_ttl`, `*_length`).
  * `MGC.SEC.002` (`CRITICAL`): Disallow hardcoded `default` values on sensitive variables.
  * `MGC.SEC.003` (`HIGH`): Require `sensitive = true` on outputs with sensitive names.
  * `MGC.SEC.004` (`CRITICAL`): Detect hardcoded secrets in VM `user_data` (plain text and Base64-encoded) without leaking secret values in messages.
  * `MGC.SEC.005` (`MEDIUM`): Enforce `local_sensitive_file` instead of `local_file` when writing private keys, certificates, or credentials.
* **Makefile & Example Variable Handling:** Inject valid UUIDv4 mock `TF_VAR_*` fallbacks in `plan-example` and remove hardcoded defaults from sensitive variables in `examples/compliant` and `examples/modules-compliant` ([70fdb9d](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/70fdb9df4833e07a955f98495f66cf0a95d75c0a), [c8a15e2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/c8a15e27a113249adab7b0d34658194dc1d7e497)).

### Bug Fixes

* **Database (`MGC.DB.005`, `MGC.DB.006`, `MGC.DB.007`):** Inspect `input.configuration` when `after_unknown` is `true` for Optional+Computed attributes (`parameter_group`, `backup_start_at`), fixing false negatives when those attributes are omitted in HCL ([7edec3a](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7edec3a603ae6a40b3d812acc03e8a9ac664c3fa)).
* **Network (`MGC.NET.015`, `MGC.NET.016`):** Handle Optional+Computed `dns_nameservers` (`MGC.NET.015`) and write-only `subnet_ids` (`MGC.NET.016`) via `input.configuration`, eliminating false negatives and false positives on `MagaluCloud/mgc v0.56.0` ([1d68f45](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1d68f45d53de1671f54a2f29dfebcaabf240e4be)).
* **Test Runner (`test/run_tests.sh`):** Export default mock `MGC_*` / `TF_VAR_*` values (UUIDv4 + `br-ne1`), pass `-input=false` to Terraform, and surface Terraform plan error diagnostics on failure ([7aedef6](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7aedef6cf5a3a5809c631912a09777fc7aaae432)).

### Testing, Documentation & Refactoring

* Expand OPA unit test suite to **80 tests** (covering `MGC.SEC.001` – `MGC.SEC.005` and `after_unknown`/`configuration` paths in Database and Network) ([f30348a](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/f30348abc071ec0c0d70dee0f9e9cc943d331d1e), [153afd1](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/153afd12f6369607112b8e3fb59baa82cb4be67a)).
* Add Terraform test cases for `MGC.SEC.001` – `MGC.SEC.005`, update legacy cases (`MGC.CR.005`, `MGC.DB.006`, `MGC.LB.002`, `MGC.LB.004`, `MGC.NET.018`, `MGC.STORAGE.006` – `009`) for `MagaluCloud/mgc v0.56.0`, and format all `.tf` files across `examples/` and `test/cases/` ([c8a15e2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/c8a15e27a113249adab7b0d34658194dc1d7e497), [1307e5e](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1307e5e770b73da2acc8d88a507508b313833988)).
* Generate `docs/policies/security.md`, register the Security section in `mkdocs.yml`, update `README.md` (`60 rules | 8 domains`), and update `.gitignore` ([2ac8673](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/2ac867367b1b8e93a93d6231f30d87bf0dcb3fae)).

## [0.3.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.2.0...v0.3.0) (2026-12-27)

### Features

* add new security policies and test cases for magalu cloud infrastructure ([42de3be](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/42de3becf44f836eacda971843363b06d4dc0c79))
* add request logging and transient error retry logic to gemini workflow ([1531dc9](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1531dc9173b737ac951265118b98cb018d4a300c))
* fallback to fetch associated PR number on push and add main branch trigger ([1dfd279](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1dfd2791cd7a6e072b050d2395a1e84e7466831e))

### Bug Fixes

* handle empty model responses and increase max output tokens in gemini workflow ([fcb92ed](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/fcb92ede3b5c2b3c7668ed02c337f2afc7965a09))
* update default mock UUIDs to conform to valid format in example variables ([d0b2100](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/d0b210078c9181a907959db27e08175384c1bc69))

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
