# Changelog

All notable changes to this project will be documented in this file.

## [0.5.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.4.0...v0.5.0) (2026-12-28)

### Features

* **Layer 2 — HCL Static Analysis (`policy/rego/hcl/`, `MGC.VAR.001` – `MGC.VAR.003`, `MGC.SEC.006` – `MGC.SEC.007`):** Add 5 static HCL2 policies evaluated directly on `*.tf` files via `conftest test --parser hcl2`, expanding total coverage to **65 policies across 9 domains** ([ff9bcc2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ff9bcc240f4fc8fb0062a53e672e6435983fdf35)):
  * `MGC.VAR.001` (`MEDIUM`): Require a `validation` block on critical variables (CIDRs, regions, AZs, ports, roles, engines, protocols, retention).
  * `MGC.VAR.002` (`LOW`): Require an explicit `type` declaration on all `variable` blocks.
  * `MGC.VAR.003` (`LOW`): Require a non-empty `description` on all `variable` and `output` blocks.
  * `MGC.SEC.006` (`LOW`, `warn`): Recommend `ephemeral = true` (Terraform 1.10+) for transient credential variables.
  * `MGC.SEC.007` (`CRITICAL`): Disallow hardcoded secret literals in `locals` and `provider "mgc"` blocks while allowing dynamic Terraform references.
* **CI, Makefile & Documentation Automation:** Add `make validate-hcl`, integrate `policy/rego/hcl/` into `opa-check`, `fmt`, `test-unit`, `test-domain`, and `.github/workflows/test.yaml`, and update `scripts/generate_docs.py` to scan both `policy/rego/mgc` and `policy/rego/hcl` ([f6851cd](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/f6851cd664c82055b6f0973395a5635cfcb85542)).

### Testing, Examples & Documentation

* Add OPA unit tests in `policy/rego/hcl/hcl_test.rego` and expand Layer 1 unit tests (bringing total to **95 OPA unit tests**, enforced at `--threshold 90` in CI) ([ff9bcc2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/ff9bcc240f4fc8fb0062a53e672e6435983fdf35)).
* Add 10 individual HCL2 test scenarios (`test/cases/MGC.VAR.001` – `003` and `MGC.SEC.006` – `007`) and direct `--parser hcl2 --fail-on-warn` support in `test/run_tests.sh` (**130 total scenarios** in `make test`) ([6f62824](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/6f62824e7cc6e4cbefb7d4ece7627a14c62586a4), [e017468](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e01746840852cd054519d35e9b69ac12d00f847b)).
* Add `examples/hcl-compliant/main.tf` and `examples/hcl-non-compliant/main.tf` ([05ffd52](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/05ffd52307dac82e8919edb030047a8bf8398478)).
* Generate `docs/policies/hcl.md`, register **HCL Static Analysis** in `mkdocs.yml`, and update `README.md` (`65 rules | 9 domains`) ([7cc3521](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7cc3521d448abf999c9021611e1d2a750202cbc2), [f6851cd](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/f6851cd664c82055b6f0973395a5635cfcb85542)).

## [0.4.0](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/compare/v0.3.0...v0.4.0) (2026-12-28)


### Features

* add security domain policies, fix code terraform to test and improve example variable handling ([c8a15e2](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/c8a15e27a113249adab7b0d34658194dc1d7e497))
* enhance telegram release notification script with markdown parser ([3ce7a7e](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/3ce7a7edcd80f4bc860ae08afdfa4840a5f5fb6f))
* improv makefile ([70fdb9d](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/70fdb9df4833e07a955f98495f66cf0a95d75c0a))
* new policies sensitive data - mgc.sec ([e4c9a8a](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/e4c9a8ae79c0d9341b0952bd29a33678b322f3aa))


### Bug Fixes

* improve security, robustness, and output handling in telegram workflow and makefile ([a76777c](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/a76777c842904fd75bd60cfa5533024dfe4fb95d))
* opa/rego database test ([153afd1](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/153afd12f6369607112b8e3fb59baa82cb4be67a))
* policy database opa/opa ([7edec3a](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7edec3a603ae6a40b3d812acc03e8a9ac664c3fa))
* policy network opa/opa ([1d68f45](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/1d68f45d53de1671f54a2f29dfebcaabf240e4be))
* prevent duplicate telegram notifications and handle OPA evaluation errors in Makefile ([abe48b5](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/abe48b5d20de3ae455590858786aa720760be2c8))
* security test rego ([f30348a](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/f30348abc071ec0c0d70dee0f9e9cc943d331d1e))
* shell script test ([7aedef6](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/commit/7aedef6cf5a3a5809c631912a09777fc7aaae432))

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
