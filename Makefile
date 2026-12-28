SHELL := /bin/bash
POLICY_DIR := policy/rego/mgc
HCL_POLICY_DIR := policy/rego/hcl
VENV_DIR := .venv
MKDOCS := $(if $(wildcard $(VENV_DIR)/bin/mkdocs),$(VENV_DIR)/bin/mkdocs,mkdocs)
LOCAL_BIN := $(HOME)/.local/bin
export PATH := $(LOCAL_BIN):$(PATH)
OPA := $(shell PATH="$(LOCAL_BIN):$$PATH" command -v opa 2>/dev/null || echo $(LOCAL_BIN)/opa)
CONFTEST := $(shell PATH="$(LOCAL_BIN):$$PATH" command -v conftest 2>/dev/null || echo $(LOCAL_BIN)/conftest)
OPA_VERSION := 1.23.2
OPA_SHA256 := 287fd4055e516c612d6beaf04d29413cdea2c3bcbac57d8e0b385f83ec025c5b
CONFTEST_VERSION := 0.71.1
CONFTEST_TAR_SHA256 := c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985

.PHONY: help
help: ## Show available make targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-20s %s\n", $$1, $$2}'

.PHONY: tools-install
tools-install: ## Install OPA and Conftest into ~/.local/bin with SHA-256 verification (no sudo required)
	@mkdir -p $(LOCAL_BIN)
	@if [ ! -x "$(OPA)" ] || ! "$(OPA)" version 2>/dev/null | grep -Eq "Version:[[:space:]]*v?$(OPA_VERSION)([[:space:]]|$$)"; then \
		echo "Installing OPA v$(OPA_VERSION) into $(LOCAL_BIN)/opa..."; \
		tmpdir=$$(mktemp -d); trap 'rm -rf "$$tmpdir"' EXIT; \
		curl -fsSL -o "$$tmpdir/opa" "https://openpolicyagent.org/downloads/v$(OPA_VERSION)/opa_linux_amd64_static" && \
		echo "$(OPA_SHA256)  $$tmpdir/opa" | sha256sum -c - && \
		install -m 0755 "$$tmpdir/opa" "$(LOCAL_BIN)/opa"; \
	else \
		echo "OPA v$(OPA_VERSION) already installed at $(OPA)"; \
	fi
	@if [ ! -x "$(CONFTEST)" ] || ! "$(CONFTEST)" --version 2>/dev/null | grep -Eq "Conftest:[[:space:]]*v?$(CONFTEST_VERSION)([[:space:]]|$$)"; then \
		echo "Installing Conftest v$(CONFTEST_VERSION) into $(LOCAL_BIN)/conftest..."; \
		tmpdir=$$(mktemp -d); trap 'rm -rf "$$tmpdir"' EXIT; \
		curl -fsSL -o "$$tmpdir/conftest.tar.gz" "https://github.com/open-policy-agent/conftest/releases/download/v$(CONFTEST_VERSION)/conftest_$(CONFTEST_VERSION)_Linux_x86_64.tar.gz" && \
		echo "$(CONFTEST_TAR_SHA256)  $$tmpdir/conftest.tar.gz" | sha256sum -c - && \
		tar -xzf "$$tmpdir/conftest.tar.gz" -C "$$tmpdir" conftest && \
		install -m 0755 "$$tmpdir/conftest" "$(LOCAL_BIN)/conftest"; \
	else \
		echo "Conftest v$(CONFTEST_VERSION) already installed at $(CONFTEST)"; \
	fi

.PHONY: opa-check
opa-check: ## Check Rego syntax and compilation across all policies
	@echo "Checking Rego policies syntax and compilation..."
	@$(OPA) check $(POLICY_DIR)/
	@$(OPA) check $(HCL_POLICY_DIR)/

.PHONY: test-unit
test-unit: ## Run fast offline OPA unit tests for all Rego policies (with 90% coverage gate)
	@echo "Running OPA unit tests (plan policies)..."
	@$(OPA) test -v $(POLICY_DIR)/
	@$(OPA) test --coverage --threshold 90 $(POLICY_DIR)/ >/dev/null
	@echo "Running OPA unit tests (HCL static policies)..."
	@$(OPA) test -v $(HCL_POLICY_DIR)/
	@$(OPA) test --coverage --threshold 90 $(HCL_POLICY_DIR)/ >/dev/null

.PHONY: test-domain
test-domain: ## Run OPA unit tests for one domain (usage: make test-domain DOMAIN=storage)
	@if [ -z "$(DOMAIN)" ]; then \
		echo "Usage: make test-domain DOMAIN=<container_registry|database|kubernetes|loadbalancer|network|security|storage|vm|hcl>"; \
		exit 1; \
	fi
	@if [ "$(DOMAIN)" = "hcl" ]; then \
		$(OPA) test -v $(HCL_POLICY_DIR)/; \
	else \
		$(OPA) test -v $(POLICY_DIR)/$(DOMAIN)/; \
	fi

.PHONY: fmt
fmt: ## Format all Rego policy files with opa fmt
	@$(OPA) fmt -w $(POLICY_DIR)/ $(HCL_POLICY_DIR)/

.PHONY: fmt-check
fmt-check: ## Check Rego formatting without modifying files
	@$(OPA) fmt --fail --diff $(POLICY_DIR)/ $(HCL_POLICY_DIR)/

.PHONY: validate-examples
validate-examples: opa-check ## Generate real Terraform plans and validate both compliant and non-compliant examples
	@echo "==> [1/2] Generating plan and validating compliant example (expecting 0 violations)..."
	@$(MAKE) plan-example EXAMPLE=examples/compliant
	@if [ -x "$(CONFTEST)" ]; then \
		$(CONFTEST) test --policy $(POLICY_DIR)/ examples/compliant/tfplan.json; \
	else \
		out=$$($(OPA) eval --format pretty -d $(POLICY_DIR)/ -i examples/compliant/tfplan.json 'data.main.deny'); \
		echo "$$out"; \
		[ "$$out" = "[]" ] || { echo "ERROR: Expected 0 violations for compliant example!"; exit 1; }; \
	fi
	@echo ""
	@echo "==> [2/2] Generating plan and validating non-compliant example (expecting violations)..."
	@$(MAKE) plan-example EXAMPLE=examples/non-compliant
	@if [ -x "$(CONFTEST)" ]; then \
		if $(CONFTEST) test --policy $(POLICY_DIR)/ examples/non-compliant/tfplan.json; then \
			echo "ERROR: Expected violations in non-compliant example, but got 0!"; exit 1; \
		else \
			echo "OK: Non-compliant example triggered policy violations as expected."; \
		fi; \
	else \
		out=$$($(OPA) eval --format pretty -d $(POLICY_DIR)/ -i examples/non-compliant/tfplan.json 'data.main.deny') || exit 1; \
		echo "$$out"; \
		[ "$$out" != "[]" ] || { echo "ERROR: Expected violations in non-compliant example, but got 0!"; exit 1; }; \
		echo "OK: Non-compliant example triggered policy violations as expected."; \
	fi

.PHONY: validate-plan
validate-plan: ## Validate any Terraform JSON plan (usage: make validate-plan PLAN=tfplan.json)
	@if [ -z "$(PLAN)" ]; then \
		echo "Usage: make validate-plan PLAN=path/to/tfplan.json"; \
		exit 1; \
	fi
	@if [ -x "$(CONFTEST)" ]; then \
		$(CONFTEST) test --policy $(POLICY_DIR)/ "$(PLAN)"; \
	else \
		out=$$($(OPA) eval --format pretty -d $(POLICY_DIR)/ -i "$(PLAN)" 'data.main.deny'); \
		echo "$$out"; \
		[ "$$out" = "[]" ] || exit 1; \
	fi

.PHONY: validate-rego
validate-rego: opa-check fmt-check test-unit ## Run offline Rego validation pipeline (check, fmt, unit tests)
	@echo "All Rego validations passed successfully!"

EXAMPLE ?= examples/compliant
MOCK_API_KEY ?= 00000000-0000-4000-8000-000000000000
MOCK_KEY_PAIR_ID ?= 00000000-0000-4000-8000-000000000001
MOCK_KEY_PAIR_SECRET ?= 00000000-0000-4000-8000-000000000002
MOCK_DB_PASSWORD ?= ChangeMeStrongPassword123!

.PHONY: plan-example
plan-example: ## Generate Terraform tfplan.json for an example (usage: make plan-example EXAMPLE=examples/compliant)
	@echo "==> Generating Terraform plan in $(EXAMPLE)..."
	@cd "$(EXAMPLE)" && terraform init -input=false && \
		TF_VAR_api_key="$${TF_VAR_api_key:-$(MOCK_API_KEY)}" \
		TF_VAR_key_pair_id="$${TF_VAR_key_pair_id:-$(MOCK_KEY_PAIR_ID)}" \
		TF_VAR_key_pair_secret="$${TF_VAR_key_pair_secret:-$(MOCK_KEY_PAIR_SECRET)}" \
		TF_VAR_db_password="$${TF_VAR_db_password:-$(MOCK_DB_PASSWORD)}" \
		terraform plan -input=false -out=tfplan.binary && \
		terraform show -json tfplan.binary > tfplan.json
	@echo "Generated $(EXAMPLE)/tfplan.json"

.PHONY: test-example
test-example: plan-example ## Generate Terraform plan and validate with Rego policies (usage: make test-example EXAMPLE=examples/compliant)
	@echo "==> Validating $(EXAMPLE)/tfplan.json against all Rego policies..."
	@$(MAKE) validate-plan PLAN="$(EXAMPLE)/tfplan.json"

.PHONY: test-example-compliant
test-example-compliant: ## Run terraform plan + Rego validation on examples/compliant
	@$(MAKE) test-example EXAMPLE=examples/compliant

.PHONY: test-example-non-compliant
test-example-non-compliant: ## Run terraform plan + Rego validation on examples/non-compliant
	@$(MAKE) test-example EXAMPLE=examples/non-compliant

.PHONY: test-modules-compliant
test-modules-compliant: ## Run terraform plan + Rego validation on examples/modules-compliant (org modules)
	@$(MAKE) test-example EXAMPLE=examples/modules-compliant

.PHONY: test-modules-non-compliant
test-modules-non-compliant: ## Run terraform plan + Rego validation on examples/modules-non-compliant (org modules)
	@$(MAKE) test-example EXAMPLE=examples/modules-non-compliant

.PHONY: test-modules-live
test-modules-live: ## Run terraform plan + Rego validation on VM & K8s org modules (requires real TF_VAR_api_key)
	@$(MAKE) test-example EXAMPLE=examples/modules-live

.PHONY: validate-modules-examples
validate-modules-examples: opa-check ## Generate plans and validate both org-module examples (compliant + non-compliant)
	@echo "==> [1/2] Generating plan and validating modules-compliant example (expecting 0 violations)..."
	@$(MAKE) plan-example EXAMPLE=examples/modules-compliant
	@if [ -x "$(CONFTEST)" ]; then \
		$(CONFTEST) test --policy $(POLICY_DIR)/ examples/modules-compliant/tfplan.json; \
	else \
		out=$$($(OPA) eval --format pretty -d $(POLICY_DIR)/ -i examples/modules-compliant/tfplan.json 'data.main.deny'); \
		echo "$$out"; \
		[ "$$out" = "[]" ] || { echo "ERROR: Expected 0 violations for modules-compliant example!"; exit 1; }; \
	fi
	@echo ""
	@echo "==> [2/2] Generating plan and validating modules-non-compliant example (expecting violations)..."
	@$(MAKE) plan-example EXAMPLE=examples/modules-non-compliant
	@if [ -x "$(CONFTEST)" ]; then \
		if $(CONFTEST) test --policy $(POLICY_DIR)/ examples/modules-non-compliant/tfplan.json; then \
			echo "ERROR: Expected violations in modules-non-compliant example, but got 0!"; exit 1; \
		else \
			echo "OK: modules-non-compliant example triggered policy violations as expected."; \
		fi; \
	else \
		out=$$($(OPA) eval --format pretty -d $(POLICY_DIR)/ -i examples/modules-non-compliant/tfplan.json 'data.main.deny') || exit 1; \
		echo "$$out"; \
		[ "$$out" != "[]" ] || { echo "ERROR: Expected violations in modules-non-compliant example, but got 0!"; exit 1; }; \
		echo "OK: modules-non-compliant example triggered policy violations as expected."; \
	fi

.PHONY: validate-hcl
validate-hcl: opa-check ## Validate static HCL examples using Conftest hcl2 parser (Layer 2)
	@if [ ! -x "$(CONFTEST)" ]; then \
		echo "ERROR: conftest is required for HCL2 static validation (run 'make tools-install')."; \
		exit 1; \
	fi
	@echo "==> [1/3] Validating HCL compliant example (expecting 0 violations/warnings)..."
	@$(CONFTEST) test --parser hcl2 --fail-on-warn --policy $(HCL_POLICY_DIR)/ examples/hcl-compliant/main.tf
	@echo ""
	@echo "==> [2/3] Validating HCL non-compliant example (expecting violations)..."
	@$(CONFTEST) parse --parser hcl2 examples/hcl-non-compliant/main.tf >/dev/null
	@out=$$($(CONFTEST) test --parser hcl2 --fail-on-warn --policy $(HCL_POLICY_DIR)/ examples/hcl-non-compliant/main.tf 2>&1); \
	rc=$$?; \
	echo "$$out"; \
	if [ $$rc -eq 0 ]; then \
		echo "ERROR: Expected violations in examples/hcl-non-compliant/main.tf, but got 0!"; exit 1; \
	fi; \
	for pol in $(HCL_POLICY_DIR)/*.rego; do \
		case "$$pol" in *_test.rego|*_helpers.rego) continue;; esac; \
		id=$$(sed -n '/__rego_metadata__/,/}/s/.*"id":[[:space:]]*"\([^"]*\)".*/\1/p' "$$pol" | head -n 1); \
		[ -n "$$id" ] || { echo "ERROR: Missing __rego_metadata__ id in $$pol"; exit 1; }; \
		echo "$$out" | grep -Fq "[$$id]" || { echo "ERROR: Expected policy $$id to trigger on examples/hcl-non-compliant/main.tf!"; exit 1; }; \
	done; \
	echo "OK: HCL non-compliant example triggered all expected Layer 2 policies."
	@echo ""
	@echo "==> [3/3] Validating individual HCL2 test cases (auto-discovered from $(HCL_POLICY_DIR)/)..."
	@helper_flags=(); \
	for hf in $(HCL_POLICY_DIR)/*_helpers.rego; do \
		[ -f "$$hf" ] && helper_flags+=(--policy "$$hf"); \
	done; \
	count=0; \
	for pol in $(HCL_POLICY_DIR)/*.rego; do \
		case "$$pol" in *_test.rego|*_helpers.rego) continue;; esac; \
		id=$$(sed -n '/__rego_metadata__/,/}/s/.*"id":[[:space:]]*"\([^"]*\)".*/\1/p' "$$pol" | head -n 1); \
		[ -n "$$id" ] || { echo "ERROR: Missing __rego_metadata__ id in $$pol"; exit 1; }; \
		out=$$($(CONFTEST) test --parser hcl2 --fail-on-warn "test/cases/$$id/fail/main.tf" "$${helper_flags[@]}" --policy "$$pol" 2>&1); \
		rc=$$?; \
		if [ $$rc -eq 0 ] || ! echo "$$out" | grep -Fq "[$$id]"; then \
			echo "$$out"; \
			echo "ERROR: test/cases/$$id/fail/main.tf did not trigger [$$id]!"; exit 1; \
		fi; \
		out=$$($(CONFTEST) test --parser hcl2 --fail-on-warn "test/cases/$$id/pass/main.tf" "$${helper_flags[@]}" --policy "$$pol" 2>&1); \
		if [ $$? -ne 0 ]; then \
			echo "$$out"; \
			echo "ERROR: test/cases/$$id/pass/main.tf should have passed!"; exit 1; \
		fi; \
		count=$$((count + 2)); \
	done; \
	[ $$count -gt 0 ] || { echo "ERROR: No HCL policies discovered in $(HCL_POLICY_DIR)/!"; exit 1; }; \
	echo "OK: All $$count individual HCL2 test scenarios passed."

.PHONY: examples-clean
examples-clean: ## Clean Terraform artifacts from examples/ directories
	@echo "Cleaning up Terraform artifacts from ./examples/..."
	@find ./examples -type d -name ".terraform" -print -exec rm -rf {} +
	@find ./examples -type f -name ".terraform.lock.hcl" -print -delete
	@find ./examples -type f -name "tfplan.binary" -print -delete
	@find ./examples -type f -name "tfplan.json" -print -delete
	@echo "Example artifacts cleaned."

.PHONY: pre-commit
pre-commit: ## Run pre-commit hooks on all files
	@pre-commit run --all-files

.PHONY: test
test: test-unit validate-modules-examples validate-rego ## Run all conftest policy tests against the Terraform test cases
	@echo "Executing all policy test cases..."
	@cd test && ./run_tests.sh

.PHONY: test-clean
test-clean: ## Clean up ONLY Terraform artifacts from test case directories
	@echo "Cleaning up test artifacts from ./test/cases/..."
	@find ./test/cases -type d -name ".terraform" -print -exec rm -rf {} +
	@find ./test/cases -type f -name ".terraform.lock.hcl" -print -delete
	@find ./test/cases -type f -name "tfplan.binary" -print -delete
	@find ./test/cases -type f -name "tfplan.json" -print -delete
	@echo "Test artifacts cleaned."

.PHONY: docs-deps
docs-deps: ## Install pinned documentation dependencies into .venv
	@echo "Installing MkDocs dependencies into $(VENV_DIR)..."
	@python3 -m venv $(VENV_DIR)
	@$(VENV_DIR)/bin/pip install --upgrade pip && $(VENV_DIR)/bin/pip install -r requirements-docs.txt

.PHONY: docs-gen
docs-gen: ## Generate policy markdown files from .rego metadata
	@echo "Generating documentation from Rego files..."
	@python3 scripts/generate_docs.py

.PHONY: docs-serve
docs-serve: docs-gen ## Generate and serve the documentation locally for development
	@echo "Serving documentation at http://127.0.0.1:8000"
	@$(MKDOCS) serve --dev-addr 127.0.0.1:8000

.PHONY: docs-build
docs-build: docs-gen ## Generate and build the static site for deployment
	@echo "Building static site in ./site directory..."
	@$(MKDOCS) build --strict
