# Magalu Cloud Security Practices

[![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/terraform-magalu-cloud/magalu-cloud-security-pratices?style=for-the-badge&sort=semver)](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/releases)
[![Policy Tests](https://img.shields.io/github/actions/workflow/status/terraform-magalu-cloud/magalu-cloud-security-pratices/test.yaml?branch=main&label=Policy%20Tests&style=for-the-badge)](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/actions/workflows/test.yaml)
[![Pre-commit](https://img.shields.io/github/actions/workflow/status/terraform-magalu-cloud/magalu-cloud-security-pratices/pre-commit.yaml?branch=main&label=Pre-commit&style=for-the-badge)](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/actions/workflows/pre-commit.yaml)
[![Docs Deploy](https://img.shields.io/github/actions/workflow/status/terraform-magalu-cloud/magalu-cloud-security-pratices/ci.yml?branch=main&label=Docs&style=for-the-badge)](https://terraform-magalu-cloud.github.io/magalu-cloud-security-pratices/)
[![Policies](https://img.shields.io/badge/Policies-65%20rules%20%7C%209%20domains-blue?style=for-the-badge)](https://terraform-magalu-cloud.github.io/magalu-cloud-security-pratices/)
[![License](https://img.shields.io/github/license/terraform-magalu-cloud/magalu-cloud-security-pratices?style=for-the-badge)](./LICENSE)

Welcome to the **Magalu Cloud Security Hub** repository! This project provides a comprehensive, community-driven collection of security policies for **Magalu Cloud**, implemented as *Policy-as-Code*.

Our goal is to translate the official [Magalu Cloud Security Best Practices](https://docs.magalu.cloud/docs/security/bestpractices/) into automated, enforceable rules. This allows development and operations teams to validate their Terraform infrastructure-as-code against recommended security controls **before deployment**, shifting security left in the development lifecycle.

:blue_book: **[Explore the full documentation and all policies on our website.](https://terraform-magalu-cloud.github.io/magalu-cloud-security-pratices/)**

---

## What is This?

This repository contains a suite of policies written in **Rego**, the policy language for the [Open Policy Agent (OPA)](https://www.openpolicyagent.org/). These policies are designed to be used with tools like [Conftest](https://www.conftest.dev/) to statically analyze Terraform plan files.

By integrating these checks into your CI/CD pipeline, you can automatically:
- :mag: **Detect** misconfigurations that violate security best practices.
- :lock: **Prevent** insecure infrastructure from being deployed.
- :rocket: **Accelerate** security reviews by codifying your guardrails.
- :books: **Educate** developers on secure patterns for Magalu Cloud.

## Quick Start

You can use these policies to test your local Terraform plans in a few simple steps.

### Prerequisites
- [Terraform](https://developer.hashicorp.com/terraform/downloads) (`v1.5.0+`, or `v1.11.1+` for `examples/modules-*`)
- [Conftest](https://www.conftest.dev/install/) (`v0.49.0+` — tested with `v0.71.1`; policies use `import rego.v1` for compatibility)
- [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) (`v1.0.0+` — optional, for running unit tests and formatting)

### Usage

1.  **Clone this repository:**
    ```bash
    git clone https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices.git
    cd magalu-cloud-security-pratices
    ```

2.  **Generate a Terraform Plan:**
    Navigate to your own Terraform project directory and create a plan file in JSON format.
    ```bash
    # In your project's directory
    terraform plan -out=tfplan.binary
    terraform show -json tfplan.binary > tfplan.json
    ```

3.  **Run Conftest:**
    Execute `conftest` against your plan file, pointing the `--policy` flag to the `policy/rego/mgc` directory you cloned.
    ```bash
    # Layer 1: Validate Terraform Plan JSON (60 policies)
    conftest test --policy /path/to/magalu-cloud-security-pratices/policy/rego/mgc/ tfplan.json

    # Layer 2: Static HCL2 analysis directly on .tf files in the current directory (5 policies)
    # Note: LOW policies (MGC.SEC.006, MGC.VAR.002, MGC.VAR.003) emit warnings; add --fail-on-warn to enforce as blocking in CI
    conftest test --parser hcl2 --policy /path/to/magalu-cloud-security-pratices/policy/rego/hcl/ *.tf
    ```

    A non-zero exit code indicates that one or more security policies have been violated.

## CI/CD Integration

The primary goal of this project is to be integrated into your CI/CD pipeline. Here is a basic example for **GitHub Actions**:

```yaml
name: Terraform Plan Security Check

on:
  pull_request:
    branches: [ main ]

jobs:
  conftest-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout main repository
        uses: actions/checkout@v4

      - name: Setup Terraform
        uses: hashicorp/setup-terraform@v3

      - name: Terraform Init
        run: terraform init

      - name: Terraform Plan
        run: |
          terraform plan -out=tfplan.binary
          terraform show -json tfplan.binary > tfplan.json

      - name: Checkout Security Policies Repository
        uses: actions/checkout@v4
        with:
          repository: terraform-magalu-cloud/magalu-cloud-security-pratices
          path: './security-policies'

      - name: Install Conftest
        run: |
          CONFTEST_VERSION="0.71.1"
          curl -sSL "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz" | tar -xz -C /usr/local/bin conftest

      - name: Run Conftest Scan
        run: conftest test --policy ./security-policies/policy/rego/mgc/ tfplan.json
```

## Policy Coverage

**65 Rego policies** (`import rego.v1`) across **9 domains** — **60 Layer-1 policies** (`policy/rego/mgc/`, evaluating `tfplan.json`) and **5 Layer-2 static HCL policies** (`policy/rego/hcl/`, evaluating `.tf` files directly with `--parser hcl2`), fully compatible with root resources and child modules from [`terraform-magalu-cloud`](https://github.com/terraform-magalu-cloud):

| Domain | Policy IDs | Layer | Rules |
| --- | --- | --- | ---: |
| Container Registry | `MGC.CR.001` – `MGC.CR.005` | Plan JSON | 5 |
| Database (DBaaS) | `MGC.DB.001` – `MGC.DB.008` | Plan JSON | 8 |
| HCL Static Analysis | `MGC.VAR.001` – `MGC.VAR.003`, `MGC.SEC.006` – `MGC.SEC.007` | HCL2 (`*.tf`) | 5 |
| Kubernetes | `MGC.K8S.001` – `MGC.K8S.005` | Plan JSON | 5 |
| Load Balancer | `MGC.LB.001` – `MGC.LB.004` | Plan JSON | 4 |
| Network | `MGC.NET.001` – `MGC.NET.018` | Plan JSON | 18 |
| Security (Sensitive Data) | `MGC.SEC.001` – `MGC.SEC.005` | Plan JSON | 5 |
| Storage (Object & Block) | `MGC.STORAGE.001` – `MGC.STORAGE.010` | Plan JSON | 10 |
| Virtual Machine | `MGC.VM.001` – `MGC.VM.005` | Plan JSON | 5 |

### Layer 2 (HCL Static Analysis) Enforcement & Secret Scanning

Layer 2 policies (`policy/rego/hcl/`) follow a severity-aligned enforcement model in Conftest:

| Severity | Conftest Rule | Policies | CI Behavior |
| --- | --- | --- | --- |
| `CRITICAL` | `deny` | `MGC.SEC.007` | Always blocking |
| `MEDIUM` | `deny` | `MGC.VAR.001` | Always blocking |
| `LOW` | `warn` | `MGC.SEC.006`, `MGC.VAR.002`, `MGC.VAR.003` (and `MGC.SEC.007` identifier advisories) | Advisory by default; blocking with `--fail-on-warn` |

> **Complementary Secret Scanning:** `MGC.SEC.007` provides fast static HCL guardrails (recursive inspection of `locals` and sensitive `provider "mgc"` attributes), but regex/key-based checks cannot replace full entropy and git-history secret detection. Run dedicated secret scanners such as **Gitleaks** or **TruffleHog** alongside Conftest in CI/CD.

## Local Validation with Makefile

```bash
# Install OPA and Conftest into ~/.local/bin (no sudo required)
make tools-install

# Run syntax check, formatting check, and offline OPA unit tests
make validate-rego

# Generate real Terraform plans and validate direct provider examples
make validate-examples

# Generate real Terraform plans and validate terraform-magalu-cloud org module examples
make validate-modules-examples

# Validate static HCL2 examples (Layer 2 — MGC.VAR.* and MGC.SEC.006-007)
make validate-hcl

# Validate any Terraform plan JSON against all policies
make validate-plan PLAN=path/to/tfplan.json
```

## Policy Documentation

All policies are fully documented with descriptions, severity ratings, and categories. For a user-friendly view, please visit our **[Security Hub documentation website](https://terraform-magalu-cloud.github.io/magalu-cloud-security-pratices/)**.

## Governance and Community

This project is built for the community and welcomes collaboration. To ensure a healthy and secure development environment, we adhere to the following guidelines:

- **Contributing:** If you want to add or improve a policy, please read our **[Contributing Guide](./CONTRIBUTING.md)**. It contains all the information you need to set up your environment and submit a pull request.
- **Code of Conduct:** All participants are expected to uphold our **[Code of Conduct](./CODE_OF_CONDUCT.md)** to foster a welcoming and inclusive community.
- **Security Policy:** To report a potential security vulnerability in this project, please follow the instructions in our **[Security Policy](./SECURITY.md)**.

## License

This project is licensed under the Apache License 2.0 - see the **[LICENSE](./LICENSE)** file for details.
