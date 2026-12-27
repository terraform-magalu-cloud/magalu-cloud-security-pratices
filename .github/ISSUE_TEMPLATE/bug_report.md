---
name: 🐛 Bug report
about: Report a false positive, false negative, or bug in a security policy
title: "[BUG] "
labels: ["bug"]
---

### Affected Policy ID (if applicable)
e.g., `MGC.NET.001`, `MGC.STORAGE.006`, or `N/A`

### Description
A clear and concise description of the bug (false positive, false negative, or tooling error).

### Steps to Reproduce
1. Terraform snippet or `tfplan.json` excerpt
2. Command executed (`conftest test ...` or `opa test ...`)
3. Observed output

### Expected Behavior
Describe what you expected to happen.

### Actual Behavior
Describe what actually happened.

### Environment
- OPA / Conftest version: `x.x.x`
- Terraform version: `x.x.x`
- `MagaluCloud/mgc` provider version: `x.x.x`
- Policy repo version / tag: `v0.2.0`

### Additional context
Add any other context, logs, or screenshots about the issue.
