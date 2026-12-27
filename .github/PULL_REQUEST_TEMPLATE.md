## Description

Please include a summary of the change and the related issue (if applicable).

Fixes # (issue)

---

## Type of change

- [ ] Bug fix
- [ ] New policy / feature
- [ ] Documentation update
- [ ] CI / tooling improvement
- [ ] Breaking change

---

## How Has This Been Tested?

- [ ] `make validate-rego` (`opa check`, `opa fmt --fail`, `opa test`)
- [ ] `make validate-examples` / `make validate-modules-examples`
- [ ] `make docs-build`
- [ ] `make pre-commit`

---

## Checklist

- [ ] PR title follows Conventional Commits (`feat: ...`, `fix: ...`, etc.) with capitalized subject
- [ ] New or updated policies include unit tests (`*_test.rego`)
- [ ] Documentation regenerated with `make docs-gen`
- [ ] No temporary `.terraform/`, `tfplan.*`, or `site/` artifacts committed
