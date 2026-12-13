# Exemplos Terraform para Validação das Políticas Rego

Este diretório contém projetos Terraform reais (`MagaluCloud/mgc >= 0.56.0`) em dois formatos:

### 1. Recursos diretos do provider
- [`compliant/`](./compliant/): infraestrutura segura em conformidade (**0 violações esperadas**).
- [`non-compliant/`](./non-compliant/): infraestrutura propositalmente insegura (**violações esperadas**).

### 2. Módulos públicos da organização [`terraform-magalu-cloud`](https://github.com/terraform-magalu-cloud)
Consomem diretamente via GitHub os módulos `terraform-mgc-virtual-vpc`, `terraform-mgc-security-group`, `terraform-mgc-object-storage`, `terraform-mgc-container-registry` e `terraform-mgc-dbaas`:
- [`modules-compliant/`](./modules-compliant/): módulos configurados em conformidade (**0 violações esperadas**).
- [`modules-non-compliant/`](./modules-non-compliant/): módulos configurados fora de conformidade (**violações detectadas dentro de `module.<nome>.*`**).

## Como gerar o `terraform plan` e validar via Makefile

Na raiz do repositório (requer `terraform`, `opa` e `conftest` — rode `make tools-install` se precisar instalar OPA/Conftest):

```bash
# Recursos diretos (compliant + non-compliant)
make validate-examples

# Módulos públicos da org terraform-magalu-cloud (compliant + non-compliant)
make validate-modules-examples

# Ou rodar um cenário individualmente:
make test-example-compliant
make test-example-non-compliant
make test-modules-compliant
make test-modules-non-compliant

# Limpar artefatos gerados (.terraform, tfplan.binary, tfplan.json):
make examples-clean
```

> Os arquivos `variables.tf` já possuem valores mock padrão em formato UUID para facilitar o `terraform plan`. Caso queira usar credenciais reais da Magalu Cloud, exporte `TF_VAR_api_key`, `TF_VAR_key_pair_id` e `TF_VAR_key_pair_secret`.
