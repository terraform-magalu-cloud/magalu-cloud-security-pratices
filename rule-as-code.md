# Rule-as-Code — Diretrizes de Engenharia e Manutenção

Este documento define os padrões obrigatórios de engenharia, segurança, testes, CI/CD e governança para manter a alta maturidade do repositório **Magalu Cloud Security Practices** (`terraform-magalu-cloud/magalu-cloud-security-pratices`).

Toda nova policy, correção, atualização de tooling ou revisão de Pull Request deve seguir estas diretrizes.

---

## 1. Arquitetura em Duas Camadas (Defesa em Profundidade)

O projeto opera em **duas camadas complementares** de validação Policy-as-Code escritas em **OPA / Rego v1**:

| Camada | Diretório | Entrada (`input`) | Motor / Flag | Objetivo |
| --- | --- | --- | --- | --- |
| **Camada 1 — Plan Analysis** | `policy/rego/mgc/<dominio>/` | `tfplan.json` (`terraform show -json`) | `conftest test --policy policy/rego/mgc/` | Validar recursos resolvidos (raiz e `module.*`), configurações de rede, banco, storage, K8s, LB, CR, VM e dados sensíveis. |
| **Camada 2 — Static HCL2** | `policy/rego/hcl/` | `*.tf` (AST via `hcl2json`) | `conftest test --parser hcl2 --policy policy/rego/hcl/` | Feedback instantâneo sem `terraform plan`: segredos hardcoded recursivos, `ephemeral`/`sensitive`, `validation {}`, `type` e `description`. |

**Princípio fundamental:** Nunca invente contratos de entrada. Sempre valide o formato real gerado por `terraform show -json` (Camada 1) ou `conftest parse --parser hcl2` (Camada 2) na versão oficial do tooling do projeto.

---

## 2. Padrões Obrigatórios de Autoria de Policies Rego

### 2.1 Estrutura Base e Metadados
Toda policy deve:
1. Declarar `package main` e `import rego.v1` (manter `import rego.v1` mesmo em OPA v1 nativo para preservar compatibilidade com consumidores em Conftest `v0.49–0.56`).
2. Compilar sem erros nem avisos em `opa check --strict` e estar formatada com `opa fmt`.
3. Declarar `__rego_metadata__` completo e válido (validado automaticamente por `metadata_test.rego` e `hcl_test.rego` e consumido por `scripts/generate_docs.py`):
   ```rego
   __rego_metadata__ contains {
   	"id": "MGC.<DOMINIO>.<NNN>",
   	"title": "Título curto e imperativo",
   	"description": "Descrição técnica clara, incluindo escopo e eventuais limitações.",
   	"severity": "CRITICAL|HIGH|MEDIUM|LOW",
   	"category": "<Categoria Oficial>",
   }
   ```
4. **Nunca alterar IDs existentes** (`MGC.*`) nem remover metadados.
5. Prefixar helpers locais com o identificador da regra (ex.: `sec007_*`, `storage006_*`, `vm001_*`) para evitar colisão no `package main`, ou colocar helpers reutilizáveis em módulos `*_helpers.rego` **sem** `__rego_metadata__`.
6. Padronizar todas as mensagens de diagnóstico como:
   ```text
   [MGC.<DOMINIO>.<NNN>][<SEVERITY>] <Mensagem clara com endereço/caminho do recurso ou bloco>
   ```

### 2.2 Regras Defensivas — Camada 1 (`policy/rego/mgc/`)
- **Ignorar destruições:** sempre filtrar `resource_change.change.actions != ["delete"]` e validar `is_object(config)` em `resource_change.change.after`.
- **Atributos `Optional+Computed` (`after_unknown`):** quando o valor planejado vier desconhecido (`after_unknown.<attr> == true`), inspecionar `input.configuration` para diferenciar atributo omitido de atributo preenchido por referência dinâmica.
- **Atributos `write-only`:** ao fazer fallback em `input.configuration`:
  - Reconstruir o endereço completo do módulo a partir do `path` de `walk(input.configuration, [path, resource])` (`module_calls.<nome>` → `module.<nome>.<resource.address>`).
  - Comparar por **igualdade exata** após remover índices `[...]` (`regex.replace(rc.address, \`\[[^\]]+\]\`, "") == full_addr`) — **nunca usar `endswith()`**, que causa falsos positivos entre módulos com o mesmo nome local de recurso.
  - Só disparar o fallback quando o atributo estiver ausente/`null` em `rc.change.after`, evitando alertas duplicados, e reportar sempre `rc.address`.
- **Normalização defensiva:**
  - Comparar strings de protocolo/direção/efeito de forma case-insensitive (`is_string(x); lower(x) == "..."`).
  - Aceitar tanto objeto único quanto array em estruturas polimórficas (ex.: `Statement` em bucket policies JSON, `cors` em buckets, `Principal` como `"*"`, `["*"]` ou `{"AWS": ...}`).
  - Em inspeção de Base64 (`user_data`), remover espaços e quebras de linha (`regex.replace(raw, \`\s+\`, "")`) antes de `base64.is_valid` / `base64.decode`.

### 2.3 Regras Defensivas — Camada 2 (`policy/rego/hcl/`)
- **Reuso obrigatório de `policy/rego/hcl/hcl_helpers.rego`:** utilizar `hcl_blocks_of`, `hcl_is_pure_expression`, `hcl_contains_interpolation`, `hcl_is_hardcoded_literal`, `hcl_is_credential_key`, `hcl_format_path` e `hcl_format_msg`.
- **Compatibilidade com Conftest `v0.71.1+`:** o parser `hcl2` da `v0.71.1` serializa **todos** os blocos HCL como arrays de objetos (`[ { ... } ]`). Sempre normalizar blocos (`variable`, `output`, `locals`, `provider`, `validation`, `terraform`, `resource`) com `hcl_blocks_of(...)` para suportar tanto objeto único quanto array.
- **Estruturas aninhadas:** usar `walk(blk, [path, val])` e preservar o caminho legível (`hcl_format_path(path)`).
- **Zero vazamento de segredos:** **nunca** interpolar o valor literal de credenciais/tokens nas mensagens de violação (`deny` ou `warn`).
- **Precisão sem falsos positivos artificiais:**
  - Usar regex com **delimitadores de token** (`(^|[_-])...([_-]|$)`) e allowlists centralizadas de prefixos booleanos/ações (`enable_`, `fetch_`, etc.) e sufixos não-sensíveis (`_name`, `_id`, `_arn`, `_ttl`, `_length`, `_key_id`).
  - Diferenciar expressões Terraform puras (`${var.*}`, `${data.*}`, `${ephemeral.*}`) e interpolações mistas (`"Bearer ${var.token}"`) de literais hardcoded.
  - Separar conceitualmente **identificadores** (`AKIA*`, `key_pair_id`, `key_id`) de **segredos efetivos**, e **`sensitive = true`** (exposição em CLI/logs) de **`ephemeral = true`** (não persistência em state/plan, Terraform `>= 1.10`).
- **Limites da análise estática:** não implementar parser Terraform próprio nem avaliações semânticas subjetivas (ex.: qualidade textual de `description` ou eficácia lógica de `condition = true`). Documentar explicitamente as limitações da análise estática por arquivo isolado (sem `--combine`) e o papel complementar de secret scanners dedicados (`gitleaks`, `trufflehog`).

---

## 3. Governança de Severidade e Enforcement

| Severidade | Camada 1 (`policy/rego/mgc/`) | Camada 2 (`policy/rego/hcl/`) | Comportamento no CI |
| --- | --- | --- | --- |
| `CRITICAL` | `deny` | `deny` | Sempre bloqueante |
| `HIGH` | `deny` | `deny` | Sempre bloqueante |
| `MEDIUM` | `deny` | `deny` | Sempre bloqueante |
| `LOW` | `deny` *(contrato atual)* | `warn` *(opt-in `--fail-on-warn`)* | Camada 2 emite alerta sem bloquear, salvo com `--fail-on-warn` |

**Regra de estabilidade:** Antes de alterar uma regra de `deny` para `warn` (ou vice-versa), avaliar impacto nos consumidores, nos runners (`Makefile` e `test/run_tests.sh`), nos exemplos e no versionamento SemVer.

---

## 4. Padrões de Testes e Gate de Cobertura (`>= 90%`)

Nenhuma policy é considerada pronta apenas por compilar. Todo PR que adicione ou altere policies deve incluir:

1. **Testes unitários OPA (`*_test.rego`):**
   - Cenários positivos e negativos cobrindo todos os branches (incluindo bordas como `null`, strings vazias/espaços, blocos múltiplos/arrays, `after_unknown`, `write-only` e casos de allowlist/falso positivo).
   - Gate obrigatório de cobertura: **`--threshold 90`** em `policy/rego/mgc/` e `policy/rego/hcl/`.
   - Atualização da contagem esperada em `policy/rego/mgc/metadata_test.rego` ou `policy/rego/hcl/hcl_test.rego` sempre que uma nova policy for adicionada.
2. **Cenários de integração (`test/cases/<POLICY_ID>/{fail,pass}/main.tf`):**
   - Toda policy (Camada 1 e Camada 2) deve possuir `fail/main.tf` e `pass/main.tf` reais.
   - Na Camada 2, `Makefile` (`validate-hcl`) e `test/run_tests.sh` descobrem novas policies automaticamente a partir de `__rego_metadata__` — lembre-se também de cobrir a nova policy em `examples/hcl-compliant/main.tf` e `examples/hcl-non-compliant/main.tf`.
   - Na Camada 1, registrar o mapeamento em `POLICY_MAP` no `test/run_tests.sh` e nos exemplos `examples/compliant` / `examples/non-compliant`.
3. **Validação dupla de motor (OPA CLI + Conftest):**
   ```bash
   make validate-rego
   make validate-hcl
   conftest verify --policy policy/rego/mgc/
   conftest verify --policy policy/rego/hcl/
   ```
   E, quando houver alterações na Camada 1 ou no provider:
   ```bash
   make validate-examples
   make validate-modules-examples
   ```

---

## 5. Segurança da Cadeia de Suprimentos (Supply Chain) e CI/CD

### 5.1 Workflows GitHub Actions (`.github/workflows/`)
- **Pinagem imutável obrigatória:** **100%** das GitHub Actions devem ser fixadas por **commit SHA completo de 40 caracteres** acompanhado de comentário da tag semântica (`# vX.Y.Z`).
  - Sempre resolver SHAs diretamente via `git ls-remote` (preferindo o commit dereferenciado `^{}` em tags anotadas) — **nunca copiar SHAs sem verificação**.
  - Atualizações periódicas são gerenciadas por `.github/dependabot.yml` (`github-actions` e `pip`).
- **Princípio do menor privilégio:** todo workflow deve declarar `permissions:` explícito no menor escopo possível (ex.: `contents: read`; em `pull_request_target`, nunca conceder escrita nem expor PATs elevados).
- **Zero Command Injection:** nunca interpolar `${{ github.event.* }}` diretamente dentro de blocos `run:` shell; passar valores via `env:` e processá-los com segurança em Python/shell com quoting adequado.
- **Paridade Local × CI:** manter o CI chamando os targets oficiais do `Makefile` (`make validate-rego`, `make validate-hcl`, `make validate-examples`, `make validate-modules-examples`).

### 5.2 Binários e Dependências (`Makefile` e Python)
- **Verificação SHA-256 antes da extração/instalação:** ao atualizar `OPA_VERSION` ou `CONFTEST_VERSION` em `Makefile`, atualizar obrigatoriamente `OPA_SHA256` ou `CONFTEST_TAR_SHA256` (validando o `.tar.gz` **antes** de executar `tar -xzf`).
- **Precedência de `PATH`:** preservar `export PATH := $(LOCAL_BIN):$(PATH)` no `Makefile` para evitar uso silencioso de binários antigos instalados globalmente.
- **Dependências de documentação pinadas:** atualizar versões de MkDocs exclusivamente via `requirements-docs.txt` (usado por `Makefile`, `ci.yml` e `test.yaml`).

### 5.3 Pre-commit e Secret Scanning
- Manter `.pre-commit-config.yaml` ativo (`gitleaks`, `ruff`, `shellcheck`, `check-yaml`, `check-json`, `end-of-file-fixer`, `trailing-whitespace`).
- Exceções no `.gitleaks.toml` devem ser **estritamente limitadas** a caminhos de fixtures sintéticas de testes de segurança (`test/cases/MGC.SEC.*/fail/*`, `examples/*non-compliant/*`, `hcl_test.rego`, `security_test.rego`). Nunca adicionar allowlists globais ou regras que ocultem segredos reais.

### 5.4 Protocolo de Upgrade de Tooling (Conftest / OPA / Terraform)
Qualquer upgrade de versão de **Conftest**, **OPA** ou **Terraform** deve seguir o processo em **2 fases isoladas**:
1. **Fase de Tooling (PR/commit isolado):** atualizar versão e SHA, executar `conftest parse --parser hcl2` empiricamente sobre exemplos e casos complexos para confirmar se houve mudança de serialização, e validar **todas as 65 policies atuais** sem alterar lógica de negócio.
2. **Fase Funcional:** somente após CI 100% verde na nova versão, implementar novas regras ou refatorações.

---

## 6. Ciclo de Vida com o Provider `MagaluCloud/terraform-provider-mgc`

O workflow [.github/workflows/watch-mgc-provider.yaml](.github/workflows/watch-mgc-provider.yaml) executa semanalmente (sextas-feiras às 12:00 UTC) e sob demanda (`workflow_dispatch`):
1. Detecta novas releases estáveis SemVer em `MagaluCloud/terraform-provider-mgc` e confirma disponibilidade no Terraform Registry.
2. Executa pré-validação automática (`make validate-examples` e `make validate-modules-examples`) contra a nova versão.
3. Abre uma Issue idempotente (`provider-update`, `validation`) com o resultado do pré-check e o checklist técnico.

Ao tratar uma Issue de `provider-update`:
- Revisar release notes do provider buscando novos recursos, novos atributos `write-only` / `Optional+Computed` e atributos depreciados.
- Rodar `make validate-examples`, `make validate-modules-examples` e `make test`.
- Atualizar `examples/*/versions.tf`, policies afetadas, testes e documentação.

---

## 7. Documentação, Versionamento e Releases

- **Docs-as-Code:** sempre que alterar `__rego_metadata__` em qualquer `.rego`, executar:
  ```bash
  python3 scripts/generate_docs.py
  make docs-build
  ```
  O CI rejeitará qualquer PR onde `docs/` esteja dessincronizado (`git diff --exit-code docs/`) ou onde `mkdocs build --strict` falhe.
- **Conventional Commits:** obrigatório em commits e títulos de PR (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `ci:`, `chore:`, `build:`), validado por `pr-validate.yaml` e consumido pelo `semantic-release` (`.releaserc.json` com guarda de CI ativa — nunca definir `"ci": false`).
- **Manutenção de Governança:** manter `SECURITY.md` (versões suportadas), `CODEOWNERS`, `README.md` e `CHANGELOG.md` sincronizados a cada release minor/major.
- **Critérios para promoção à `v1.0.0`:**
  1. Ciclo de validação real da `v0.5.0` em repositórios Terraform de produção;
  2. Decisão definitiva e documentada sobre o contrato `LOW` (`deny` vs. `warn`) entre Camada 1 e Camada 2;
  3. Validação em produção dos workflows endurecidos (`test.yaml`, `pre-commit.yaml` com `gitleaks`, `watch-mgc-provider.yaml`).

---

## 8. Checklist Rápido de Pull Request (Definition of Done)

- [ ] `opa check --strict policy/rego/mgc/` e `opa check --strict policy/rego/hcl/` sem erros/avisos.
- [ ] `opa fmt --fail --diff policy/rego/mgc/ policy/rego/hcl/` sem diffs.
- [ ] `make validate-rego` aprovado (cobertura `>= 90%` em ambas as camadas).
- [ ] `make validate-hcl` e `conftest verify` aprovados na versão oficial do Conftest.
- [ ] Cenários `test/cases/<ID>/{pass,fail}/main.tf` criados/atualizados para toda policy alterada.
- [ ] Nenhuma mensagem de policy expõe valores secretos literais.
- [ ] `python3 scripts/generate_docs.py`, `git diff --exit-code docs/` e `make docs-build` (`--strict`) aprovados.
- [ ] Qualquer GitHub Action nova/atualizada pinada por commit SHA-40 (verificado via `git ls-remote`) com `permissions:` mínimos.
- [ ] `pre-commit run --all-files` (`gitleaks`, `ruff`, `shellcheck`) aprovado.
- [ ] Título do PR e commits aderentes a Conventional Commits.
