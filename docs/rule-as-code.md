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

## 6. Ciclo de Vida com o Provider `MagaluCloud/terraform-provider-mgc` e Módulos da Organização

### 6.1 Monitoramento do Provider (`watch-mgc-provider.yaml`)
O workflow [.github/workflows/watch-mgc-provider.yaml](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/github/workflows/watch-mgc-provider.yaml) executa duas vezes por semana — quartas e sextas-feiras às 23:50 UTC-3 (quintas e sábados às 02:50 UTC, `cron: '50 2 * * 4,6'`) — e sob demanda (`workflow_dispatch`):
1. Detecta novas releases estáveis SemVer em `MagaluCloud/terraform-provider-mgc` e confirma disponibilidade no Terraform Registry.
2. Executa pré-validação automática (`make validate-examples` e `make validate-modules-examples`) contra a nova versão.
3. Abre uma Issue idempotente (`provider-update`, `validation`) com o resultado do pré-check e o checklist técnico.

Ao tratar uma Issue de `provider-update`:
- Revisar release notes do provider buscando novos recursos, novos atributos `write-only` / `Optional+Computed` e atributos depreciados.
- Rodar `make validate-examples`, `make validate-modules-examples` e `make test`.
- Atualizar `examples/*/versions.tf`, policies afetadas, testes e documentação.

### 6.2 Alinhamento com os Padrões dos Módulos `terraform-magalu-cloud`
Em consonância com [terraform-magalu-cloud/how-can-help](https://github.com/terraform-magalu-cloud/how-can-help), [Terraform Best Practices](https://www.terraform-best-practices.com/) e [Conventional Commits v1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

- **Ferramentas do ecossistema da organização:** além de `opa` e `conftest`, contribuintes que mantêm exemplos e módulos devem utilizar `terraform`, `pre-commit`, `tflint` e `terraform-docs`.
- **Variável `create` (`count = var.create ? 1 : 0`) e `count`/`for_each`:** módulos da organização utilizam `create` e indexação dinâmica (`[0]`, `["key"]`). Todas as policies da Camada 1 devem tolerar `count = 0` (`resource_changes` vazio mesmo com recurso declarado em `input.configuration`) e normalizar índices `\[[^\]]+\]` sem causar falsos positivos a terceiros.
- **Ciclo de vida completo (`create`, `update`, `delete`) e compatibilidade de inputs:** policies devem ignorar operações puras de destruição (`actions != ["delete"]`), não introduzir breaking changes silenciosas em regras existentes e validar todos os exemplos reais (`examples/compliant`, `examples/modules-compliant`, `examples/modules-non-compliant`).
- **Validação de variáveis críticas (`validation {}`):** prática encorajada nos módulos da organização e garantida estruturalmente pela `MGC.VAR.001`.
- **Compatibilidade com `type = any` nos módulos da organização:** módulos `terraform-magalu-cloud` frequentemente preferem `type = any` em vez de `object(...)` rígido para flexibilidade de entradas. Portanto, a `MGC.VAR.002` **deve sempre aceitar `any` como tipo válido** (emitindo no máximo `warn` consultivo não-bloqueante, nunca `deny`).
- **Exemplos sempre funcionais:** toda alteração deve preservar exemplos Terraform executáveis e validados pelo CI.

---

## 7. Documentação, Padrão de Commits e Releases

### 7.1 Padrão de Commits por Tipo de Mudança e Tipo de Arquivo (Conventional Commits v1.0.0)
O repositório utiliza **Conventional Commits** (`<tipo>(<escopo opcional>): <descrição>`) para validação de PRs ([pr-validate.yaml](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/github/workflows/pr-validate.yaml)) e automação de releases via `semantic-release` ([.releaserc.json](https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices/blob/main/releaserc.json)).

**Regra de título de Pull Request (`pr-validate.yaml`):**
- Tipos permitidos no título do PR: `feat`, `fix`, `docs`, `ci`, `chore`, `refactor`, `test`.
- A descrição (`subject`) no **título do PR** deve iniciar com **letra maiúscula** (`^[A-Z].+$`), ex.: `feat(hcl): Add recursive secret inspection to MGC.SEC.007`.

**Matriz de Commit por Tipo de Mudança × Tipo de Arquivo:**

| Tipo | Quando usar | Escopos sugeridos | Arquivos típicos | Impacto no SemVer (`semantic-release`) |
| --- | --- | --- | --- | --- |
| `feat` | Nova policy Rego, novo domínio, novo workflow funcional ou nova capacidade no `Makefile`/runner | `hcl`, `storage`, `network`, `database`, `k8s`, `vm`, `lb`, `cr`, `security`, `ci` | `policy/rego/**/*.rego`, `.github/workflows/*.yaml`, `Makefile`, `test/run_tests.sh` | **MINOR** (`0.x.0` → `0.x+1.0`) |
| `fix` | Correção de bug, bypass, falso positivo/negativo em policy, compatibilidade de parser/provider ou bug em script/CI | `hcl`, `storage`, `network`, `security`, `vm`, `k8s`, `compat`, `docs`, `ci` | `policy/rego/**/*.rego`, `scripts/*.py`, `.github/workflows/*.yaml`, `.releaserc.json` | **PATCH** (`0.x.y` → `0.x.y+1`) |
| `feat!` / `fix!` *(ou `BREAKING CHANGE:`)* | Quebra de contrato (ex.: mudança de enforcement bloqueante, remoção/renomeação de regra, exigência mínima incompatível de Conftest/OPA) | qualquer escopo acima | `policy/rego/**/*.rego`, `Makefile` | **MAJOR** (`1.0.0` → `2.0.0`) |
| `refactor` | Reestruturação interna sem mudar comportamento observável (ex.: extração de `hcl_helpers.rego`, descoberta dinâmica de policies) | `hcl`, `mgc`, `ci` | `policy/rego/hcl/*_helpers.rego`, `policy/rego/**/*.rego`, `Makefile`, `test/run_tests.sh` | Nenhum (não dispara release) |
| `test` | Adição ou ampliação de testes unitários OPA, fixtures HCL2/Terraform ou elevação de gate de cobertura | `hcl`, `mgc`, `cases`, `ci` | `policy/rego/**/*_test.rego`, `test/cases/**/*.tf`, `examples/**/*.tf` | Nenhum |
| `docs` | Regeneração de `docs/policies/*.md`, atualizações de `README.md`, `CHANGELOG.md`, `SECURITY.md`, `CODEOWNERS`, `rule-as-code.md`, `mkdocs.yml` | `hcl`, `docs`, `governance`, `changelog` | `docs/**/*.md`, `*.md`, `CODEOWNERS`, `mkdocs.yml` | Nenhum |
| `ci` | Ajustes exclusivos em pipelines GitHub Actions, pinagem de SHAs, Dependabot ou workflows de automação | `ci`, `workflows` | `.github/workflows/*.y*ml`, `.github/dependabot.yml` | Nenhum |
| `chore` | Manutenção de tooling, pre-commit, `.gitleaks.toml`, `.gitignore`, atualização de `CONFTEST_VERSION`/`OPA_VERSION` ou `requirements-docs.txt` | `tooling`, `deps`, `ci`, `release` | `Makefile`, `.pre-commit-config.yaml`, `.gitleaks.toml`, `.gitignore`, `requirements-docs.txt` | Nenhum |

**Boas práticas de granularidade de commits:**
- Fazer **commits atômicos por responsabilidade** (separar upgrade de tooling, refatoração de helpers, correções por policy/domínio, ampliação de testes e regeneração de docs).
- **Nunca** misturar upgrade de versão de ferramenta (`Conftest`/`OPA`/`Terraform`) com mudanças funcionais de regras no mesmo commit.
- Cada commit deve deixar o repositório compilável e com `make validate-rego` / `make validate-hcl` verdes sempre que possível.

### 7.2 Docs-as-Code, Versionamento e Releases
- **Docs-as-Code:** sempre que alterar `__rego_metadata__` em qualquer `.rego`, executar:
  ```bash
  python3 scripts/generate_docs.py
  make docs-build
  ```
  O CI rejeitará qualquer PR onde `docs/` esteja dessincronizado (`git diff --exit-code docs/`) ou onde `mkdocs build --strict` falhe.
- **Releases automatizadas (`semantic-release`):** manter `.releaserc.json` com guarda de CI ativa (nunca definir `"ci": false`).
- **Manutenção de Governança:** manter `SECURITY.md` (versões suportadas), `CODEOWNERS`, `README.md`, `rule-as-code.md` e `CHANGELOG.md` sincronizados a cada release minor/major.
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
