# Parte II — Pipeline CI/CD DevSecOps em Jenkins (`linkding v1.46.2`)

**Unidade Curricular:** Segurança de Software e Aplicacional (SSA) — 2026/2027 (1.º Semestre)  
**Curso:** Licenciatura em Tecnologias Digitais e Segurança da Informação (LTDSI) — ISCTE-Sintra  
**Aplicação de Referência:** [`linkding v1.46.2`](https://github.com/sissbruecker/linkding/tree/v1.46.2) (commit `f279015767b734c8f9a17c402adaa68bcd9f8d90`)  
**Change Request Analisado (Parte I):** CR-05 — *Importação de Bookmarks a partir de URL* *(não implementado em código, conforme enunciado)*

---

## 1. Visão Geral e Arquitetura da Solução

Esta solução implementa um pipeline CI/CD **DevSecOps** reproduzível baseado em **Jenkins**, aplicando os princípios de **Shift Left Security** (deteção precoce de segredos, vulnerabilidades de código, dependências e configurações antes do build) e **Continuous Security** (verificação contínua de artefactos Docker e bloqueio automatizado através de **Security Gates**).

### Arquitetura de Execução
- **Jenkins Controller + Toolchain Integrada (`jenkins/Dockerfile`):** imagem multi-arquitetura (`amd64` e `arm64`) baseada em `jenkins/jenkins:lts-jdk21`, com plugins pré-instalados (`jenkins/plugins.txt`), Python 3.13 + `uv`, Docker CLI e todas as ferramentas de segurança CLI (**Gitleaks**, **Bandit**, **Semgrep**, **Trivy** e **Hadolint**) instaladas internamente — eliminando problemas de *bind-mount* em Docker-out-of-Docker entre macOS, Linux e Windows.
- **Execução como utilizador não-root no container e compromisso do Docker socket (`jenkins/entrypoint.sh`):** ajusta dinamicamente o grupo do socket `/var/run/docker.sock` e executa o processo Jenkins sob o utilizador `jenkins` via `gosu`, reduzindo a exposição interna no container (com montagens seletivas em modo `read-only`, sem expor `.env`). Nota arquitetural: montar `/var/run/docker.sock` confere privilégios equivalentes a `root` no host Docker; esta opção foi adotada pela portabilidade local em ambiente académico, sendo que em produção deve ser substituída por *Docker-in-Docker* isolado, *Kaniko*/*BuildKit rootless* ou agentes efémeros dedicados.
- **Zero Configuração Manual (`jenkins/casc.yaml`):** utiliza *Jenkins Configuration as Code (JCasC)* e *Job DSL* para desativar o setup wizard, criar o utilizador administrador e provisionar automaticamente o pipeline **`linkding-devsecops`**.

```mermaid
flowchart LR
    S1["1. Checkout\nlinkding v1.46.2"] --> S2["2. Setup & Testes\nuv + pytest (1358)"]
    S2 --> S3["3. Análise Estática (Paralelo)\nGitleaks | Bandit | Semgrep\nTrivy FS+SBOM | Hadolint+Config"]
    S3 --> S4["4. Build Artefacto\nDocker linkding:v1.46.2-ci"]
    S4 --> S5["5. Container Scan\nTrivy Image"]
    S5 --> S6["6. Security Gates\nevaluate_gates.py\nPASS / UNSTABLE / FAIL"]
    S6 --> S7["7. Artefactos Jenkins\nJUnit + JSON + SBOM\n+ Security Summary HTML"]
```

---

## 2. Pré-requisitos, Instalação e Execução

### Pré-requisitos
- **Docker** e **Docker Compose v2** (Docker Desktop em macOS/Windows, ou Docker Engine + Compose plugin em Linux).
- Ligação à Internet (para clonar `linkding v1.46.2`, construir as imagens e transferir a base de vulnerabilidades do Trivy).
- Porta **`8080`** disponível no host (configurável em `.env` a partir de `.env.example`).

### Passos para Arrancar a Solução

1. **Clonar o repositório e aceder à pasta da Parte II:**
   ```bash
   git clone https://github.com/NelsonDelgado/ssa-projeto-linkding.git
   cd ssa-projeto-linkding/parte2-devsecops
   ```

2. **(Opcional) Personalizar porta ou credenciais:**
   ```bash
   cp .env.example .env
   ```

3. **Construir e iniciar o Jenkins:**
   ```bash
   docker compose up -d --build
   ```
   *(A primeira construção demora cerca de 2 a 4 minutos. Pode acompanhar o arranque com `docker logs -f ssa-jenkins-devsecops` até aparecer `Jenkins is fully up and running`.)*

4. **Aceder ao Jenkins no browser:**
   - **URL:** `http://localhost:8080` *(ou a porta definida em `JENKINS_PORT` no ficheiro `.env`)*
   - **Utilizador:** `admin`
   - **Password:** `admin123` *(ou o valor definido em `.env`; credencial apenas para ambiente local de avaliação)*

5. **Executar o Pipeline e Testar os Security Gates:**
   - Na página inicial, clique no job pré-criado **`linkding v1.46.2 — DevSecOps Pipeline`** (`linkding-devsecops`).
   - Clique em **Build with Parameters** no menu lateral esquerdo:
     - `LINKDING_REF`: `v1.46.2` *(aceita tag, branch ou commit SHA oficial)*.
     - `GATE_MODE`:
       - **`strict`** → aplica a política de segurança sem exceções (**bloqueia o pipeline em `FAILURE`** perante segredos, SAST `ERROR`/`HIGH` ou CVEs `CRITICAL`).
       - **`risk-acceptance`** → aplica o registo formal de aceitação de risco e falsos positivos (`security-gates/risk-acceptance.json`), resultando em **`UNSTABLE`** (sinaliza situação que requer revisão de alertas `HIGH`/`WARNING` remanescentes).
     - `RUN_UNIT_TESTS`: `true` *(corre os 1.358 testes unitários do `linkding` com publicação JUnit)*.
     - `RUN_DOCKER_BUILD_AND_SCAN`: `true` *(constrói a imagem Docker e corre o Trivy Image Scan)*.
   - Clique em **Build**.

6. **Consultar os Relatórios no Jenkins:**
   - Dentro de cada execução concluída, consulte:
     - **Security Summary Report** (menu lateral esquerdo): dashboard HTML consolidado com estado de todos os Security Gates, exceções aplicadas e tabela de findings por severidade.
     - **Build Artifacts (`reports/`)**: todos os relatórios brutos (`gitleaks.json`, `bandit.json`, `semgrep.json`, `trivy-fs.json`, `sbom-cyclonedx.json`, `hadolint.json`, `trivy-config.json`, `trivy-image.json`, `junit-tests.xml`, `gate-decision.json`, `security-summary.html`).
     - **Test Result**: resultados dos 1.358 testes unitários (JUnit).

7. **Aplicar alterações locais ou parar e limpar o ambiente:**
   ```bash
   docker compose restart jenkins  # Recarrega alterações em Jenkinsfile ou casc.yaml
   docker compose up -d            # Recria o container para aplicar alterações ao .env ou docker-compose.yml
   docker compose down             # Para o container mantendo o histórico do Jenkins
   docker compose down -v          # Remove também o volume jenkins_home (reset completo)
   ```

---

## 3. Estrutura de Ficheiros

```text
parte2-devsecops/
├── docker-compose.yml                # Orquestração do Jenkins com acesso ao Docker socket e volumes
├── .env.example                      # Variáveis de ambiente (porta e credenciais)
├── Jenkinsfile                       # Definição declarativa do pipeline (6 stages + post-actions)
├── jenkins/
│   ├── Dockerfile                    # Imagem Jenkins + Python 3.13 + uv + Docker CLI + ferramentas DevSecOps
│   ├── plugins.txt                   # Plugins Jenkins instalados em build-time
│   ├── casc.yaml                     # Jenkins Configuration as Code + criação automática do job
│   └── entrypoint.sh                 # Ajuste seguro de permissões do Docker socket + gosu jenkins
├── configs/
│   ├── .gitleaks.toml                # Regras Gitleaks + regra customizada para Django SECRET_KEY
│   ├── bandit.yaml                   # Configuração Bandit (foco no código de produção)
│   ├── semgrep-rules.yaml            # 5 regras SAST customizadas ligadas à Parte I e ao CR-05
│   ├── hadolint.yaml                 # Configuração Hadolint (análise de Dockerfile)
│   └── trivy.yaml                    # Configuração Trivy (cache e severidades)
├── security-gates/
│   ├── policy.json                   # Critérios objetivos de FAIL / UNSTABLE / PASS por controlo
│   ├── risk-acceptance.json          # Registo formal de aceitação de risco com justificação e validade
│   └── evaluate_gates.py             # Motor Python dos Security Gates + gerador de HTML/JSON
└── README.md                         # Documentação completa da Parte II
```

---

## 4. Seleção e Fundamentação das Ferramentas (Ligação à Parte I)

Cada ferramenta foi escolhida em função da **stack real do `linkding v1.46.2`** (Python 3.13 / Django 6 / DRF / JS / Docker) e das **ameaças identificadas na Parte I**:

| Fase / Tipo | Ferramenta | Fundamentação Tecnológica | Ligação às Ameaças e Mitigações da Parte I (STRIDE) |
| :--- | :--- | :--- | :--- |
| **Testes CI** | `uv` + `pytest` (`junit`) | Executor oficial de testes do `linkding` (1.358 testes Django/API, com ambiente virtual isolado fora de `${APP_DIR}`). | Garante integridade funcional e base de regressão para controlos de acesso e futuras validações de **`T-CR-03`**, **`T-CR-04`** e **`T-CR-05`**. |
| **Secret Scanning** | **Gitleaks** (`configs/.gitleaks.toml`) | Deteta chaves privadas, tokens e `SECRET_KEY` hardcoded (regra customizada Django). | Mitiga **`T-ASIS-01`** (*Information Disclosure* — **`M-06`**): previne fuga de segredos e comprometimento de sessões. |
| **SAST (Python)** | **Bandit** (`configs/bandit.yaml`) | Analisador estático AST focado em padrões inseguros Python (`subprocess`, `B113` timeout em `requests`, hashes fracos). | Apoia **`T-ASIS-04`** (**`M-03`**, pedidos sem timeout) e identifica dívida técnica crítica (`B602` em `monolith.py`). |
| **SAST (Multi + Custom)** | **Semgrep** (`p/django`, `p/python` + `configs/semgrep-rules.yaml`) | Regras semânticas para Django/Python complementadas por **5 regras customizadas** ligadas diretamente ao Threat Register da Parte I. | Mapeamento direto: `vars(self).update` (**`T-ASIS-03`**, **`T-CR-05`**, **`M-07`**); `requests` sem `timeout` (**`T-ASIS-04`**, **`T-ASIS-08`**, **`T-CR-03`**, **`M-03`**); superfície SSRF (**`T-ASIS-04`**, **`T-CR-01`**, **`T-CR-02`**, **`M-01`**/**`M-02`**); `ALLOWED_HOSTS=['*']` (**`T-ASIS-07`**, **`M-09`**); Chromium `--no-sandbox` (**`T-ASIS-06`**, **`M-08`**). |
| **SCA & SBOM** | **Trivy fs** (`configs/trivy.yaml`) | Analisa `uv.lock` (Python) e `package-lock.json` (JS) e gera **SBOM CycloneDX**, com cache dedicada por stage. | Mitiga **`T-ASIS-05`** (*Tampering / EoP* — **`M-05`**): deteção contínua de CVEs em bibliotecas de terceiros (`PyJWT`, `certifi`). |
| **IaC / Dockerfile** | **Hadolint** + **Trivy config** | Hadolint valida `docker/default.Dockerfile`; Trivy config analisa `docker/` (`default.Dockerfile` e `alpine.Dockerfile`) e `docker-compose.yml`. | Mitiga **`T-ASIS-06`** (*Elevation of Privilege* — **`M-08`**): `DS002` (arranque sem `USER` não-root) e boas práticas de build (`DL3008`). |
| **Container Scan** | **Trivy image** | Inspeciona a imagem construída (`linkding:v1.46.2-ci`) quanto a CVEs de SO Debian 13 e pacotes Python. | Mitiga **`T-ASIS-05`** (**`M-05`**): garante *Continuous Security* sobre o artefacto final antes de publicação/deployment. |

---

## 5. Política de Security Gates

Os **Security Gates** são implementados em `security-gates/evaluate_gates.py`, guiados por `security-gates/policy.json` e `security-gates/risk-acceptance.json`, com três desfechos claros no Jenkins:

| Resultado | Código de Saída | Comportamento no Jenkins | Critérios (`policy.json`) |
| :--- | :---: | :--- | :--- |
| **`FAIL`** | `1` | **Bloqueia** o pipeline (`FAILURE` — vermelho) | Falha em testes unitários (`> 0`), qualquer segredo ativo no Gitleaks (`> 0`), Bandit `HIGH > 0`, Semgrep `CRITICAL`/`ERROR > 0`, Trivy FS/Image `CRITICAL > 0`, IaC `CRITICAL/error > 0`, **ou ausência/corrupção de relatório obrigatório (*fail-closed*)**. |
| **`UNSTABLE`** | `2` | **Sinaliza** revisão necessária (`UNSTABLE` — amarelo) | Zero critérios de `FAIL`, mas existem findings `MEDIUM`/`WARNING`/`HIGH` (conforme controlo), degradação para regras locais no Semgrep **ou** exceções ativas em `risk-acceptance.json` que exigem acompanhamento contínuo. |
| **`PASS`** | `0` | **Aprova** o pipeline (`SUCCESS` — verde) | Todos os controlos dentro dos limites definidos e sem exceções pendentes. |

### Governação da Aceitação de Risco (`risk-acceptance.json`)
- Só é aplicada quando o utilizador seleciona explicitamente `GATE_MODE=risk-acceptance`.
- Cada exceção exige `id`, `tool`, `rule_id`, `file_contains`, `type`, `justification`, `approved_by` e **`expires_on`** (data de validade).
- O motor aplica correspondência exata em `rule_id` (com suporte a sufixo qualificado no Semgrep) e restringe cada exceção ao ficheiro concreto afetado (por exemplo, `RA-007a` e `RA-007b` limitam-se a `favicon_loader.py` e `preview_image_loader.py`, garantindo que novos ficheiros em `bookmarks/services/` como o futuro `remote_importer.py` do CR-05 não ficam silenciosamente excecionados).
- Exceções expiradas são **automaticamente rejeitadas** e destacadas no relatório HTML e no console log, garantindo que riscos aceites temporariamente voltam a ser revistos.

---

## 6. Resultados Reais e Interpretação Crítica (`linkding v1.46.2`)

### Resumo Comparativo das Execuções Reais no Jenkins *(BD Trivy a 19/12/2026)*

| Controlo / Gate | Modo `strict` | Modo `risk-acceptance` |
| :--- | :--- | :--- |
| **Unit Tests (`pytest`)** | **PASS** — 1.358 executados, 0 falhas | **PASS** — 1.358 executados, 0 falhas |
| **Secret Scanning (`Gitleaks`)** | **FAIL** — 3 segredos ativos | **UNSTABLE** — 0 ativos (3 RA aplicadas) |
| **SAST Python (`Bandit`)** | **FAIL** — 3 HIGH, 9 MEDIUM, 6 LOW | **UNSTABLE** — 0 HIGH, 9 MEDIUM, 6 LOW (3 RA) |
| **SAST + CR-05 (`Semgrep`)** | **FAIL** — 4 CRIT/ERR, 16 WARNING, 0 INFO | **UNSTABLE** — 0 CRIT/ERR, 16 WARNING, 0 INFO (4 RA) |
| **SCA (`Trivy fs`)** | **FAIL** — 5 CRITICAL, 40 HIGH, 60 MED, 9 LOW | **UNSTABLE** — 0 CRITICAL, 40 HIGH, 60 MED, 9 LOW (5 RA) |
| **IaC (`Hadolint + Trivy config`)** | **UNSTABLE** — 0 CRIT/ERR, 16 HIGH/WARN, 9 MED/INFO, 2 LOW | **UNSTABLE** — 0 CRIT/ERR, 16 HIGH/WARN, 9 MED/INFO, 2 LOW |
| **Container (`Trivy image`)** | **FAIL** — 7 CRITICAL, 191 HIGH, 709 MED, 351 LOW | **UNSTABLE** — 0 CRITICAL, 191 HIGH, 709 MED, 351 LOW (7 RA) |
| **Decisão Global do Pipeline** | **FAILURE (Bloqueado)** | **UNSTABLE (Aceitação de risco sinalizada)** |

*(Nota de Continuous Security: porque a base de vulnerabilidades do Trivy é atualizada diariamente, o número de CVEs detetados sobre a tag fixa `v1.46.2` evolui ao longo do tempo. Entre a validação inicial de 11/12/2026 e a revalidação de 19/12/2026 surgiram dois novos CVEs `CRITICAL` — `CVE-2026-132092` no Django e `CVE-2026-140097` no Vite em `docs/` — que o motor de gates bloqueou automaticamente até serem triados e registados em `risk-acceptance.json`.)*

### Interpretação Crítica dos Principais Findings

#### A. Verdadeiros Positivos Relevantes (Ação / Mitigação Necessária)
1. **`CVE-2026-132092` em `Django@6.0.7` (`Trivy fs` & `Trivy image`, CRITICAL — `T-ASIS-05`):** SQL injection em lookups `range` e `in` envolvendo aliases ou *key transforms* com `%` (corrigida em `6.0.11`). Dependência central fixada no `uv.lock` da tag imutável `v1.46.2`; atualização prioritária na próxima release.
2. **`CVE-2026-102268` em `PyJWT@2.13.0` (`Trivy fs` & `Trivy image`, CRITICAL — `T-ASIS-05`):** falha de *Authentication Bypass* por validação incorreta de chave pública (corrigida em `2.14.0`). Afeta diretamente instâncias que ativem OIDC (`LD_ENABLE_OIDC=True` via `mozilla-django-oidc`).
3. **`CVE-2026-144304` em `certifi@2025.11.12` (`Trivy fs` & `Trivy image`, CRITICAL — `T-ASIS-05`):** bundle de certificados CA desatualizado (corrigido em `2026.10.18`), relevante para integridade TLS em pedidos HTTPS outbound.
4. **`ssa-linkding-parser-vars-update` em `bookmarks/services/parser.py:65` (`Semgrep`, ERROR — `T-ASIS-03`, `T-CR-05`):** confirma automaticamente o achado da Parte I — `vars(self).update(attrs)` permite *Object Attribute Injection* a partir de atributos HTML na importação.
5. **`ssa-linkding-requests-missing-timeout` em `favicon_loader.py:73` e `preview_image_loader.py:38` (`Semgrep`, ERROR — `T-ASIS-04`, `T-ASIS-08`, `T-CR-03`):** chamadas `requests.get()` sem `timeout`, expondo workers a bloqueio indefinido (*DoS*).
6. **`ssa-linkding-outbound-ssrf-surface` (`Semgrep`, WARNING — `T-ASIS-04`, `T-CR-01`):** sinaliza as 6 chamadas HTTP outbound com URL dinâmico em `bookmarks/services/` (`assets.py:99`, `favicon_loader.py:73`, `preview_image_loader.py:38`, `website_loader.py:102,149,160`), confirmando a ausência de defesa anti-SSRF na arquitetura AS-IS.
7. **`DS002` em `docker/default.Dockerfile` (`Trivy config`, HIGH — `T-ASIS-06`):** o container inicia como `root` (sem diretiva `USER`), embora `uWSGI` e `Huey` baixem privilégios para `www-data` após `bootstrap.sh`.
8. **`B602` / `subprocess-shell-true` em `bookmarks/services/monolith.py:23` (`Bandit` HIGH + `Semgrep` ERROR):** uso de `subprocess.run(..., shell=True)`. Apesar de ser **código legado não invocado em runtime** (substituído por `single-file`), constitui dívida técnica de segurança que deve ser removida.

#### B. Falsos Positivos e Achados Fora do Âmbito de Produção
1. **`GHSA-26w7-cxv4-gfx2` (`astro@7.1.6`) e `CVE-2026-140097` (`vite@8.2.0`, RCE no dev server) em `docs/package-lock.json` (`Trivy fs`, CRITICAL — `RA-008`, `RA-017`):** vulnerabilidades presentes **apenas no site de documentação estática (`docs/`)**, nunca empacotadas nem executadas no container de produção do `linkding`.
2. **`private-key` e `generic-api-key` em `scripts/test-environments/authelia-oidc/authelia/configuration.yml` (`Gitleaks`):** credenciais fictícias de ambiente de teste local OIDC; não são segredos de produção.
3. **`django-hardcoded-secret-key` em `bookmarks/settings/base.py:25` (`Gitleaks`):** risco mitigado em produção porque `bookmarks/settings/prod.py` sobrescreve `SECRET_KEY` a partir de `data/secretkey.txt` gerado no arranque (`bootstrap.sh`).
4. **`B324` (`hashlib.md5`) em `bookmarks/models.py:466` e `preview_image_loader.py:20` (`Bandit`, HIGH):** falso positivo criptográfico — MD5 é usado apenas para hash de cache CSS e nomes de ficheiro determinísticos (recomendação: passar `usedforsecurity=False`).
5. **`CVE-2026-143060` em `linux-libc-dev` (`Trivy image`, CRITICAL — `RA-013`):** vulnerabilidade do módulo de kernel `ksmbd` reportada nos ficheiros header C da imagem base Debian; não aplicável em runtime num container aplicacional.
6. **`CVE-2026-13221`, `CVE-2026-42496` e `CVE-2026-8376` em `perl-base@5.40.1-6` (`Trivy image`, CRITICAL — `RA-014` a `RA-016`):** vulnerabilidades herdadas da imagem base upstream `python:3.13.7-slim-trixie` (corrigidas em `5.40.1-6+deb13u1`). O `linkding` não executa Perl nem `Archive::Tar` em runtime (e o container corre em 64-bit); recomendação futura: atualizar imagem base ou aplicar `apt-get upgrade` no build.

---

## 7. Avaliação da Eficácia e Limitações da Análise Automatizada

### Eficácia Demonstrada
- A combinação de **Gitleaks + Bandit + Semgrep (regras customizadas) + Trivy (FS/Config/Image) + Hadolint** cobre todo o ciclo de vida (*código → dependências → configuração → imagem Docker*) em poucos minutos.
- A correlação entre ferramentas (ex.: `monolith.py` confirmado por Bandit e Semgrep; `PyJWT` confirmado por Trivy FS e Trivy Image) aumenta a confiança nos achados.
- Os **Security Gates** demonstram valor prático imediato ao impedir o avanço automático em modo `strict` e exigir justificação formal com prazo de validade em modo `risk-acceptance`.

### Limitações Reconhecidas
1. **Incapacidade de compreender lógica de negócio e autorização complexa:** ferramentas SAST não verificam se as regras de partilha de bookmarks ou isolamento multi-tenant (`access.py`) contêm falhas lógicas subtis.
2. **Falsos positivos e ruído de contexto:** SCA em repositórios completos inclui pastas não produtivas (`docs/`), e scanners de imagem reportam pacotes de SO nunca invocados pela aplicação (`perl-base`, `linux-libc-dev`), exigindo triagem humana qualificada.
3. **Dependência de assinaturas e bases de CVEs conhecidas:** análise estática não deteta vulnerabilidades *zero-day* nem falhas que dependem do estado em runtime (ex.: configuração real de reverse proxy, DNS dinâmico ou isolamento de rede).
4. **Ausência de análise dinâmica autenticada (DAST) completa:** a validação de cabeçalhos HTTP, sessões, CSRF real e exploração de fluxos interativos exige testes dinâmicos contra a aplicação em execução.

---

## 8. Cobertura e Lacunas face ao Change Request (CR-05)

Conforme o enunciado, o pipeline foi implementado sobre a versão de referência `v1.46.2` sem codificar o **CR-05 (*Importação de Bookmarks a partir de URL*)**. Abaixo identifica-se o que o pipeline atual já validaria automaticamente caso o CR-05 fosse desenvolvido e o que exigiria controlos adicionais:

### Controlos do Pipeline Atual que Contribuem para o CR-05
| Controlo Implementado | Ameaça / Mitigação (Parte I) | Contributo Direto para os Requisitos de Segurança do CR-05 |
| :--- | :--- | :--- |
| **Semgrep — `ssa-linkding-outbound-ssrf-surface`** | `T-CR-01`, `T-CR-02` (`M-01`, `M-02`) | Sinalizaria imediatamente qualquer nova chamada `requests.get(import_url)` no novo `Remote Bookmark Fetcher`, forçando revisão anti-SSRF. |
| **Semgrep — `ssa-linkding-requests-missing-timeout`** | `T-CR-03` (`M-03`) | Bloquearia (`ERROR`) qualquer pedido HTTP de importação remota implementado sem `timeout` explícito (prevenção de DoS síncrono nos workers uWSGI). |
| **Semgrep — `ssa-linkding-parser-vars-update`** | `T-CR-05` (`M-07`) | Impediria manter `vars(self).update(attrs)` no `BookmarkParser` ao expô-lo a HTML proveniente de servidores externos não confiáveis. |
| **Semgrep (`p/django`) & Bandit** | `T-CR-03`, `T-CR-05` (`M-03`, `M-07`) | Ajudariam a detetar ausência de proteção CSRF, uso inseguro de parsers/subprocessos ou desativação de verificação TLS (`verify=False`). |
| **Trivy FS & Image (SCA)** | `T-ASIS-05` (`M-05`) | Garantiriam que `requests`, `urllib3`, `certifi` e `beautifulsoup4` não contêm CVEs críticos antes de expor pedidos outbound a URLs arbitrários. |
| **Testes Unitários (`pytest`)** | `T-CR-03`, `T-CR-04`, `T-CR-05` | Executariam automaticamente novos testes unitários de validação de URLs, limites de tamanho e tratamento de erros. |

### Requisitos do CR-05 que Exigem Mecanismos Adicionais de Validação
| Risco / Requisito do CR-05 (Parte I) | Porque o Pipeline Atual Não Basta | Mecanismo Adicional Necessário |
| :--- | :--- | :--- |
| **Bloqueio efetivo de SSRF, HTTP Redirect Bypass e DNS Rebinding (`T-CR-01`, `T-CR-02` — `M-01`, `M-02`)** | SAST vê que existe `requests.get()` (e não cobre `requests.Session()` nem `urllib.request.urlopen()`), mas não prova em tempo estático se o validador bloqueia `127.0.0.1:9191`, `169.254.169.254`, IPv6 mapeado (`::ffff:127.0.0.1`), redirecionamentos `302` ou *TOCTOU* DNS. | **Suite de testes de integração de segurança** (mocks/servidores locais simulando redirects para IPs internos e DNS rebinding) + **Egress Network Policy / proxy de saída isolado**. |
| **DoS Síncrono (Slowloris / Streaming Gigante) e Amplificação Huey (`T-CR-03`, `T-CR-04` — `M-03`, `M-04`)** | Análise estática não mede consumo real de RAM, bloqueio dos 2×2 workers uWSGI nem explosão da fila `tasks.sqlite3` perante um HTML com milhares de bookmarks. | **Testes dinâmicos de resiliência/carga** (respostas lentas e ficheiros acima do limite) + validação de quotas/rate limiting em staging. |
| **Information Disclosure — Oráculo de Port Scanning Interno (`T-CR-06` — `M-11`)** | SAST não avalia se mensagens de erro diferentes ("Connection refused" vs. "Timeout") ou diferenças de tempo de resposta permitem enumerar a rede interna. | **Testes funcionais/DAST (ex.: OWASP ZAP / scripts de asserção)** garantindo respostas de erro genéricas e uniformes para o utilizador. |
| **Revisão Arquitetural e Auditoria (`T-CR-07` — `M-12`)** | Nenhuma ferramenta automática valida se o logging de auditoria regista os campos adequados sem vazar segredos. | **Revisão manual de código (Security Code Review)** orientada por checklist do Threat Model (Parte I). |
