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
- **Princípio do Menor Privilégio (`jenkins/entrypoint.sh`):** ajusta dinamicamente o grupo do socket `/var/run/docker.sock` e executa o serviço Jenkins sob o utilizador não-privilegiado `jenkins` via `gosu`.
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
   - **URL:** `http://localhost:8080`
   - **Utilizador:** `admin`
   - **Password:** `admin123` *(ou o valor definido em `.env`)*

5. **Executar o Pipeline e Testar os Security Gates:**
   - Na página inicial, clique no job pré-criado **`linkding v1.46.2 — DevSecOps Pipeline`** (`linkding-devsecops`).
   - Clique em **Build with Parameters** no menu lateral esquerdo:
     - `LINKDING_REF`: `v1.46.2` *(versão de referência oficial)*.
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

7. **Reiniciar após edições ou parar e limpar o ambiente:**
   ```bash
   docker compose restart jenkins  # Recarrega o Jenkinsfile/JCasC caso altere o ficheiro localmente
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

| Fase / Tipo | Ferramenta | Fundamentação Tecnológica | Ligação às Ameaças da Parte I (STRIDE) |
| :--- | :--- | :--- | :--- |
| **Testes CI** | `uv` + `pytest` (`junit`) | Executor oficial de testes do `linkding` (1.358 testes Django/API). | Garante integridade funcional e deteção de regressões em controlos de acesso (`access.py`). |
| **Secret Scanning** | **Gitleaks** (`configs/.gitleaks.toml`) | Deteta chaves privadas, tokens e `SECRET_KEY` hardcoded (regra customizada Django). | Mitiga **Spoofing** e **Information Disclosure** (comprometimento de sessões/assinaturas). |
| **SAST (Python)** | **Bandit** (`configs/bandit.yaml`) | Analisador estático AST focado em padrões inseguros Python (`subprocess`, hashes fracos, deserialização). | Mitiga **Elevation of Privilege** (`subprocess` com `shell=True`) e más práticas criptográficas. |
| **SAST (Multi + Custom)** | **Semgrep** (`p/django`, `p/python` + `configs/semgrep-rules.yaml`) | Regras semânticas para Django/Python complementadas por **5 regras customizadas** derivadas diretamente da Parte I. | Deteta **Tampering** (`vars(self).update` em `parser.py`), **DoS** (`requests` sem `timeout`), superfície **SSRF** (AS-IS e **CR-05**), `ALLOWED_HOSTS=['*']` e Chromium `--no-sandbox`. |
| **SCA & SBOM** | **Trivy fs** (`configs/trivy.yaml`) | Analisa `uv.lock` (Python) e `package-lock.json` (JS) e gera **SBOM CycloneDX**. | Mitiga exploração de CVEs em bibliotecas de terceiros (ex.: `PyJWT` no OIDC, `certifi` em TLS). |
| **IaC / Dockerfile** | **Hadolint** + **Trivy config** | Valida boas práticas de build e misconfigurations de segurança nos `Dockerfile` do projeto. | Mitiga **Elevation of Privilege** em containers (`DS002`: execução sem `USER` não-root) e supply chain (`DL3008`). |
| **Container Scan** | **Trivy image** | Inspeciona a imagem construída (`linkding:v1.46.2-ci`) quanto a CVEs de SO Debian 13 e pacotes Python. | Garante **Continuous Security** sobre o artefacto final antes de eventual publicação/deployment. |

---

## 5. Política de Security Gates

Os **Security Gates** são implementados em `security-gates/evaluate_gates.py`, guiados por `security-gates/policy.json` e `security-gates/risk-acceptance.json`, com três desfechos claros no Jenkins:

| Resultado | Código de Saída | Comportamento no Jenkins | Critérios (`policy.json`) |
| :--- | :---: | :--- | :--- |
| **`FAIL`** | `1` | **Bloqueia** o pipeline (`FAILURE` — vermelho) | Falha em testes unitários (`> 0`), qualquer segredo ativo no Gitleaks (`> 0`), Bandit `HIGH > 0`, Semgrep `ERROR > 0`, Trivy FS/Image `CRITICAL > 0`, ou IaC `CRITICAL/error > 0`. |
| **`UNSTABLE`** | `2` | **Sinaliza** revisão necessária (`UNSTABLE` — amarelo) | Zero critérios de `FAIL`, mas existem findings `MEDIUM`/`WARNING`/`HIGH` (conforme controlo) **ou** exceções ativas em `risk-acceptance.json` que exigem acompanhamento contínuo. |
| **`PASS`** | `0` | **Aprova** o pipeline (`SUCCESS` — verde) | Todos os controlos dentro dos limites definidos e sem exceções pendentes. |

### Governação da Aceitação de Risco (`risk-acceptance.json`)
- Só é aplicada quando o utilizador seleciona explicitamente `GATE_MODE=risk-acceptance`.
- Cada exceção exige `id`, `tool`, `rule_id`, `file_contains`, `type`, `justification`, `approved_by` e **`expires_on`** (data de validade).
- Exceções expiradas são **automaticamente rejeitadas** pelo motor de gates, garantindo que riscos aceites temporariamente voltam a ser revistos.

---

## 6. Resultados Reais e Interpretação Crítica (`linkding v1.46.2`)

### Resumo Comparativo das Execuções Reais no Jenkins

| Controlo / Gate | Build #1 (`GATE_MODE=strict`) | Build #2 (`GATE_MODE=risk-acceptance`) |
| :--- | :--- | :--- |
| **Unit Tests (`pytest`)** | **PASS** — 1.358 executados, 0 falhas | **PASS** — 1.358 executados, 0 falhas |
| **Secret Scanning (`Gitleaks`)** | **FAIL** — 3 segredos ativos | **UNSTABLE** — 0 ativos (3 RA aplicadas) |
| **SAST Python (`Bandit`)** | **FAIL** — 3 HIGH, 9 MEDIUM, 6 LOW | **UNSTABLE** — 0 HIGH, 9 MEDIUM, 6 LOW (3 RA) |
| **SAST + CR-05 (`Semgrep`)** | **FAIL** — 4 ERROR, 16 WARNING | **UNSTABLE** — 0 ERROR, 16 WARNING (4 RA) |
| **SCA (`Trivy fs`)** | **FAIL** — 3 CRITICAL, 39 HIGH, 45 MED, 8 LOW | **UNSTABLE** — 0 CRITICAL, 39 HIGH (3 RA) |
| **IaC (`Hadolint + Trivy config`)** | **UNSTABLE** — 0 CRIT, 16 HIGH/WARN | **UNSTABLE** — 0 CRIT, 16 HIGH/WARN |
| **Container (`Trivy image`)** | **FAIL** — 6 CRITICAL, 142 HIGH, 473 MED, 312 LOW | **UNSTABLE** — 0 CRITICAL, 142 HIGH, 473 MED, 312 LOW (6 RA) |
| **Decisão Global do Pipeline** | **FAILURE (Bloqueado)** | **UNSTABLE (Aceitação de risco sinalizada)** |

### Interpretação Crítica dos Principais Findings

#### A. Verdadeiros Positivos Relevantes (Ação / Mitigação Necessária)
1. **`CVE-2026-102268` em `PyJWT@2.13.0` (`Trivy fs` & `Trivy image`, CRITICAL):** falha de *Authentication Bypass* por validação incorreta de chave pública (corrigida em `2.14.0`). Afeta diretamente instâncias que ativem OIDC (`LD_ENABLE_OIDC=True` via `mozilla-django-oidc`).
2. **`CVE-2026-144304` em `certifi@2025.11.12` (`Trivy fs` & `Trivy image`, CRITICAL):** bundle de certificados CA desatualizado (corrigido em `2026.10.18`), relevante para integridade TLS em pedidos HTTPS outbound.
3. **`ssa-linkding-parser-vars-update` em `bookmarks/services/parser.py:65` (`Semgrep`, ERROR):** confirma automaticamente o achado da Parte I — `vars(self).update(attrs)` permite *Object Attribute Injection* a partir de atributos HTML na importação.
4. **`ssa-linkding-requests-missing-timeout` em `favicon_loader.py:73` e `preview_image_loader.py:38` (`Semgrep`, ERROR):** chamadas `requests.get()` sem `timeout`, expondo workers a bloqueio indefinido (*DoS*).
5. **`ssa-linkding-outbound-ssrf-surface` (`Semgrep`, WARNING):** sinaliza 5 pontos reais de pedidos HTTP outbound com URL dinâmico (`assets.py`, `favicon_loader.py`, `preview_image_loader.py`, `website_loader.py`), confirmando a ausência de defesa anti-SSRF na arquitetura AS-IS.
6. **`DS002` em `docker/default.Dockerfile` (`Trivy config`, HIGH):** o container inicia como `root` (sem diretiva `USER`), embora `uWSGI` e `Huey` baixem privilégios para `www-data` após `bootstrap.sh`.
7. **`B602` / `subprocess-shell-true` em `bookmarks/services/monolith.py:23` (`Bandit` HIGH + `Semgrep` ERROR):** uso de `subprocess.run(..., shell=True)`. Apesar de ser **código legado não invocado em runtime** (substituído por `single-file`), constitui dívida técnica de segurança que deve ser removida.

#### B. Falsos Positivos e Achados Fora do Âmbito de Produção
1. **`GHSA-26w7-cxv4-gfx2` em `docs/package-lock.json` (`astro@7.1.6`, CRITICAL):** vulnerabilidade real no Astro, mas presente **apenas no site de documentação estática (`docs/`)**, nunca empacotado nem executado no container de produção do `linkding`.
2. **`private-key` e `generic-api-key` em `scripts/test-environments/authelia-oidc/authelia/configuration.yml` (`Gitleaks`):** credenciais fictícias de ambiente de teste local OIDC; não são segredos de produção.
3. **`django-hardcoded-secret-key` em `bookmarks/settings/base.py:25` (`Gitleaks`):** risco mitigado em produção porque `bookmarks/settings/prod.py` sobrescreve `SECRET_KEY` a partir de `data/secretkey.txt` gerado no arranque (`bootstrap.sh`).
4. **`B324` (`hashlib.md5`) em `bookmarks/models.py:466` e `preview_image_loader.py:20` (`Bandit`, HIGH):** falso positivo criptográfico — MD5 é usado apenas para hash de cache CSS e nomes de ficheiro determinísticos (recomendação: passar `usedforsecurity=False`).
5. **`CVE-2026-143060` em `linux-libc-dev` (`Trivy image`, CRITICAL):** vulnerabilidade do módulo de kernel `ksmbd` reportada nos ficheiros header C da imagem base Debian; não aplicável em runtime num container aplicacional.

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
| Controlo Implementado | Contributo Direto para os Requisitos de Segurança do CR-05 |
| :--- | :--- |
| **Semgrep — `ssa-linkding-outbound-ssrf-surface`** | Sinalizaria imediatamente qualquer nova chamada `requests.get(import_url)` no novo `Remote Bookmark Fetcher`, forçando revisão anti-SSRF. |
| **Semgrep — `ssa-linkding-requests-missing-timeout`** | Bloquearia (`ERROR`) qualquer pedido HTTP de importação remota implementado sem `timeout` explícito (prevenção de DoS síncrono nos workers uWSGI). |
| **Semgrep — `ssa-linkding-parser-vars-update`** | Impediria manter `vars(self).update(attrs)` no `BookmarkParser` ao expô-lo a HTML proveniente de servidores externos não confiáveis. |
| **Semgrep (`p/django`) & Bandit** | Ajudariam a detetar ausência de proteção CSRF, uso inseguro de parsers/subprocessos ou desativação de verificação TLS (`verify=False`). |
| **Trivy FS & Image (SCA)** | Garantiriam que `requests`, `urllib3`, `certifi` e `beautifulsoup4` não contêm CVEs críticos antes de expor pedidos outbound a URLs arbitrários. |
| **Testes Unitários (`pytest`)** | Executariam automaticamente novos testes unitários de validação de URLs, limites de tamanho e tratamento de erros. |

### Requisitos do CR-05 que Exigem Mecanismos Adicionais de Validação
| Risco / Requisito do CR-05 | Porque o Pipeline Atual Não Basta | Mecanismo Adicional Necessário |
| :--- | :--- | :--- |
| **Bloqueio efetivo de SSRF, HTTP Redirect Bypass e DNS Rebinding** | SAST vê que existe um `requests.get()`, mas não consegue provar em tempo estático se o validador de IP bloqueia corretamente `127.0.0.1:9191`, `169.254.169.254`, IPv6 mapeado (`::ffff:127.0.0.1`), redirecionamentos `302` ou *TOCTOU* DNS. | **Suite de testes de integração de segurança** (mocks/servidores locais simulando redirects para IPs internos e DNS rebinding) + **Egress Network Policy / proxy de saída isolado**. |
| **DoS Síncrono (Slowloris / Streaming Gigante) e Amplificação Huey** | Análise estática não mede consumo real de RAM, bloqueio dos 2×2 workers uWSGI nem explosão da fila `tasks.sqlite3` perante um HTML com 10.000 bookmarks. | **Testes dinâmicos de resiliência/carga** (respostas lentas e ficheiros acima do limite) + validação de quotas/rate limiting em staging. |
| **Information Disclosure (Oráculo de Port Scanning Interno)** | SAST não avalia se mensagens de erro diferentes ("Connection refused" vs. "Timeout") ou diferenças de tempo de resposta permitem enumerar a rede interna. | **Testes funcionais/DAST (ex.: OWASP ZAP / scripts de asserção)** garantindo respostas de erro genéricas e uniformes para o utilizador. |
| **Revisão Arquitetural e Auditoria (Repudiation)** | Nenhuma ferramenta automática valida se o logging de auditoria regista os campos adequados sem vazar segredos. | **Revisão manual de código (Security Code Review)** orientada por checklist do Threat Model (Parte I). |
