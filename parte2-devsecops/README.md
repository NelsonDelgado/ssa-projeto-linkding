# Parte II: Pipeline CI/CD DevSecOps em Jenkins (`linkding v1.46.2`)

**Unidade Curricular:** Segurança de Software e Aplicacional (SSA), 2026/2027 (1.º Semestre)  
**Curso:** Licenciatura em Tecnologias Digitais e Segurança da Informação (LTDSI), ISCTE-Sintra  
**Aplicação de referência:** [`linkding v1.46.2`](https://github.com/sissbruecker/linkding/tree/v1.46.2) (commit `f279015767b734c8f9a17c402adaa68bcd9f8d90`)  
**Change Request analisado (Parte I):** CR-05 (Importação de Bookmarks a partir de URL, não implementado em código conforme o enunciado)

## 1. Visão geral e arquitetura

Este módulo implementa um pipeline CI/CD DevSecOps em Jenkins para a versão de referência `linkding v1.46.2`. O objetivo é aplicar *Shift Left Security* (detetar segredos, problemas de código, vulnerabilidades em dependências e erros de configuração antes do build) e *Continuous Security* (analisar a imagem Docker produzida e decidir automaticamente o estado do build com Security Gates).

A infraestrutura assenta em três peças principais:

- **Imagem Jenkins com ferramentas integradas (`jenkins/Dockerfile`):** baseada em `jenkins/jenkins:lts-jdk21`, com suporte multi-arquitetura (`amd64` e `arm64`). Instala em build-time os plugins de `jenkins/plugins.txt`, Python 3.13 com `uv` (versão fixa `0.8.13`), Docker CLI e as ferramentas de segurança (Gitleaks, Bandit, Semgrep, Trivy e Hadolint). Ter tudo dentro da imagem evita problemas de caminhos e volumes em Docker-out-of-Docker entre macOS, Linux e Windows.
- **Arranque como utilizador `jenkins` e compromisso do Docker socket (`jenkins/entrypoint.sh`):** o entrypoint ajusta o grupo do `/var/run/docker.sock` e lança o Jenkins sob o utilizador não-root `jenkins` usando `gosu`. Os ficheiros de pipeline, configs e gates são montados seletivamente em modo `read-only` (sem expor `.env`). Ainda assim, dar acesso a `/var/run/docker.sock` equivale na prática a privilégios de `root` no host Docker. Aceitámos esse compromisso para manter a solução simples e portátil em ambiente local; num ambiente de produção seria necessário usar Docker-in-Docker isolado, Kaniko/BuildKit rootless ou agentes dedicados.
- **Provisionamento automático (`jenkins/casc.yaml`):** usa Jenkins Configuration as Code (JCasC) e Job DSL para saltar o setup wizard, criar o utilizador administrador e criar automaticamente o job `linkding-devsecops`.

```mermaid
flowchart LR
    S1["1. Checkout\nlinkding v1.46.2"] --> S2["2. Setup & Testes\nuv + pytest (1358)"]
    S2 --> S3["3. Análise Estática (Paralelo)\nGitleaks | Bandit | Semgrep\nTrivy FS+SBOM | Hadolint+Config"]
    S3 --> S4["4. Build Artefacto\nDocker linkding:v1.46.2-ci"]
    S4 --> S5["5. Container Scan\nTrivy Image"]
    S5 --> S6["6. Security Gates\nevaluate_gates.py\nPASS / UNSTABLE / FAIL"]
    S6 --> S7["7. Artefactos Jenkins\nJUnit + JSON + SBOM\n+ Security Summary HTML"]
```

## 2. Pré-requisitos, instalação e execução

### Pré-requisitos
- Docker e Docker Compose v2 (Docker Desktop em macOS/Windows, ou Docker Engine + plugin Compose em Linux).
- Ligação à Internet (para clonar o `linkding v1.46.2`, construir as imagens e atualizar a base de vulnerabilidades do Trivy).
- Porta `8080` livre no host (alterável em `.env` a partir de `.env.example`).

### Passos para arrancar e correr o pipeline

1. Clonar o repositório e entrar na pasta da Parte II:
   ```bash
   git clone https://github.com/NelsonDelgado/ssa-projeto-linkding.git
   cd ssa-projeto-linkding/parte2-devsecops
   ```

2. (Opcional) Personalizar porta ou credenciais:
   ```bash
   cp .env.example .env
   ```

3. Construir e iniciar o Jenkins:
   ```bash
   docker compose up -d --build
   ```
   A primeira construção demora cerca de 2 a 4 minutos. Pode acompanhar o arranque com `docker logs -f ssa-jenkins-devsecops` até aparecer `Jenkins is fully up and running`.

4. Abrir o Jenkins no browser:
   - URL: `http://localhost:8080` *(ou a porta definida em `JENKINS_PORT` no `.env`)*
   - Utilizador: `admin`
   - Password: `admin123` *(ou o valor definido em `.env`; credencial apenas para ambiente local de avaliação)*

5. Executar o pipeline e testar os Security Gates:
   - Na página inicial, abra o job **`linkding v1.46.2 - DevSecOps Pipeline`** (`linkding-devsecops`).
   - Clique em **Build with Parameters** no menu lateral esquerdo:
     - `LINKDING_REF`: `v1.46.2` *(aceita tag, branch ou commit SHA oficial)*.
     - `GATE_MODE`:
       - `strict`: aplica a política sem exceções. Bloqueia o pipeline em `FAILURE` perante segredos, SAST `CRITICAL`/`ERROR`/`HIGH` (Bandit) ou CVEs `CRITICAL`.
       - `risk-acceptance`: aplica as exceções documentadas em `security-gates/risk-acceptance.json`, terminando em `UNSTABLE` para sinalizar os alertas remanescentes que continuam a precisar de revisão.
     - `RUN_UNIT_TESTS`: `true` *(corre os 1.358 testes unitários do `linkding` e publica o resultado JUnit)*.
     - `RUN_DOCKER_BUILD_AND_SCAN`: `true` *(constrói a imagem Docker e corre o Trivy Image Scan)*.
   - Clique em **Build**.

6. Consultar os resultados no Jenkins:
   - **Security Summary Report** (menu lateral esquerdo): relatório HTML consolidado com o estado de cada gate, exceções aplicadas e lista de findings ordenados por severidade.
   - **Build Artifacts (`reports/`):** relatórios brutos de todas as ferramentas (`gitleaks.json`, `bandit.json`, `semgrep.json`, `trivy-fs.json`, `sbom-cyclonedx.json`, `hadolint.json`, `trivy-config.json`, `trivy-image.json`, `junit-tests.xml`, `gate-decision.json` e `security-summary.html`).
   - **Test Result:** detalhe dos 1.358 testes unitários (JUnit).

7. Comandos úteis para manutenção e limpeza:
   ```bash
   docker compose restart jenkins  # Recarrega alterações em Jenkinsfile ou casc.yaml
   docker compose up -d            # Recria o container para aplicar alterações ao .env ou docker-compose.yml
   docker compose down             # Para o container mantendo o histórico do Jenkins
   docker compose down -v          # Remove também o volume jenkins_home (reset completo)
   ```

## 3. Estrutura de ficheiros

```text
parte2-devsecops/
├── docker-compose.yml                # Orquestração do Jenkins, socket Docker e volumes seletivos
├── .env.example                      # Variáveis de ambiente opcionais (porta e credenciais)
├── Jenkinsfile                       # Pipeline declarativo (6 stages e post-actions)
├── jenkins/
│   ├── Dockerfile                    # Imagem Jenkins + Python 3.13 + uv + Docker CLI + ferramentas
│   ├── plugins.txt                   # Plugins Jenkins instalados em build-time
│   ├── casc.yaml                     # Jenkins Configuration as Code + criação do job
│   └── entrypoint.sh                 # Permissões do Docker socket + gosu jenkins
├── configs/
│   ├── .gitleaks.toml                # Regras Gitleaks + regra customizada para Django SECRET_KEY
│   ├── bandit.yaml                   # Configuração Bandit (foco no código de produção)
│   ├── semgrep-rules.yaml            # 5 regras SAST customizadas ligadas à Parte I e CR-05
│   ├── hadolint.yaml                 # Configuração Hadolint (Dockerfile)
│   └── trivy.yaml                    # Configuração Trivy (severidades; cache definida por stage)
├── security-gates/
│   ├── policy.json                   # Limites de FAIL / UNSTABLE / PASS por controlo
│   ├── risk-acceptance.json          # Registo formal de aceitação de risco com validade
│   └── evaluate_gates.py             # Motor Python dos Security Gates + gerador HTML/JSON
└── README.md                         # Documentação da Parte II
```

## 4. Seleção das ferramentas e ligação à Parte I

As ferramentas foram escolhidas com base na stack do `linkding v1.46.2` (Python 3.13, Django 6, DRF, JavaScript e Docker) e nas ameaças e mitigações levantadas na Parte I:

| Fase / Tipo | Ferramenta | Porque foi escolhida | Ligação à Parte I (STRIDE e Mitigações) |
| :--- | :--- | :--- | :--- |
| **Testes CI** | `uv` + `pytest` (`junit`) | Executor oficial de testes do `linkding` (1.358 testes Django/API, com ambiente virtual isolado fora de `${APP_DIR}`). | Valida integridade funcional e serve de base para futuros testes de regressão em `T-CR-03`, `T-CR-04` e `T-CR-05`. |
| **Secret Scanning** | Gitleaks (`configs/.gitleaks.toml`) | Procura chaves privadas, tokens e `SECRET_KEY` hardcoded (incluindo uma regra customizada para Django). | Mitiga `T-ASIS-01` (*Information Disclosure*, `M-06`), evitando fugas de credenciais e sessões comprometidas. |
| **SAST (Python)** | Bandit (`configs/bandit.yaml`) | Analisa a AST Python à procura de padrões inseguros (`subprocess`, `B113` falta de timeout em `requests`, hashes fracos). | Apoia `T-ASIS-04` (`M-03`, pedidos sem timeout) e deteta código legado perigoso (`B602` em `monolith.py`). |
| **SAST (Multi + Custom)** | Semgrep (`p/django`, `p/python` + `configs/semgrep-rules.yaml`) | Combina rulesets Django/Python com 5 regras customizadas escritas diretamente a partir do Threat Register. | Mapeamento direto: `vars(self).update` (`T-ASIS-03`, `T-CR-05`, `M-07`); `requests` sem `timeout` (`T-ASIS-04`, `T-ASIS-08`, `T-CR-03`, `M-03`); superfície SSRF (`T-ASIS-04`, `T-CR-01`, `T-CR-02`, `M-01`/`M-02`); `ALLOWED_HOSTS=['*']` (`T-ASIS-07`, `M-09`); Chromium `--no-sandbox` (`T-ASIS-06`, `M-08`). |
| **SCA & SBOM** | Trivy fs (`configs/trivy.yaml`) | Analisa `uv.lock` (Python) e `package-lock.json` (JS) e gera um SBOM em formato CycloneDX, com cache própria no stage. | Mitiga `T-ASIS-05` (*Tampering / EoP*, `M-05`) ao detetar CVEs em bibliotecas de terceiros (`Django`, `PyJWT`, `certifi`). |
| **IaC / Dockerfile** | Hadolint + Trivy config | Hadolint analisa `docker/default.Dockerfile`; Trivy config verifica `docker/` (`default.Dockerfile` e `alpine.Dockerfile`) e `docker-compose.yml`. | Mitiga `T-ASIS-06` (*Elevation of Privilege*, `M-08`): sinaliza `DS002` (arranque sem `USER` não-root) e boas práticas de build (`DL3008`). |
| **Container Scan** | Trivy image | Analisa a imagem final (`linkding:v1.46.2-ci`) quanto a CVEs do Debian 13 e dos pacotes Python instalados. | Mitiga `T-ASIS-05` (`M-05`), validando o artefacto real antes de qualquer deployment. |

## 5. Política de Security Gates

Os Security Gates estão implementados em `security-gates/evaluate_gates.py`, usando `security-gates/policy.json` e `security-gates/risk-acceptance.json`. O script devolve um de três estados ao Jenkins:

| Resultado | Código de saída | Efeito no Jenkins | Critérios (`policy.json`) |
| :--- | :---: | :--- | :--- |
| **`FAIL`** | `1` | Bloqueia o pipeline (`FAILURE`, vermelho) | Falha em testes unitários (`> 0`), qualquer segredo ativo no Gitleaks (`> 0`), Bandit `HIGH > 0`, Semgrep `CRITICAL`/`ERROR > 0`, Trivy FS/Image `CRITICAL > 0`, IaC `CRITICAL/error > 0`, ou ausência/corrupção de um relatório obrigatório (*fail-closed*). |
| **`UNSTABLE`** | `2` | Sinaliza revisão necessária (`UNSTABLE`, amarelo) | Nenhum critério de `FAIL`, mas há findings `MEDIUM`/`WARNING`/`HIGH` (consoante a ferramenta), fallback apenas para regras locais no Semgrep, ou exceções ativas em `risk-acceptance.json`. |
| **`PASS`** | `0` | Aprova o pipeline (`SUCCESS`, verde) | Todos os controlos dentro dos limites definidos e sem exceções pendentes. |

### Regras da aceitação de risco (`risk-acceptance.json`)
- Só é aplicada quando o utilizador escolhe explicitamente `GATE_MODE=risk-acceptance`.
- Cada entrada tem `id`, `tool`, `rule_id`, `file_contains`, `type`, `justification`, `approved_by` e `expires_on`.
- A verificação de `rule_id` exige correspondência exata (com suporte a sufixo qualificado no Semgrep) e restringe cada exceção ao ficheiro concreto. Por exemplo, `RA-007a` e `RA-007b` cobrem apenas `favicon_loader.py` e `preview_image_loader.py`, para não silenciar acidentalmente novos módulos em `bookmarks/services/` como o futuro `remote_importer.py` do CR-05.
- Exceções expiradas são rejeitadas automaticamente e aparecem num aviso destacado no relatório HTML e no log de consola.

## 6. Resultados reais e interpretação crítica (`linkding v1.46.2`)

### Comparação das execuções reais no Jenkins *(BD Trivy a 19/12/2026)*

| Controlo / Gate | Modo `strict` | Modo `risk-acceptance` |
| :--- | :--- | :--- |
| **Unit Tests (`pytest`)** | **PASS**: 1.358 executados, 0 falhas | **PASS**: 1.358 executados, 0 falhas |
| **Secret Scanning (`Gitleaks`)** | **FAIL**: 3 segredos ativos | **UNSTABLE**: 0 ativos (3 RA aplicadas) |
| **SAST Python (`Bandit`)** | **FAIL**: 3 HIGH, 9 MEDIUM, 6 LOW | **UNSTABLE**: 0 HIGH, 9 MEDIUM, 6 LOW (3 RA) |
| **SAST + CR-05 (`Semgrep`)** | **FAIL**: 4 CRIT/ERR, 16 WARNING, 0 INFO | **UNSTABLE**: 0 CRIT/ERR, 16 WARNING, 0 INFO (4 RA) |
| **SCA (`Trivy fs`)** | **FAIL**: 5 CRITICAL, 40 HIGH, 60 MED, 9 LOW | **UNSTABLE**: 0 CRITICAL, 40 HIGH, 60 MED, 9 LOW (5 RA) |
| **IaC (`Hadolint + Trivy config`)** | **UNSTABLE**: 0 CRIT/ERR, 16 HIGH/WARN, 9 MED/INFO, 2 LOW | **UNSTABLE**: 0 CRIT/ERR, 16 HIGH/WARN, 9 MED/INFO, 2 LOW |
| **Container (`Trivy image`)** | **FAIL**: 7 CRITICAL, 191 HIGH, 709 MED, 351 LOW | **UNSTABLE**: 0 CRITICAL, 191 HIGH, 709 MED, 351 LOW (7 RA) |
| **Decisão global do pipeline** | **FAILURE (Bloqueado)** | **UNSTABLE (Aceitação de risco sinalizada)** |

*Nota sobre Continuous Security: como a base de dados do Trivy é atualizada diariamente, o número de CVEs na tag fixa `v1.46.2` muda ao longo do tempo. Entre o primeiro teste (11/12/2026) e a revalidação de 19/12/2026 saíram dois novos CVEs `CRITICAL` (`CVE-2026-132092` no Django e `CVE-2026-140097` no Vite em `docs/`). O motor de gates bloqueou automaticamente o build em modo `risk-acceptance` até que esses dois casos fossem analisados e registados em `risk-acceptance.json`.*

### Interpretação dos principais findings

#### A. Verdadeiros positivos relevantes (requerem ação ou mitigação)
1. **`CVE-2026-132092` em `Django@6.0.7` (`Trivy fs` e `Trivy image`, CRITICAL, `T-ASIS-05`):** SQL injection em lookups `range` e `in` com aliases ou *key transforms* contendo `%`, corrigida em `6.0.11`. Como está fixada no `uv.lock` da tag `v1.46.2`, exige atualização prioritária numa release futura.
2. **`CVE-2026-102268` em `PyJWT@2.13.0` (`Trivy fs` e `Trivy image`, CRITICAL, `T-ASIS-05`):** *Authentication Bypass* por validação incorreta de chave pública (corrigida em `2.14.0`). Afeta instâncias que ativem OIDC (`LD_ENABLE_OIDC=True` via `mozilla-django-oidc`).
3. **`CVE-2026-144304` em `certifi@2025.11.12` (`Trivy fs` e `Trivy image`, CRITICAL, `T-ASIS-05`):** bundle de CAs desatualizado (corrigido em `2026.10.18`), relevante para a validação TLS em pedidos HTTPS outbound.
4. **`ssa-linkding-parser-vars-update` em `bookmarks/services/parser.py:65` (`Semgrep`, ERROR, `T-ASIS-03`, `T-CR-05`):** confirma automaticamente o problema identificado na Parte I. O uso de `vars(self).update(attrs)` permite sobrescrever atributos internos do parser através de atributos HTML na importação.
5. **`ssa-linkding-requests-missing-timeout` em `favicon_loader.py:73` e `preview_image_loader.py:38` (`Semgrep`, ERROR, `T-ASIS-04`, `T-ASIS-08`, `T-CR-03`):** chamadas `requests.get()` sem `timeout`, podendo prender workers indefinidamente em caso de resposta lenta (DoS).
6. **`ssa-linkding-outbound-ssrf-surface` (`Semgrep`, WARNING, `T-ASIS-04`, `T-CR-01`):** assinala as 6 chamadas HTTP outbound com URL dinâmico em `bookmarks/services/` (`assets.py:99`, `favicon_loader.py:73`, `preview_image_loader.py:38` e `website_loader.py:102,149,160`), confirmando a falta de validação anti-SSRF na versão AS-IS.
7. **`DS002` em `docker/default.Dockerfile` (`Trivy config`, HIGH, `T-ASIS-06`):** o container arranca como `root` (sem instrução `USER`), embora `uWSGI` e `Huey` baixem privilégios para `www-data` depois do `bootstrap.sh`.
8. **`B602` / `subprocess-shell-true` em `bookmarks/services/monolith.py:23` (`Bandit` HIGH e `Semgrep` ERROR):** chamada a `subprocess.run(..., shell=True)`. Embora seja código legado sem uso em runtime (substituído por `single-file`), deve ser removido para não ficar como risco dormente no repositório.

#### B. Falsos positivos e achados fora de produção
1. **`GHSA-26w7-cxv4-gfx2` (`astro@7.1.6`) e `CVE-2026-140097` (`vite@8.2.0`, RCE no dev server) em `docs/package-lock.json` (`Trivy fs`, CRITICAL, `RA-008` e `RA-017`):** existem apenas no site estático de documentação (`docs/`), que nunca entra no build nem no container de produção.
2. **`private-key` e `generic-api-key` em `scripts/test-environments/authelia-oidc/authelia/configuration.yml` (`Gitleaks`):** chaves de exemplo de um ambiente local de testes OIDC, sem uso em produção.
3. **`django-hardcoded-secret-key` em `bookmarks/settings/base.py:25` (`Gitleaks`):** valor de fallback de desenvolvimento; em produção, `bookmarks/settings/prod.py` substitui `SECRET_KEY` pelo conteúdo de `data/secretkey.txt` gerado no arranque (`bootstrap.sh`).
4. **`B324` (`hashlib.md5`) em `bookmarks/models.py:466` e `preview_image_loader.py:20` (`Bandit`, HIGH):** falso positivo criptográfico. O MD5 serve apenas para hash de cache de CSS e nomes de ficheiro em cache (bastaria passar `usedforsecurity=False`).
5. **`CVE-2026-143060` em `linux-libc-dev` (`Trivy image`, CRITICAL, `RA-013`):** falha no módulo de kernel `ksmbd` reportada nos headers C da imagem base Debian; o container não executa o kernel nem `ksmbd`.
6. **`CVE-2026-13221`, `CVE-2026-42496` e `CVE-2026-8376` em `perl-base@5.40.1-6` (`Trivy image`, CRITICAL, `RA-014` a `RA-016`):** herdados da imagem base `python:3.13.7-slim-trixie` (corrigidos em `5.40.1-6+deb13u1`). O `linkding` não executa Perl nem `Archive::Tar` em runtime (e o container corre em 64-bit). Ainda assim, convém atualizar a imagem base ou correr `apt-get upgrade` numa próxima versão.

## 7. Avaliação da eficácia e limitações da análise automatizada

### O que funcionou bem
- Juntar Gitleaks, Bandit, Semgrep (com regras customizadas), Trivy (FS, Config e Image) e Hadolint permite cobrir código, dependências, configuração e imagem Docker em poucos minutos.
- Cruzar várias ferramentas aumenta a confiança nos resultados (por exemplo, `monolith.py` apanhado por Bandit e Semgrep, e `Django`/`PyJWT` confirmados tanto no Trivy FS como no Trivy Image).
- Os Security Gates provaram utilidade prática imediata: travam o pipeline em `strict`, aplicam *fail-closed* se alguma ferramenta falhar e, em `risk-acceptance`, bloqueiam automaticamente assim que surge um CVE novo fora da lista de exceções.

### Limitações reconhecidas
1. **Lógica de negócio e controlo de acesso:** ferramentas SAST não conseguem verificar se as regras de partilha de bookmarks ou o isolamento entre utilizadores (`access.py`) têm falhas lógicas subtis.
2. **Ruído de contexto e falsos positivos:** o SCA no repositório inteiro apanha pastas que não vão para produção (`docs/`), e o scan de imagem reporta pacotes de sistema que a aplicação nunca chama (`perl-base`, `linux-libc-dev`). A triagem humana continua a ser obrigatória.
3. **Dependência de assinaturas e CVEs conhecidos:** análise estática não deteta vulnerabilidades *zero-day* nem problemas que só aparecem em runtime (configuração real do reverse proxy, DNS dinâmico ou regras de rede).
4. **Falta de DAST autenticado completo:** testar cabeçalhos HTTP, sessões, CSRF real e fluxos interativos requer análise dinâmica contra a aplicação a correr.

## 8. Cobertura e lacunas face ao Change Request (CR-05)

Como pedido no enunciado, o pipeline corre sobre a tag `v1.46.2` sem implementar código do **CR-05 (Importação de Bookmarks a partir de URL)**. As tabelas abaixo mostram o que o pipeline atual já apanharia se o CR-05 fosse implementado e o que teria de ser validado por outros meios.

### Controlos atuais que ajudam a validar o CR-05

| Controlo no pipeline | Ameaça / Mitigação (Parte I) | Como contribui para o CR-05 |
| :--- | :--- | :--- |
| Semgrep (`ssa-linkding-outbound-ssrf-surface`) | `T-CR-01`, `T-CR-02` (`M-01`, `M-02`) | Assinala novas chamadas `requests.get(import_url)` no `Remote Bookmark Fetcher`, obrigando a rever a proteção anti-SSRF. |
| Semgrep (`ssa-linkding-requests-missing-timeout`) | `T-CR-03` (`M-03`) | Bloqueia (`ERROR`) qualquer pedido HTTP de importação remota sem `timeout` explícito, prevenindo bloqueio síncrono dos workers uWSGI. |
| Semgrep (`ssa-linkding-parser-vars-update`) | `T-CR-05` (`M-07`) | Impede manter `vars(self).update(attrs)` no `BookmarkParser` ao processar HTML de servidores externos. |
| Semgrep (`p/django`) e Bandit | `T-CR-03`, `T-CR-05` (`M-03`, `M-07`) | Ajudam a detetar falta de CSRF, subprocessos inseguros ou verificação TLS desligada (`verify=False`). |
| Trivy FS e Image (SCA) | `T-ASIS-05` (`M-05`) | Verificam se `requests`, `urllib3`, `certifi` e `beautifulsoup4` não têm CVEs críticos antes de expor pedidos outbound a URLs arbitrários. |
| Testes unitários (`pytest`) | `T-CR-03`, `T-CR-04`, `T-CR-05` | Executam automaticamente novos testes de validação de URLs, limites de tamanho e tratamento de erros. |

### Requisitos do CR-05 que precisam de validação adicional

| Requisito / Risco do CR-05 (Parte I) | Porque o pipeline atual não chega | Mecanismo adicional necessário |
| :--- | :--- | :--- |
| Bloqueio de SSRF, HTTP Redirect Bypass e DNS Rebinding (`T-CR-01`, `T-CR-02`, `M-01`, `M-02`) | O SAST vê o `requests.get()` (e não cobre `requests.Session()` nem `urllib.request.urlopen()`), mas não consegue provar estaticamente se o código bloqueia `127.0.0.1:9191`, `169.254.169.254`, IPv6 mapeado (`::ffff:127.0.0.1`), redirects `302` ou DNS rebinding. | Testes de integração de segurança com mocks/servidores locais (redirects para IPs internos e troca de DNS) e política de rede de saída (egress policy / proxy isolado). |
| DoS síncrono (respostas lentas ou ficheiros gigantes) e amplificação Huey (`T-CR-03`, `T-CR-04`, `M-03`, `M-04`) | Análise estática não mede consumo real de RAM, bloqueio dos 2x2 workers uWSGI nem crescimento da fila `tasks.sqlite3` com ficheiros de milhares de bookmarks. | Testes dinâmicos de carga e resiliência (respostas lentas e ficheiros acima do limite) e validação de quotas e *rate limiting* em staging. |
| Fuga de informação por mensagens de erro ou latência (`T-CR-06`, `M-11`) | O SAST não consegue avaliar se diferenças entre "Connection refused" e "Timeout" ou tempos de resposta permitem mapear portas internas. | Testes funcionais e DAST (por exemplo OWASP ZAP ou scripts de asserção) para confirmar mensagens de erro genéricas e uniformes. |
| Auditoria de importações remotas (`T-CR-07`, `M-12`) | Nenhuma ferramenta automática valida se os logs registam os campos certos (utilizador, destino, resultado) sem gravar segredos. | Revisão manual de código guiada pela checklist do Threat Model da Parte I. |
