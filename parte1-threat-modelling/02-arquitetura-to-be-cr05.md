# Arquitetura TO-BE e Architecture Delta — CR-05 (Importação de Bookmarks a partir de URL)

> **Correspondência no Relatório (Anexo I):** Secções `2.5. Arquitetura proposta - TO-BE`, `2.6. Data Flow Diagrams (DFDs) - TO-BE` e `2.7. Architecture Delta`.
>
> **Nota metodológica:** Conforme o enunciado, esta modelação é **estritamente conceptual** — não é implementado código para o CR-05 no repositório de referência `linkding v1.46.2`.

---

## 1. Requisitos Funcionais do CR-05

O Change Request **CR-05 — Importação de Bookmarks a partir de URL** propõe adicionar à funcionalidade de importação existente (que hoje exige upload manual de um ficheiro HTML pelo utilizador) um mecanismo alternativo em que o **próprio servidor linkding** obtém o ficheiro remoto a partir de um URL indicado pelo utilizador:

1. O utilizador autenticado introduz o **URL externo** de um ficheiro de bookmarks em formato **HTML (Netscape)**.
2. O servidor **linkding** efetua o pedido HTTP/HTTPS para obter o ficheiro diretamente do servidor remoto (sem o utilizador o descarregar previamente para o seu computador).
3. O servidor processa o conteúdo HTML recebido, identifica os bookmarks existentes e importa-os para a conta do utilizador.
4. No final, o sistema apresenta ao utilizador o **número de bookmarks importados** e os **eventuais erros encontrados**.
5. **Fora de âmbito:** outros formatos de ficheiro (JSON, CSV, XML) e importações periódicas/automáticas.

---

## 2. Arquitetura Proposta — TO-BE (Secção 2.5)

Para integrar o CR-05 de forma coerente com a arquitetura real do `linkding v1.46.2` (Django + uWSGI + Huey), propõe-se a seguinte integração conceptual:

### 2.1. Novos Componentes
- **Componente `3.1 Remote Bookmark Fetcher` (serviço conceptual `bookmarks/services/remote_importer.py`):**
  - Novo módulo de serviço dedicado exclusivamente a obter o ficheiro HTML a partir do URL fornecido pelo utilizador.
  - Responsabilidades: validação sintática e de segurança do URL (esquema, resolução DNS, proteção anti-SSRF), execução do pedido HTTP outbound com controlo de redirecionamentos, limites de tempo (`connect`/`read timeout`), limite máximo de tamanho em streaming, verificação de `Content-Type` / codificação UTF-8 e devolução controlada de erros (sem expor detalhes internos da rede).
  - **Justificação arquitetural:** separa a responsabilidade de aquisição remota de conteúdo (zona de maior risco) da lógica já existente de parsing e persistência em `importer.py` e `parser.py`.

### 2.2. Componentes Existentes Alterados
- **Interface Web (`bookmarks/templates/settings/general.html`):**
  - Alteração da secção *Import* para disponibilizar (além do upload de ficheiro local já existente) um formulário ou campo de introdução de URL externo (`import_url`), mantendo a opção existente `map_private_flag` e o token `{% csrf_token %}`.
- **Controlador / View de Definições (`bookmarks/views/settings.py`) e Routing (`bookmarks/urls.py`):**
  - Adição de novo endpoint (ex.: `POST /settings/import-url`, protegido por `@login_required`, `@require_POST` e CSRF) ou extensão da view `bookmark_import` para receber `import_url`, invocar o `Remote Bookmark Fetcher`, encaminhar o HTML obtido para `importer.import_netscape_html(...)` e apresentar o resumo (`result.success`, `result.failed` e erros de obtenção/validação) via Django `messages`.
- **Importador e Parser (`bookmarks/services/importer.py` e `bookmarks/services/parser.py`):**
  - Embora reutilizados, passam agora a processar **HTML obtido diretamente de um servidor externo arbitrário** (menor confiança do que um ficheiro exportado localmente pelo browser do utilizador). Isso exige endurecimento do `BookmarkParser` (nomeadamente eliminar o `vars(self).update(attrs)` em `handle_start_a`), limites de quantidade de bookmarks por importação e controlo do agendamento massivo de tarefas Huey (`schedule_bookmarks_without_favicons` / `schedule_bookmarks_without_previews`).
- **Camada de Logging / Auditoria (`bookmarks/settings/prod.py`):**
  - Registo estruturado de eventos de importação por URL (utilizador, timestamp, domínio/URL alvo, resultado, motivo de bloqueio/erro) para mitigar repúdio e suportar deteção de abuso.

### 2.3. Novos Atores e Sistemas Externos
- **Novo Sistema Externo (Entidade Externa Não Confiável):** **Servidor Remoto de Bookmarks (URL Arbitrário)** — qualquer servidor HTTP/HTTPS especificado pelo utilizador no pedido de importação.
  - *Diferença crítica face ao AS-IS:* Embora o linkding já comunique com websites externos para metadados/previews/favicons (em bookmarks individuais ou tarefas em background), o CR-05 introduz um **pedido HTTP síncrono (iniciado em tempo real no ciclo request/response do uWSGI)** dirigido a um URL arbitrário cujo corpo HTML completo é ingerido e transformado em massa em múltiplos registos na base de dados e em múltiplas tarefas assíncronas subsequentes.
- **Resolução DNS (Infraestrutura de Rede / DNS Resolver):** passa a ser um ponto explícito de decisão de segurança no fluxo síncrono de importação (risco de *DNS Rebinding* e resolução para IPs internos).
- **Novos Atores Humanos:** não são criados novos perfis de utilizador; o ator continua a ser o **Utilizador Autenticado** (Standard ou Admin), mas ganha uma nova capacidade de despoletar tráfego de rede *server-side* controlado pelo seu input.

### 2.4. Novas Interfaces e Fluxos de Dados (Data Flows)
- **Nova Interface Web:** Formulário *Import from URL* em `/settings/general` submetendo para `POST /settings/import-url` (autenticado por sessão + CSRF).
- **Novos Fluxos de Dados:**
  1. `DF-NEW-1`: **Utilizador Autenticado → Autenticação/Views (`POST /settings/import-url`)** — submissão do `import_url` e `map_private_flag`.
  2. `DF-NEW-2`: **View → Remote Bookmark Fetcher** — passagem do URL e contexto do utilizador para validação e obtenção remota.
  3. `DF-NEW-3`: **Remote Bookmark Fetcher ↔ DNS Resolver** — resolução prévia do hostname para validação de endereço IP (não privado/loopback/link-local).
  4. `DF-NEW-4`: **Remote Bookmark Fetcher → Servidor Externo Arbitrário (HTTP/HTTPS GET)** — pedido HTTP de saída iniciado pelo servidor linkding.
  5. `DF-NEW-5`: **Servidor Externo Arbitrário → Remote Bookmark Fetcher (HTTP Response / HTML Stream)** — receção do ficheiro HTML remoto (potencialmente malicioso, gigante, lento ou com redirecionamentos).
  6. `DF-NEW-6`: **Remote Bookmark Fetcher → Importador HTML (`importer.py` + `parser.py`)** — entrega do conteúdo HTML validado para parsing e importação em lote na BD + agendamento de tarefas Huey.
  7. `DF-NEW-7`: **View → Utilizador Autenticado** — devolução do feedback da operação (n.º de bookmarks importados e mensagens de erro sanitizadas).

### 2.5. Novas ou Alteradas Trust Boundaries
1. **Nova Fronteira de Confiança Outbound Síncrona (`TB-EGRESS-CR05`):** fronteira entre o **Container linkding (`Remote Bookmark Fetcher`, processo uWSGI)** e o **Servidor Externo Arbitrário (Internet / Rede Externa)**. Qualquer dado recebido através desta fronteira é **estritamente não confiável**.
2. **Alteração / Exposição da Fronteira de Rede Interna (`TB-INTERNAL-NET`):** sem controlos de rede/SSRF, um pedido iniciado no container pode atravessar a fronteira rumo a serviços internos da rede Docker, `localhost` (incluindo o próprio `uWSGI stats` em `127.0.0.1:9191` ou PostgreSQL interno), LAN ou endpoints de metadados cloud (`169.254.169.254`).
3. **Alargamento da Fronteira de Entrada no Importador (`TB-IMPORT-PARSE`):** o `BookmarkParser` passa a consumir payloads que não passaram pelo dispositivo do utilizador, aumentando o risco de injeção de conteúdo e amplificação para a fila Huey (`tasks.sqlite3`).

---

## 3. Data Flow Diagrams (DFDs) — Arquitetura TO-BE (Secção 2.6)

> **Legenda visual dos diagramas abaixo:**
> - **Verde (tracejado/destaque):** Elementos **NOVOS** introduzidos pelo CR-05.
> - **Âmbar/Laranja:** Elementos **EXISTENTES ALTERADOS** ou com risco amplificado pelo CR-05.
> - **Azul/Cinzento:** Elementos **EXISTENTES INALTERADOS** do AS-IS.

### 3.1. DFD Nível 0 — Contexto (TO-BE com CR-05)

```mermaid
flowchart LR
    classDef existing fill:#eef4ff,stroke:#3b6ea5,stroke-width:1.5px,color:#1a2b3c
    classDef modified fill:#fff4e5,stroke:#d97706,stroke-width:2px,color:#451a03
    classDef added fill:#e6fffa,stroke:#0d9488,stroke-width:2.5px,stroke-dasharray: 5 3,color:#042f2e
    classDef danger fill:#fef2f2,stroke:#dc2626,stroke-width:2px,stroke-dasharray: 4 2,color:#450a0a

    subgraph TB_EXT["Zona Externa (Utilizadores)"]
        U_ANON["Utilizador Anónimo"]:::existing
        U_AUTH["Utilizador Autenticado / Admin\n(ALTERADO: submete URL externo)"]:::modified
        U_API["Cliente API / RSS"]:::existing
        IDP["OIDC IdP / Auth Proxy"]:::existing
    end

    subgraph TB_APP["Trust Boundary: Container linkding (uWSGI + Huey)"]
        LD(("Aplicação linkding\nTO-BE (com CR-05)")):::modified
    end

    subgraph TB_DATA["Trust Boundary: Persistência"]
        DB[("BD: SQLite / PostgreSQL\n+ File Storage /data")]:::existing
    end

    subgraph TB_3RD["Serviços Externos (Internet)"]
        WEBS["Websites Alvo\n(Metadados / Previews / Snapshots)"]:::existing
        FAV["Favicon Provider (gstatic)"]:::existing
        WB["Wayback Machine"]:::existing
        GH["GitHub API"]:::existing
        EXT_HOST["NOVO: Servidor Externo de Bookmarks\n(URL Arbitrário Não Confiável)"]:::added
    end

    subgraph TB_INT["RISCO SSRF: Rede Interna / Localhost / Cloud Metadata"]
        INT_NET["Serviços Internos\n(127.0.0.1:9191, DB, LAN, 169.254.169.254)"]:::danger
    end

    U_ANON -->|"HTTP/S: Páginas Públicas"| LD
    U_AUTH -->|"HTTP/S: Web UI, Upload HTML\n+ NOVO: POST URL de Importação"| LD
    U_API -->|"HTTP/S: REST API / RSS"| LD
    IDP -.->|"OIDC / REMOTE_USER"| LD

    LD <-->|"SQL / Ficheiros"| DB
    LD -->|"HTTP/S Outbound: Scraping"| WEBS
    LD -->|"HTTPS: Favicons"| FAV
    LD -->|"HTTPS: Snapshots"| WB
    LD -->|"HTTPS: Version Check"| GH
    LD <==>|"NOVO (DF-NEW-4/5): HTTP/S GET Ficheiro HTML\n[TB-EGRESS-CR05]"| EXT_HOST
    LD -.->|"Fluxo Indesejado se SSRF não mitigado"| INT_NET
```

### 3.2. DFD Nível 1 — Arquitetura Interna e Fluxo Detalhado do CR-05 (TO-BE)

```mermaid
flowchart TD
    classDef existing fill:#eef4ff,stroke:#3b6ea5,stroke-width:1.5px,color:#1a2b3c
    classDef modified fill:#fff4e5,stroke:#d97706,stroke-width:2px,color:#451a03
    classDef added fill:#e6fffa,stroke:#0d9488,stroke-width:2.5px,stroke-dasharray: 5 3,color:#042f2e
    classDef store fill:#f3f4f6,stroke:#4b5563,stroke-width:1.5px,color:#111827

    USER["Utilizador Autenticado\n(Browser)"]:::modified
    EXT_HOST["NOVO: Servidor Externo\n(Aloja ficheiro HTML)"]:::added
    DNS["NOVO (no fluxo): DNS Resolver"]:::added
    EXT_WEB["Websites Alvo / Favicons /\nWayback / GitHub"]:::existing

    subgraph TB_CONT["Trust Boundary: Container linkding"]
        subgraph TB_WEB["Processo Web (uWSGI - www-data :9090)"]
            P_AUTH["1.0 Autenticação & CSRF\n(Django Auth / Session / CSRF)"]:::existing
            P_UI["2.0 Views Web & Settings\n(ALTERADO: form & endpoint\nPOST /settings/import-url)"]:::modified
            P_FETCH["3.1 NOVO: Remote Bookmark Fetcher\n(Validação URL/DNS, HTTP GET\nstreaming, timeout, max size)"]:::added
            P_IMP["3.0 Importador & Parser HTML\n(ALTERADO: recebe HTML remoto\nimporter.py + BookmarkParser)"]:::modified
        end

        subgraph TB_BG["Processo Background (Huey Worker - www-data)"]
            P_HUEY["5.0 Tarefas Assíncronas\n(AMPLIFICADO: favicons e previews\npara N bookmarks importados)"]:::modified
        end

        subgraph TB_STORE["Trust Boundary: Volume /etc/linkding/data"]
            DS_DB[("D1: db.sqlite3\nou PostgreSQL")]:::store
            DS_QUEUE[("D2: tasks.sqlite3\n(Fila Huey)")]:::store
            DS_FILES[("D3: Ficheiros /data\nfavicons, previews, assets")]:::store
            DS_LOGS[("D4: Logs de Aplicação /\nAuditoria (ALTERADO)")]:::modified
        end
    end

    USER -->|"DF-NEW-1: POST /settings/import-url\n(import_url + map_private_flag + CSRF)"| P_AUTH
    USER -->|"Upload HTML (fluxo AS-IS mantido)"| P_AUTH
    P_AUTH -->|"Pedido Autenticado"| P_UI
    P_UI -->|"DF-NEW-7: Redirect + Resumo\n(N importados / erros sanitizados)"| USER

    P_UI -->|"Fluxo AS-IS: ficheiro local"| P_IMP
    P_UI ==>|"DF-NEW-2: URL submetido"| P_FETCH
    P_FETCH <==>|"DF-NEW-3: Resolução DNS\ne validação de IP"| DNS
    P_FETCH ==>|"DF-NEW-4: HTTP/S GET\n[TB-EGRESS-CR05]"| EXT_HOST
    EXT_HOST ==>|"DF-NEW-5: Stream HTML\n(conteúdo não confiável)"| P_FETCH
    P_FETCH ==>|"DF-NEW-6: Conteúdo HTML validado"| P_IMP

    P_FETCH -.->|"Registo de auditoria / erros"| DS_LOGS
    P_IMP -->|"Bulk Insert/Update Bookmarks & Tags"| DS_DB
    P_IMP -->|"Agenda favicons & previews\n(Risco de Amplificação)"| DS_QUEUE
    P_IMP -.->|"Logs de importação"| DS_LOGS

    DS_QUEUE -->|"Consome tarefas"| P_HUEY
    P_HUEY -->|"HTTP/S Outbound por bookmark"| EXT_WEB
    P_HUEY -->|"Guarda favicons/previews"| DS_FILES
    P_HUEY -->|"Atualiza referências"| DS_DB
```

---

## 4. Architecture Delta — Comparação AS-IS vs. TO-BE (Secção 2.7)

| Dimensão Arquitetural | Estado AS-IS (`v1.46.2`) | Estado TO-BE (com CR-05) | Tipo de Alteração | Implicação Principal de Segurança |
| :--- | :--- | :--- | :--- | :--- |
| **Interface de Importação** | Formulário em `/settings/general` com `<input type="file" name="import_file">` (`POST /settings/import`). | Acrescenta formulário/campo `import_url` submetido via `POST /settings/import-url` (mantendo upload local). | **Alterado / Novo Endpoint** | Nova superfície de entrada controlada pelo utilizador; requer proteção estrita contra CSRF, `POST`-only e rate limiting. |
| **Origem do Ficheiro HTML** | Ficheiro enviado diretamente no corpo `multipart/form-data` pelo browser do utilizador. | Ficheiro obtido pelo **próprio servidor** via pedido HTTP/HTTPS outbound a um URL arbitrário. | **Novo Fluxo (`DF-NEW-4/5`)** | O servidor passa a atuar como proxy HTTP involuntário → risco crítico de **SSRF**, **Protocol Smuggling**, **DNS Rebinding** e **Redirect Bypass**. |
| **Serviço de Aquisição Remota** | Não existe para importação (pedidos outbound só existem em `website_loader`, `favicon_loader`, `preview_image_loader`, `singlefile`, `wayback`, `get_version_info`). | Novo componente `Remote Bookmark Fetcher` (`remote_importer.py`) com validação de URL/IP, timeouts e limite de tamanho em streaming. | **Novo Componente** | Sem isolamento e validação rígida, permite **DoS síncrono** nos 2×2 workers uWSGI (esgotamento de threads, memória e rede). |
| **Sistemas Externos & DNS** | Websites alvo de bookmarks individuais, Google Favicons, Wayback Machine, GitHub API, OIDC IdP. | Acrescenta **Servidor Externo Arbitrário de Bookmarks** e torna o **DNS Resolver** crítico no fluxo síncrono. | **Novo Sistema Externo** | Exposição a respostas maliciosas (ficheiros gigantes, *slowloris*, *HTTP redirects* para rede interna, MITM se HTTP simples). |
| **Parser & Importador (`parser.py`, `importer.py`)** | `BookmarkParser` usa `vars(self).update(attrs)` e lê todo o ficheiro em memória (`read().decode()`). | Reutilizado para processar HTML vindo diretamente de terceiros não confiáveis. | **Alterado (Exposição Agravada)** | Risco de *Object Attribute Injection* no parser, *HTML/URL malicioso* (`javascript:` / URLs internos) e falhas de decoding/memória. |
| **Fila Assíncrona (`Huey`)** | `import_netscape_html` agenda automaticamente favicons e previews para todos os bookmarks importados. | Um único URL externo pode devolver milhares de bookmarks e multiplicar pedidos outbound em background. | **Alterado (Efeito Amplificador)** | **DoS em cadeia / SSRF secundário** via workers Huey (além de esgotamento de disco em `data/favicons` e `data/previews`). |
| **Feedback ao Utilizador** | Mensagens simples de contagem de sucesso/falha (sem detalhes técnicos no UI). | Necessita reportar n.º de bookmarks importados e erros da obtenção remota (timeout, URL inválido, erro HTTP). | **Alterado** | Risco de **Information Disclosure** (oráculo de *port scanning* interno via mensagens de erro detalhadas ou diferenças de latência). |
| **Trust Boundaries** | Entrada de ficheiro cruza fronteira `Utilizador → uWSGI`. | Introduz fronteira síncrona `uWSGI → Servidor Externo Arbitrário (TB-EGRESS-CR05)` e tensiona `TB-INTERNAL-NET` (acesso a `127.0.0.1:9191`, DB, LAN, cloud metadata). | **Nova & Alterada** | Expansão direta da superfície de ataque de rede do servidor. |
| **Auditoria / Logging** | Logs básicos em consola (`INFO`/`WARN`), sem registo específico de origem de importação. | Necessita registo de auditoria de importações por URL (quem, quando, destino, resultado/bloqueio). | **Alterado** | Mitiga **Repudiation** em caso de abuso do servidor para atacar sistemas internos ou terceiros. |

---

## 5. Síntese do Impacto na Superfície de Ataque (Ponte para o STRIDE)

O CR-05 transforma uma operação que no AS-IS era **puramente passiva** (o utilizador faz upload de um ficheiro que já possui) numa operação **ativa server-side** (o servidor estabelece ligações de rede arbitrárias em tempo real e ingere conteúdo em massa de terceiros). Em consequência, as principais novas famílias de ameaças a analisar na próxima fase (STRIDE) são:

1. **SSRF direto e bypasses** (IPs privados, `localhost:9191`, metadados cloud, redirecionamentos HTTP 30x, DNS Rebinding, esquemas `file://`/`gopher://`).
2. **DoS síncrono e amplificado** (esgotamento dos workers uWSGI por *slowloris*/timeout, payloads gigantes em RAM, amplificação para Huey/BD/disco com milhares de bookmarks).
3. **Tampering & Injeção via fonte remota** (MITM em URLs `http://`, exploração de `vars(self).update(attrs)` em `BookmarkParser`, injeção de bookmarks com URLs maliciosos ou apontando para recursos internos).
4. **Information Disclosure** (oráculo de erros/timing permitindo mapear portas e serviços internos da rede).
5. **Repudiation & Controlo de Acesso** (falta de auditoria e *rate limiting* no uso do servidor como vetor de pedidos externos).
