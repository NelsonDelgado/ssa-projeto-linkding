# Análise Arquitetural AS-IS — `linkding v1.46.2`

> **Correspondência no Relatório (Anexo I):** Secções `2.1. Contexto funcional`, `2.2. Arquitetura existente - AS-IS`, `2.3. Identificação dos principais componentes, atores e trust boundaries` e `2.4. Data Flow Diagrams (DFDs) - AS-IS`.
>
> Baseado diretamente na inspeção do código-fonte oficial da tag [`v1.46.2`](https://github.com/sissbruecker/linkding/tree/v1.46.2) (commit `f279015767b734c8f9a17c402adaa68bcd9f8d90`).

---

## 1. Contexto Funcional

O **linkding** é uma aplicação web *self-hosted* de gestão de bookmarks concebida para ser minimalista, rápida e fácil de operar em Docker. As suas funcionalidades principais na versão `v1.46.2` incluem:

- **Gestão de Bookmarks, Tags e Bundles:** criação, edição, arquivamento, marcação como não lido, notas em Markdown (sanitizadas com `bleach`), pesquisa com suporte ICU e *auto-tagging*.
- **Partilha & Feeds:** partilha interna (entre utilizadores autenticados) e pública (anónima), além de feeds RSS/Atom autenticados via `FeedToken` na URL (`/feeds/<feed_key>/...`) e públicos (`/feeds/shared`).
- **Enriquecimento Automático & Snapshots:** extração automática de metadados (título/descrição/og:image), download de favicons, imagens de preview, snapshots HTML locais (na variante `linkding-plus` via `single-file-cli` + Chromium headless) e integração opcional com a Wayback Machine (`waybackpy`).
- **Gestão de Assets:** upload de ficheiros associados a bookmarks e visualização inline em ambiente sandboxed (`CSP: sandbox allow-scripts`).
- **Importação e Exportação:** importação manual por **upload de ficheiro HTML** em formato Netscape Bookmarks (`POST /settings/import`) e exportação para o mesmo formato (`GET /settings/export`).
- **API REST & Integrações:** API completa sob `/api/` (Django REST Framework) autenticada por token ou sessão, suporte a OpenSearch, bookmarklet e CSS personalizado por utilizador (`/custom_css`).

---

## 2. Stack Tecnológica Real (`v1.46.2`)

| Camada | Tecnologia / Versão | Ficheiros de Referência |
| :--- | :--- | :--- |
| **Runtime & Framework** | Python 3.13.7, Django `>=6.0.7`, Django REST Framework `>=3.16.1` | [`pyproject.toml`](https://github.com/sissbruecker/linkding/blob/v1.46.2/pyproject.toml), [`docker/default.Dockerfile`](https://github.com/sissbruecker/linkding/blob/v1.46.2/docker/default.Dockerfile) |
| **Servidor WSGI & Static** | `uWSGI 2.0.31` (porta `9090`, 2 processos × 2 threads, `uid/gid = www-data`) | [`uwsgi.ini`](https://github.com/sissbruecker/linkding/blob/v1.46.2/uwsgi.ini), [`bootstrap.sh`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bootstrap.sh) |
| **Processamento Assíncrono** | `Huey 2.5.5` (`SqliteHuey` em `data/tasks.sqlite3`, 2 worker threads) gerido por `supervisord` | [`bookmarks/settings/base.py`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/settings/base.py), [`supervisord-all.conf`](https://github.com/sissbruecker/linkding/blob/v1.46.2/supervisord-all.conf) |
| **Persistência (BD)** | SQLite 3 (default, `data/db.sqlite3` com extensão `libicu.so` e WAL mode) ou PostgreSQL (`psycopg`) | [`bookmarks/settings/base.py`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/settings/base.py) |
| **Armazenamento em Disco** | `data/favicons/`, `data/previews/`, `data/assets/`, `data/secretkey.txt` | [`bootstrap.sh`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bootstrap.sh), [`bookmarks/settings/base.py`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/settings/base.py) |
| **Frontend** | Templates Django (SSR) + Web Components / JS empacotado com Rollup + PostCSS (Node 22 em build-time) | [`package.json`](https://github.com/sissbruecker/linkding/blob/v1.46.2/package.json), `bookmarks/frontend/` |
| **Parsing & Sanitização** | `html.parser` (stdlib) para importação Netscape, `BeautifulSoup4` para metadados, `Markdown` + `Bleach` | [`bookmarks/services/parser.py`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/parser.py), [`website_loader.py`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/website_loader.py) |
| **Snapshots (`linkding-plus`)** | Chromium headless (`--no-sandbox`) + `single-file-cli@2.0.75` + uBlock Origin Lite | [`docker/default.Dockerfile`](https://github.com/sissbruecker/linkding/blob/v1.46.2/docker/default.Dockerfile), [`singlefile.py`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/singlefile.py) |

---

## 3. Atores, Mecanismos de Autenticação e Autorização

### 3.1. Atores
1. **Utilizador Anónimo (Guest):** acede apenas a `/login/`, `/health`, `/manifest.json`, `/opensearch.xml`, bookmarks/assets/feeds marcados como **partilhados publicamente** (`/bookmarks/shared`, `/feeds/shared`, `/assets/<id>` se o dono ativar `enable_public_sharing`).
2. **Utilizador Autenticado (Standard):** gere os seus próprios bookmarks, tags, bundles, assets, perfil, tokens API, exportação e importação HTML; visualiza bookmarks partilhados de outros utilizadores.
3. **Administrador (Superuser):** tudo o anterior + acesso ao Django Admin (`/admin/`) e configuração de `GlobalSettings` (`update_global_settings`).
4. **Cliente API / Extensão / Leitor RSS:** interage com `/api/*` via `Authorization: Token|Bearer <key>` ou com `/feeds/<feed_key>/*` via token na URL.
5. **Sistemas Externos:**
   - **Websites Alvo:** consultados pelo servidor para extrair metadados (`website_loader.py`), imagens de preview (`preview_image_loader.py`) e snapshots HTML (`singlefile.py`).
   - **Favicon Provider:** Google (`https://t1.gstatic.com/faviconV2?...`, configurável via `LD_FAVICON_PROVIDER`).
   - **Internet Archive (Wayback Machine):** criação de snapshots remotos (`waybackpy`).
   - **GitHub API:** verificação de versão mais recente na página de definições (`https://api.github.com/repos/sissbruecker/linkding/releases/latest`).
   - **Identity Provider OIDC / Auth Proxy (opcionais):** `mozilla-django-oidc` ou `CustomRemoteUserMiddleware` (`REMOTE_USER`).

### 3.2. Autenticação & Autorização
- **Autenticação Web:** Sessões Django (`ld_sessionid`, 2 semanas por omissão) + CSRF (`ld_csrftoken`). Suporta opcionalmente **OIDC** (`LD_ENABLE_OIDC`) e **Auth Proxy** (`LD_ENABLE_AUTH_PROXY`).
- **Autenticação API:** `LinkdingTokenAuthentication` (múltiplos tokens por utilizador, cabeçalho `Token` ou `Bearer`) ou `SessionAuthentication`.
- **Autorização:** Decorador `@login_required` nas views, `IsAuthenticated` por omissão no DRF, verificação explícita `user.is_superuser` para definições globais, e módulo centralizado `bookmarks/views/access.py` que valida propriedade (`owner == request.user`) devolvendo **HTTP 404** (em vez de 403) para evitar enumeração de recursos de terceiros.

---

## 4. Data Flow Diagrams (DFD) — Arquitetura AS-IS

### 4.1. DFD Nível 0 — Contexto (AS-IS)

```mermaid
flowchart LR
    subgraph TB_EXT["Zona Externa (Internet / Utilizadores)"]
        U_ANON["Utilizador Anónimo"]
        U_AUTH["Utilizador Autenticado / Admin"]
        U_API["Cliente API / RSS"]
        IDP["OIDC IdP / Auth Proxy\n(Opcional)"]
    end

    subgraph TB_APP["Trust Boundary: Container linkding (uWSGI + Huey)"]
        LD(("Aplicação\nlinkding v1.46.2"))
    end

    subgraph TB_DATA["Trust Boundary: Persistência"]
        DB[("BD: SQLite / PostgreSQL\n+ File Storage /data")]
    end

    subgraph TB_3RD["Serviços Externos (Internet)"]
        WEBS["Websites Alvo\n(Metadados / Previews / Snapshots)"]
        FAV["Favicon Provider\n(gstatic.com)"]
        WB["Wayback Machine\n(web.archive.org)"]
        GH["GitHub API\n(Version Check)"]
    end

    U_ANON -->|"HTTP/S: Páginas & Feeds Públicos"| LD
    U_AUTH -->|"HTTP/S: Web UI, Upload HTML Import"| LD
    U_API -->|"HTTP/S: REST API (Token) / RSS (FeedKey)"| LD
    IDP -.->|"OIDC / Header REMOTE_USER"| LD

    LD <-->|"SQL / Leitura & Escrita Ficheiros"| DB
    LD -->|"HTTP/S Outbound: Scraping / Previews"| WEBS
    LD -->|"HTTPS Outbound: Pedido Favicon"| FAV
    LD -->|"HTTPS Outbound: Save Snapshot"| WB
    LD -->|"HTTPS Outbound: Latest Release"| GH
```

### 4.2. DFD Nível 1 — Fluxos Principais e Importação Atual (AS-IS)

```mermaid
flowchart TD
    USER["Utilizador Autenticado\n(Browser)"]
    API_C["Cliente API / RSS"]
    EXT_WEB["Websites Alvo / Favicon Provider /\nWayback Machine / GitHub API"]

    subgraph TB_CONT["Trust Boundary: Container linkding"]
        subgraph TB_WEB["Processo Web (uWSGI - www-data :9090)"]
            P_AUTH["1.0 Autenticação &\nMiddlewares\n(Django Auth / OIDC / Proxy / CSRF)"]
            P_UI["2.0 Views Web & API\n(Bookmarks, Assets, Settings)"]
            P_IMP["3.0 Importador HTML\n(settings.bookmark_import ->\nimporter.py + BookmarkParser)"]
            P_STATIC["4.0 Static Server uWSGI\n(/static, favicons, previews\nCSP: sandbox)"]
        end

        subgraph TB_BG["Processo Background (Huey Worker - www-data)"]
            P_HUEY["5.0 Tarefas Assíncronas\n(favicons, previews,\nweb archive, single-file Chromium)"]
        end

        subgraph TB_STORE["Trust Boundary: Volume /etc/linkding/data"]
            DS_DB[("D1: db.sqlite3\nou PostgreSQL")]
            DS_QUEUE[("D2: tasks.sqlite3\n(Fila Huey)")]
            DS_FILES[("D3: Ficheiros em Disco\nfavicons/, previews/,\nassets/, secretkey.txt")]
        end
    end

    USER -->|"POST /settings/import\n(Ficheiro HTML upload)"| P_AUTH
    USER -->|"GET/POST Web UI"| P_AUTH
    USER -->|"GET /static/..."| P_STATIC
    API_C -->|"GET/POST /api/* ou /feeds/*"| P_AUTH

    P_AUTH -->|"Pedido Autenticado"| P_UI
    P_AUTH -->|"Ficheiro HTML + User"| P_IMP

    P_UI <-->|"CRUD ORM"| DS_DB
    P_UI <-->|"Leitura/Escrita Assets"| DS_FILES
    P_UI -->|"Enfileira Tarefas"| DS_QUEUE
    P_UI -->|"HTTP GET: Metadata / Version"| EXT_WEB

    P_IMP -->|"Bulk Insert Bookmarks & Tags"| DS_DB
    P_IMP -->|"Agenda Favicons & Previews"| DS_QUEUE

    P_STATIC -->|"Lê ficheiros estáticos"| DS_FILES

    DS_QUEUE -->|"Consome Tarefas"| P_HUEY
    P_HUEY -->|"HTTP/S Outbound / Chromium"| EXT_WEB
    P_HUEY -->|"Guarda Favicons / Previews / Snapshots"| DS_FILES
    P_HUEY -->|"Atualiza Referências"| DS_DB
```

---

## 5. Observações Reais no Código Relevantes para STRIDE e Parte II

1. **Mass Assignment / Attribute Overwrite no `BookmarkParser`** ([`bookmarks/services/parser.py#L64-L65`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/parser.py#L64-L65)):
   - `handle_start_a` executa `vars(self).update(attrs)` com atributos vindos diretamente do HTML importado, permitindo sobrescrever atributos internos do objeto parser.
2. **Leitura integral do ficheiro em memória na importação** ([`bookmarks/views/settings.py#L256`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/views/settings.py#L256)) + **Amplificação via tarefas Huey** ([`bookmarks/services/importer.py#L86-L88`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/importer.py#L86-L88)):
   - O importador lê todo o ficheiro para RAM (`read().decode()`) e no final dispara automaticamente `schedule_bookmarks_without_favicons` e `schedule_bookmarks_without_previews` para todos os bookmarks importados — ponto crítico de amplificação no CR-05.
3. **Pedidos HTTP Outbound sem proteção anti-SSRF** ([`website_loader.py#L102`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/website_loader.py#L102), [`favicon_loader.py#L73`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/favicon_loader.py#L73), [`preview_image_loader.py#L38`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/preview_image_loader.py#L38)):
   - `requests.get(...)` segue redirects por omissão e não valida se o host resolve para IPs privados/loopback/link-local. Além disso, `favicon_loader` e `preview_image_loader` **não definem `timeout`**.
4. **Hardening Django por omissão permissivo** ([`base.py#L25-L30`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/settings/base.py#L25-L30), [`prod.py#L26-L30`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/settings/prod.py#L26-L30)):
   - `SECRET_KEY` hardcoded em `base.py` (substituída em `prod.py` por `data/secretkey.txt`).
   - `ALLOWED_HOSTS = ["*"]` quando `HOST_NAME` não é definido.
   - Ausência de flags `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SECURE_HSTS_SECONDS` por omissão.
   - `BookmarkURLValidator` aceita `ftp://` / `ftps://` (herdado de `django.core.validators.URLValidator`) e pode ser desativado via `LD_DISABLE_URL_VALIDATION`.
5. **Container & Execução de Subprocessos** ([`docker/default.Dockerfile#L51-L82`](https://github.com/sissbruecker/linkding/blob/v1.46.2/docker/default.Dockerfile#L51-L82), [`singlefile.py#L27`](https://github.com/sissbruecker/linkding/blob/v1.46.2/bookmarks/services/singlefile.py#L27)):
   - A imagem Docker arranca como `root` (sem diretiva `USER`), baixando privilégios depois em `uwsgi`/`huey` para `www-data`.
   - Na variante `linkding-plus`, executa Chromium com `--no-sandbox` via `subprocess.Popen`.
6. **Boas práticas já existentes no AS-IS:**
   - Controlo de acesso centralizado em `access.py` com resposta `404` anti-enumeração.
   - `Content-Security-Policy: sandbox` em `/static/` (favicons/previews) e `sandbox allow-scripts` em `/assets/`.
   - Proteção CSRF ativa por omissão, ORM Django parametrizado, sanitização de Markdown com `bleach`, e suporte a PKCE no OIDC.
