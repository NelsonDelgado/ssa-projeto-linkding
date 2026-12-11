# ==============================================================================
# Jenkins Controller + Toolchain DevSecOps (Multi-Arch: amd64 & arm64)
# ==============================================================================
FROM jenkins/jenkins:lts-jdk21

ARG TARGETARCH
ARG GITLEAKS_VERSION=8.24.2
ARG TRIVY_VERSION=0.61.0
ARG HADOLINT_VERSION=2.12.0

USER root

# 1. Dependências base, gosu (para ajustar permissões do Docker socket com menor privilégio) e Docker CLI
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        jq \
        git \
        gosu \
        libpq-dev \
        build-essential \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg \
    && chmod a+r /etc/apt/keyrings/docker.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
        > /etc/apt/sources.list.d/docker.list \
    && apt-get update && apt-get install -y --no-install-recommends \
        docker-ce-cli \
        docker-buildx-plugin \
    && rm -rf /var/lib/apt/lists/*

# 2. Instalar uv + Python 3.13 (compatível com linkding v1.46.2) num diretório acessível pelo user jenkins
ENV UV_INSTALL_DIR=/usr/local/bin \
    UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_CACHE_DIR=/tmp/uv-cache

RUN curl -LsSf https://astral.sh/uv/install.sh | sh \
    && mkdir -p /opt/uv-python /opt/sec-tools \
    && uv python install 3.13 \
    && chmod -R a+rX /opt/uv-python

# 3. Instalar ferramentas Python de SAST (Bandit + Semgrep) em venv isolado (/opt/sec-tools)
RUN uv venv --python 3.13 /opt/sec-tools \
    && uv pip install --python /opt/sec-tools/bin/python \
        "bandit[toml]" \
        "semgrep" \
    && chmod -R a+rX /opt/sec-tools

# 4. Instalar Gitleaks (Secret Scanning) — multi-arch
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) GL_ARCH="x64" ;; \
      arm64) GL_ARCH="arm64" ;; \
      *) echo "Arquitetura não suportada: ${TARGETARCH}" && exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks; \
    chmod +x /usr/local/bin/gitleaks

# 5. Instalar Trivy (SCA + IaC + Container Image Scanning) — multi-arch
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
      | sh -s -- -b /usr/local/bin "v${TRIVY_VERSION}"

# 6. Instalar Hadolint (Dockerfile Security & Best Practices) — multi-arch
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) HL_ARCH="x86_64" ;; \
      arm64) HL_ARCH="arm64" ;; \
      *) echo "Arquitetura não suportada: ${TARGETARCH}" && exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-Linux-${HL_ARCH}" \
      -o /usr/local/bin/hadolint; \
    chmod +x /usr/local/bin/hadolint

# Adicionar ferramentas ao PATH global do Jenkins
ENV PATH="/opt/sec-tools/bin:/usr/local/bin:${PATH}"

# 7. Pré-instalar plugins Jenkins definidos em plugins.txt
COPY plugins.txt /usr/share/jenkins/ref/plugins.txt
RUN jenkins-plugin-cli --plugin-file /usr/share/jenkins/ref/plugins.txt

# 8. Entrypoint que ajusta o grupo do /var/run/docker.sock e arranca o Jenkins como utilizador 'jenkins'
COPY entrypoint.sh /usr/local/bin/custom-entrypoint.sh
RUN chmod +x /usr/local/bin/custom-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/custom-entrypoint.sh"]
