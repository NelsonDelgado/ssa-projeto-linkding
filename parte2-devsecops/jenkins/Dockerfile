# ==============================================================================
# Jenkins Controller + Toolchain DevSecOps (Multi-Arch: amd64 & arm64)
# ==============================================================================
ARG TRIVY_VERSION=0.61.0
ARG UV_VERSION=0.8.13

FROM aquasec/trivy:${TRIVY_VERSION} AS trivy
FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv
FROM jenkins/jenkins:lts-jdk21

ARG TARGETARCH
ARG GITLEAKS_VERSION=8.24.2
ARG HADOLINT_VERSION=2.12.0

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

USER root

# 1. Dependências base, gosu (para ajustar permissões do Docker socket) e Docker CLI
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

# 2. Instalar uv (versão fixada via imagem oficial) + Python 3.13 acessível pelo user jenkins
COPY --from=uv /uv /uvx /usr/local/bin/

ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_CACHE_DIR=/tmp/uv-cache

RUN mkdir -p /opt/uv-python /opt/sec-tools \
    && uv python install 3.13 \
    && chmod -R a+rX /opt/uv-python

# 3. Instalar ferramentas Python de SAST (Bandit + Semgrep) em venv isolado (/opt/sec-tools)
RUN uv venv --python 3.13 /opt/sec-tools \
    && uv pip install --python /opt/sec-tools/bin/python \
        "bandit[toml]>=1.8,<2.0" \
        "semgrep>=1.95,<2.0" \
    && chmod -R a+rX /opt/sec-tools \
    && rm -rf /tmp/uv-cache/*

# 4. Instalar Gitleaks (Secret Scanning) — multi-arch (compatível com e sem BuildKit)
RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${ARCH}" in \
      amd64) GL_ARCH="x64" ;; \
      arm64) GL_ARCH="arm64" ;; \
      *) echo "Arquitetura não suportada: ${ARCH}" && exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks; \
    chmod +x /usr/local/bin/gitleaks

# 5. Instalar Trivy (SCA + IaC + Container Image Scanning) — imagem oficial multi-arch
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

# 6. Instalar Hadolint (Dockerfile Security & Best Practices) — multi-arch
RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${ARCH}" in \
      amd64) HL_ARCH="x86_64" ;; \
      arm64) HL_ARCH="arm64" ;; \
      *) echo "Arquitetura não suportada: ${ARCH}" && exit 1 ;; \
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
