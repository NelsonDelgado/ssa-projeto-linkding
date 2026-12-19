#!/usr/bin/env bash
set -euo pipefail

# Ajusta dinamicamente o acesso do utilizador 'jenkins' ao socket Docker do host
# (funciona em macOS Docker Desktop, Linux e Windows/WSL2 sem correr o Jenkins como root)
if [ -S /var/run/docker.sock ]; then
  SOCK_GID="$(stat -c '%g' /var/run/docker.sock)"
  if [ "${SOCK_GID}" = "0" ]; then
    usermod -aG root jenkins || true
  else
    EXISTING_GROUP="$(getent group "${SOCK_GID}" | cut -d: -f1 || true)"
    if [ -z "${EXISTING_GROUP}" ]; then
      groupadd -g "${SOCK_GID}" dockerhost || true
      EXISTING_GROUP="dockerhost"
    fi
    usermod -aG "${EXISTING_GROUP}" jenkins || true
  fi
fi

# Garante diretórios temporários graváveis para caches (uv e caches separadas por stage do Trivy)
mkdir -p /tmp/uv-cache /tmp/trivy-cache/fs /tmp/trivy-cache/config /tmp/trivy-cache/image
chown -R jenkins:jenkins /tmp/uv-cache /tmp/trivy-cache

# Arranca o Jenkins sob o utilizador não-privilegiado 'jenkins'
exec gosu jenkins /usr/bin/tini -- /usr/local/bin/jenkins.sh "$@"
