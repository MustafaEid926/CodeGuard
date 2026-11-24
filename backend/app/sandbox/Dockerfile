# ==============================================================================
# CodeGuard Isolated Test Sandbox Image (Blueprint Sections 16 & 22.2)
#
# Security Hardening:
# - Non-root execution user (UID 65532 / GID 65532)
# - Pre-installed test runners (pytest, unittest, jest, vitest) for offline
#   execution under network_mode="none"
# - Designed to run with --read-only root filesystem and writable /tmp tmpfs
# - Zero application secrets, SSH keys, or Docker CLI binaries included
# ==============================================================================

FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp \
    TMPDIR=/tmp \
    npm_config_cache=/tmp/.npm \
    NODE_ENV=test

# Install minimal Node.js runtime for JS/TS test suites (jest / vitest)
# and remove apt caches immediately to keep attack surface minimal.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        nodejs \
        npm \
    && rm -rf /var/lib/apt/lists/*

# Pre-install standard Python & JavaScript/TypeScript test runners so
# repositories can be tested without outbound internet access.
RUN pip install --no-cache-dir \
        pytest==8.3.4 \
        pytest-asyncio==0.24.0 \
        httpx==0.28.1 \
    && npm install -g --no-fund --no-audit \
        jest@29.7.0 \
        vitest@2.1.8 \
    && rm -rf /root/.npm /tmp/*

# Create dedicated unprivileged user and group matching execution_policy.py
RUN groupadd --gid 65532 codeguard \
    && useradd --uid 65532 --gid 65532 --home-dir /tmp --shell /usr/sbin/nologin codeguard \
    && mkdir -p /workspace \
    && chown -R 65532:65532 /workspace

WORKDIR /workspace

USER 65532:65532

CMD ["pytest", "--version"]