# syntax=docker/dockerfile:1.7

# Gitleaks release binary, pinned and verified against its published checksum.
FROM debian:bookworm-slim AS gitleaks
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /out \
    && arch="${TARGETARCH:-amd64}" \
    && case "$arch" in \
         amd64) pkg="linux_x64"; sha="${GITLEAKS_SHA256_AMD64}" ;; \
         arm64) pkg="linux_arm64"; sha="${GITLEAKS_SHA256_ARM64}" ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && curl -fsSL \
         "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${pkg}.tar.gz" \
         -o /tmp/gitleaks.tar.gz \
    && echo "${sha}  /tmp/gitleaks.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tar.gz -C /out gitleaks

# Python scanners other than Semgrep, installed with pinned versions.
FROM python:3.11.11-slim-bookworm AS python-tools
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --no-cache-dir \
        ruff==0.8.6 \
        bandit==1.8.0 \
        pip-audit==2.7.3

# Semgrep pins rich~=13.5.2, which conflicts with VibeCheck's rich==13.9.4.
# It therefore gets its own virtualenv instead of sharing /opt/venv.
FROM python:3.11.11-slim-bookworm AS semgrep-tools
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/semgrep-venv \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir semgrep==1.97.0 \
    && /opt/semgrep-venv/bin/pip check

# Node 20 provides node, npm (npm audit), and a pinned ESLint.
FROM node:20.18.1-bookworm-slim AS node-tools
RUN npm install -g eslint@9.17.0 @typescript-eslint/parser@8.77.0 \
    && npm cache clean --force \
    && node --version \
    && npm --version \
    && npx --version \
    && eslint --version

# Build the VibeCheck wheel from the checked-out source.
FROM python:3.11.11-slim-bookworm AS builder
WORKDIR /build
COPY pyproject.toml README.md CHANGELOG.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /dist .

# Minimal runtime: Python 3.11, Node 20, and all seven external scanners.
FROM python:3.11.11-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NO_COLOR=1 \
    NODE_PATH="/usr/local/lib/node_modules" \
    PATH="/opt/venv/bin:/opt/semgrep-venv/bin:/usr/local/bin:$PATH"

RUN groupadd --system --gid 1001 vibecheck \
    && useradd --system --uid 1001 --gid vibecheck --create-home \
         --home-dir /home/vibecheck vibecheck

COPY --from=python-tools /opt/venv /opt/venv
COPY --from=semgrep-tools /opt/semgrep-venv /opt/semgrep-venv
COPY --from=node-tools /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=node-tools /usr/local/bin/node /usr/local/bin/node
COPY --from=gitleaks /out/gitleaks /usr/local/bin/gitleaks
COPY --from=builder /dist/ /tmp/dist/

RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && ln -sf /usr/local/lib/node_modules/eslint/bin/eslint.js /usr/local/bin/eslint \
    && /opt/venv/bin/pip install --no-cache-dir /tmp/dist/vibecheck-*.whl \
    && rm -rf /tmp/dist \
    && /opt/venv/bin/pip check \
    && /opt/semgrep-venv/bin/pip check \
    && node --version \
    && npm --version \
    && npx --version \
    && eslint --version \
    && gitleaks version

USER vibecheck
WORKDIR /work

ENTRYPOINT ["vibecheck"]
CMD ["--help"]
