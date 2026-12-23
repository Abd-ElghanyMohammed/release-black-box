# Release Black Box in a container: Node 22 plus the four pinned scanning tools.
# The image only reads archives you mount; it never pulls, runs or deploys anything.
FROM node:22-bookworm-slim

ARG SYFT_VERSION=1.58.0
ARG GRYPE_VERSION=0.124.0
ARG CONFTEST_VERSION=0.71.1
ARG GITLEAKS_VERSION=8.30.1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl tar gzip \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/rbx-tools \
 && curl -sSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" | tar -xz -C /opt/rbx-tools syft \
 && curl -sSL "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" | tar -xz -C /opt/rbx-tools grype \
 && curl -sSL "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz" | tar -xz -C /opt/rbx-tools conftest \
 && curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | tar -xz -C /opt/rbx-tools gitleaks \
 && chmod +x /opt/rbx-tools/*

ENV PATH="/opt/rbx-tools:${PATH}"

WORKDIR /app
COPY package.json tsconfig.json ./
COPY dist ./dist
COPY src ./src
COPY test ./test
COPY policies ./policies
COPY scripts ./scripts
COPY README.md GETTING-STARTED.md ./

# The advisory database is fetched once at build time so scans can run offline afterwards.
RUN grype db update >/dev/null 2>&1 || echo "grype db update skipped; scans will report the database as unavailable"

ENTRYPOINT ["node", "dist/src/cli.js"]
