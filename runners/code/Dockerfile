# Code runner: clones a repository and runs the scanners on it.
# Build from the repository root: docker build -f runners/code/Dockerfile .
FROM python:3.12-slim

# Pinned scanner releases. Change a version here and rebuild.
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.76.2
ARG OSV_SCANNER_VERSION=2.8.1
ARG TRUFFLEHOG_VERSION=3.101.0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git gzip tar \
    && rm -rf /var/lib/apt/lists/*

# Each scanner is one static binary from its GitHub release page.
RUN set -eu; \
    bin=/usr/local/bin; \
    unpack() { curl -sSfL "$1" | tar -xz -C "$bin" "$2"; chmod +x "$bin/$2"; }; \
    unpack "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" gitleaks; \
    unpack "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" trivy; \
    unpack "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" trufflehog; \
    curl -sSfL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" -o "$bin/osv-scanner"; \
    chmod +x "$bin/osv-scanner"

WORKDIR /app

# semgrep comes from PyPI, next to the engine's own packages.
COPY engine/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt semgrep

COPY engine/tessera ./tessera
COPY runners/code/run.py ./run.py

CMD ["python", "run.py"]
