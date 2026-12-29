# Live runner: starts the checked app in a sandbox and attacks it.
# It drives the host's Docker through the mounted socket, so it carries only
# the Docker client and the Compose plugin, not a daemon.
# Build from the repository root: docker build -f runners/live/Dockerfile .
FROM python:3.12-slim

ARG DOCKER_VERSION=27.5.1
ARG COMPOSE_VERSION=v2.32.4

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

RUN set -eu; \
    plugins=/usr/local/lib/docker/cli-plugins; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*; \
    curl -fsSL "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz" \
        | tar -xz -C /usr/local/bin --strip-components=1 docker/docker; \
    mkdir -p "$plugins"; \
    curl -fsSL "https://github.com/docker/compose/releases/download/${COMPOSE_VERSION}/docker-compose-linux-x86_64" \
        -o "$plugins/docker-compose"; \
    chmod +x /usr/local/bin/docker "$plugins/docker-compose"; \
    docker compose version

WORKDIR /app

COPY engine/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY engine/tessera ./tessera
COPY runners/live/run.py ./run.py

CMD ["python", "run.py"]
