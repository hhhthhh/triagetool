# Main application image for triagetool (Web GUI + CLI + local analysis plugins + Docker-out-of-Docker sandbox client).
#
# Build:
#   docker build -t triagetool:latest .
# Run:
#   docker compose up -d --build
#
# Security note:
# - Default user is root so optional `/var/run/docker.sock` mounting works across hosts with arbitrary docker GIDs.
# - For hardened deployments without local Docker sandboxes, run with `user: "10001:10001"`, `read_only: true`,
#   and `cap_drop: [ALL]` (see deploy/portainer/stack-hardened.yml).

FROM docker:27-cli AS docker-cli

FROM python:3.12-slim

LABEL org.opencontainers.image.title="triagetool" \
      org.opencontainers.image.description="Artifact-agnostic cybersecurity triage, zero-egress FakeNet sandbox, offline forensics, and IR Case Workspace" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TRIAGETOOL_IN_CONTAINER=1 \
    TRIAGETOOL_HOST=0.0.0.0 \
    TRIAGETOOL_PORT=8765 \
    TRIAGETOOL_CONFIG=/data/config/config.json \
    TRIAGETOOL_SCORING_WEIGHTS=/data/config/scoring_weights.json \
    TRIAGETOOL_CACHE=/data/cache/cache.db \
    TRIAGETOOL_PCAP_DIR=/data/pcaps \
    TRIAGETOOL_SANDBOX_TMPDIR=/data/sandbox \
    TRIAGETOOL_PLUGINS_DIR=/data/plugins \
    TRIAGETOOL_YARA_DIR=/data/yara

# Copy only the static Docker CLI (+ buildx plugin) so triagetool can build & launch
# sibling hardened sandbox containers over a mounted /var/run/docker.sock without shipping a daemon.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx

# Install lightweight local CLI inspection plugins (file, readelf/objdump, pdfinfo/pdftotext, exiftool, dig, whois, 7z, yara)
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        file \
        binutils \
        poppler-utils \
        libimage-exiftool-perl \
        dnsutils \
        whois \
        p7zip-full \
        yara \
    && rm -rf /var/lib/apt/lists/*

# Pre-create non-root user (used by hardened/no-docker-sock stack) and persistent /data tree
RUN groupadd --gid 10001 triagetool \
    && useradd --uid 10001 --gid 10001 --home-dir /data --no-create-home --shell /usr/sbin/nologin triagetool \
    && mkdir -p /data/config /data/cache /data/pcaps /data/sandbox /data/plugins /data/yara \
    && chown -R 10001:10001 /data \
    && chmod -R 0775 /data

WORKDIR /app

COPY pyproject.toml README.md ./
COPY triagetool ./triagetool

# Pure stdlib project (zero external PyPI runtime dependencies)
RUN pip install --no-cache-dir --no-deps . \
    && rm -rf /root/.cache \
    && python3 -c "import pathlib, triagetool; p = pathlib.Path(triagetool.__file__).parent; req = ['gui/static/index.html', 'gui/static/app.js', 'gui/static/styles.css', 'sandboxes/Dockerfile.linux', 'sandboxes/Dockerfile.wine', 'sandboxes/Dockerfile.pcap', 'sandboxes/sinkhole.py', 'sandboxes/start_fakenet.sh']; missing = [r for r in req if not (p / r).is_file()]; assert not missing, f'Missing packaged assets: {missing}'"

VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os, urllib.request; port = os.environ.get('TRIAGETOOL_PORT', '8765'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)" || exit 1

ENTRYPOINT ["triagetool"]
CMD ["serve", "--no-browser"]
