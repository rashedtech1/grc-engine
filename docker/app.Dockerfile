# syntax=docker/dockerfile:1.7
# grc-engine application image (portal, worker, beat, CLI).
# - multi-stage: build tools never reach the runtime image
# - runs as non-root uid 10001, designed for a read-only root filesystem
ARG PYTHON_IMAGE=python:3.12-slim-bookworm

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /src
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY pyproject.toml README.md ./
COPY grc_engine ./grc_engine
RUN pip install --upgrade pip setuptools wheel && pip install . && \
    find /opt/venv -name '__pycache__' -prune -exec rm -rf {} +

FROM ${PYTHON_IMAGE} AS runtime
LABEL org.opencontainers.image.title="grc-engine" \
      org.opencontainers.image.description="Continuous compliance and audit-evidence automation"
RUN apt-get update && \
    apt-get install -y --no-install-recommends tini libmagic1 && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 grc && \
    useradd --uid 10001 --gid grc --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin grc && \
    install -d -o grc -g grc -m 0750 /var/lib/grc-engine /var/lib/grc-engine/evidence /var/lib/grc-engine/uploads && \
    install -d -o root -g grc -m 0750 /etc/grc-engine
COPY --from=build /opt/venv /opt/venv
COPY config/grc-engine.example.yaml config/redaction.yaml /etc/grc-engine/
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random
WORKDIR /tmp
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["/usr/bin/tini", "--", "grc-engine"]
CMD ["portal", "serve"]
