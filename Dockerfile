# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    MIRAGE_TARGET_HOST=0.0.0.0 \
    MIRAGE_TARGET_PORT=8080 \
    MIRAGE_ADMIN_HOST=0.0.0.0 \
    MIRAGE_ADMIN_PORT=9090 \
    MIRAGE_SCENARIO_PATH=/app/scenarios/nexacloud_finops.yaml \
    MIRAGE_DB_PATH=/app/data/mirage.db \
    MIRAGE_LLM_ENABLED=false \
    MIRAGE_DIRECTOR_LLM_ENABLED=false \
    MIRAGE_PROTOCOLS_ENABLED=false

RUN groupadd --system --gid 1000 mirage \
    && useradd --system --uid 1000 --gid mirage --home /app --shell /usr/sbin/nologin mirage

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY scenarios ./scenarios
COPY scripts ./scripts

RUN mkdir -p /app/data /app/artifacts \
    && chown -R mirage:mirage /app

USER mirage

EXPOSE 8080 9090

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"

ENTRYPOINT ["python", "-m", "mirage"]
CMD ["run"]
