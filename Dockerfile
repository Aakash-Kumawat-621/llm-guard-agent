FROM golang:1.24.4-bookworm@sha256:10f549dc8489597aa7ed2b62008199bb96717f52a8e8434ea035d5b44368f8a6 AS go-builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY config/rules.yaml ./config/rules.yaml
RUN test -z "$(gofmt -l ./cmd ./internal)" \
    && go test ./...
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/llm-guard-agent ./cmd

FROM python:3.12-slim-bookworm@sha256:d50fb7611f86d04a3b0471b46d7557818d88983fc3136726336b2a4c657aa30b AS runtime

LABEL org.opencontainers.image.title="LLM Guard Agent" \
      org.opencontainers.image.description="Local security gateway for OpenAI-compatible LLM applications" \
      org.opencontainers.image.source="https://github.com/Du-professor/llm-guard-agent" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates tini \
    && rm -rf /var/lib/apt/lists/*

COPY database/requirements-runtime.txt /tmp/requirements-runtime.txt
RUN python -m pip install --no-cache-dir --requirement /tmp/requirements-runtime.txt \
    && rm -f /tmp/requirements-runtime.txt

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin app \
    && mkdir -p /app/config /app/database /app/docker /app/internal/web/templates /app/logs \
    && chown -R app:app /app

WORKDIR /app
COPY --from=go-builder --chown=app:app /out/llm-guard-agent /app/llm-guard-agent
COPY --chown=app:app config/config.example.yaml /app/config/config.yaml
COPY --chown=app:app config/rules.yaml /app/config/rules.yaml
COPY --chown=app:app internal/web/templates /app/internal/web/templates
COPY --chown=app:app database/content_guard_service.py /app/database/content_guard_service.py
COPY --chown=app:app database/content_guard.onnx /app/database/content_guard.onnx
COPY --chown=app:app database/hf_cache /app/database/hf_cache
COPY --chown=app:app database/labels.txt /app/database/labels.txt
COPY --chown=app:app --chmod=0555 docker/entrypoint.sh /app/docker/entrypoint.sh

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LLM_GUARD_CONFIG=/app/config/config.yaml \
    LLM_GUARD_LISTEN=:1079 \
    LLM_GUARD_WEB_LISTEN=:8888 \
    LLM_GUARD_ONNX_URL=http://127.0.0.1:8081/predict \
    LLM_GUARD_ONNX_HEALTH_URL=http://127.0.0.1:8081/health \
    LLM_GUARD_RULES_FILE=/app/config/rules.yaml

USER app

EXPOSE 1079 8888

HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:1079/healthz', timeout=3).read()"]

ENTRYPOINT ["/usr/bin/tini", "--", "/app/docker/entrypoint.sh"]
