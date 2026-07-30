#!/bin/bash
set -euo pipefail

umask 077

WORKSPACE="${LLM_GUARD_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
CONDA_ENV="${LLM_GUARD_CONDA_ENV:-llm_env}"
ONNX_PORT="${LLM_GUARD_ONNX_PORT:-8081}"
ONNX_URL="${LLM_GUARD_ONNX_URL:-http://127.0.0.1:${ONNX_PORT}/predict}"
ONNX_HEALTH_URL="${LLM_GUARD_ONNX_HEALTH_URL:-http://127.0.0.1:${ONNX_PORT}/health}"
LOG_DIR="$WORKSPACE/logs"
ONNX_LOG="$LOG_DIR/onnx_service.log"
AGENT_LOG="$LOG_DIR/agent.log"
ONNX_PID=""

mkdir -p "$LOG_DIR"

cleanup() {
    if [ -n "$ONNX_PID" ]; then
        kill -TERM "$ONNX_PID" 2>/dev/null || true
        wait "$ONNX_PID" 2>/dev/null || true
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

CONDA_INIT="${CONDA_INIT:-/opt/conda/etc/profile.d/conda.sh}"
if [ ! -f "$CONDA_INIT" ]; then
    echo "Conda initialization script not found." >&2
    exit 1
fi

# shellcheck disable=SC1090
source "$CONDA_INIT"
conda activate "$CONDA_ENV"

export LLM_GUARD_ONNX_URL="$ONNX_URL"
export LLM_GUARD_ONNX_HEALTH_URL="$ONNX_HEALTH_URL"

cd "$WORKSPACE/database"
LLM_GUARD_ONNX_PORT="$ONNX_PORT" \
    nohup python content_guard_service.py >"$ONNX_LOG" 2>&1 &
ONNX_PID=$!

for attempt in $(seq 1 30); do
    if curl --fail --silent "$ONNX_HEALTH_URL" >/dev/null 2>&1; then
        break
    fi
    if ! kill -0 "$ONNX_PID" 2>/dev/null; then
        echo "ONNX service exited before becoming ready." >&2
        exit 1
    fi
    if [ "$attempt" -eq 30 ]; then
        echo "ONNX service did not become ready within 30 seconds." >&2
        exit 1
    fi
    sleep 1
done

cd "$WORKSPACE"
go build -o cmd/llm-guard-agent ./cmd
set +e
./cmd/llm-guard-agent 2>&1 | tee -a "$AGENT_LOG"
status="${PIPESTATUS[0]}"
set -e
exit "$status"
