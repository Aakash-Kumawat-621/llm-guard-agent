#!/bin/sh
set -eu

umask 077

if [ -z "${LLM_GUARD_MODEL_URL:-}" ]; then
    echo "LLM_GUARD_MODEL_URL is required." >&2
    exit 64
fi

if [ -z "${LLM_GUARD_DASHBOARD_TOKEN:-}" ]; then
    echo "LLM_GUARD_DASHBOARD_TOKEN is required." >&2
    exit 64
fi

if [ ! -r /app/database/content_guard.onnx ]; then
    echo "The ONNX model is missing from the image." >&2
    exit 66
fi

mkdir -p /app/logs /tmp/llm-guard-uploads
chmod 0700 /tmp/llm-guard-uploads
if ! chmod 0700 /app/logs 2>/dev/null || [ ! -w /app/logs ]; then
    echo "The log directory must be writable by container UID 10001." >&2
    exit 73
fi

onnx_pid=""
agent_pid=""

cleanup() {
    if [ -n "$agent_pid" ]; then
        kill -TERM "$agent_pid" 2>/dev/null || true
    fi
    if [ -n "$onnx_pid" ]; then
        kill -TERM "$onnx_pid" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
}

trap 'cleanup; exit 143' TERM INT

cd /app/database
python content_guard_service.py &
onnx_pid=$!

ready=0
for _ in $(seq 1 60); do
    if ! kill -0 "$onnx_pid" 2>/dev/null; then
        echo "ONNX service exited before becoming ready." >&2
        cleanup
        exit 1
    fi
    if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/health', timeout=1).read()" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done

if [ "$ready" -ne 1 ]; then
    echo "ONNX service did not become ready within 60 seconds." >&2
    cleanup
    exit 1
fi

cd /app
/app/llm-guard-agent &
agent_pid=$!

while kill -0 "$onnx_pid" 2>/dev/null && kill -0 "$agent_pid" 2>/dev/null; do
    sleep 1
done

echo "A managed service exited unexpectedly." >&2
cleanup
exit 1
