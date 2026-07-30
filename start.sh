#!/bin/bash
# LLM-GUARD 一键启动脚本

set -e

WORKSPACE="${LLM_GUARD_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
CONDA_ENV="${LLM_GUARD_CONDA_ENV:-llm_env}"
ONNX_HOST="${LLM_GUARD_ONNX_HOST:-127.0.0.1}"
ONNX_PORT="${LLM_GUARD_ONNX_PORT:-8081}"
ONNX_HEALTH_URL="${LLM_GUARD_ONNX_HEALTH_URL:-http://127.0.0.1:${ONNX_PORT}/health}"
LOG_DIR="$WORKSPACE/logs"
ONNX_LOG="$LOG_DIR/onnx_service.log"
AGENT_LOG="$LOG_DIR/agent.log"

mkdir -p "$LOG_DIR"

# 激活 conda 环境
CONDA_INIT="${CONDA_INIT:-/opt/conda/etc/profile.d/conda.sh}"
if [ ! -f "$CONDA_INIT" ]; then
    echo "[!] 未找到 conda 初始化脚本: $CONDA_INIT"
    exit 1
fi
source "$CONDA_INIT"
conda activate "$CONDA_ENV"

# 停止旧进程（如有残留）
echo "[*] 清理旧进程..."
pkill -f "uvicorn content_guard_service" 2>/dev/null || true
pkill -f "cmd/llm-guard-agent" 2>/dev/null || true
sleep 1

# 启动 ONNX / FastAPI 服务（后台）
echo "[*] 启动 ONNX 预测服务（${ONNX_HOST}:${ONNX_PORT}）..."
cd "$WORKSPACE/database"
nohup uvicorn content_guard_service:app --host "$ONNX_HOST" --port "$ONNX_PORT" \
    > "$ONNX_LOG" 2>&1 &
ONNX_PID=$!
echo "    PID: $ONNX_PID  日志: $ONNX_LOG"

# 等待 ONNX 服务就绪
echo "[*] 等待 ONNX 服务就绪..."
for i in $(seq 1 30); do
    if curl -sf "$ONNX_HEALTH_URL" > /dev/null 2>&1; then
        echo "    ONNX 服务已就绪 ✓"
        break
    fi
    sleep 1
    if [ $i -eq 30 ]; then
        echo "[!] ONNX 服务 30 秒内未响应，请检查 $ONNX_LOG"
    fi
done

# 编译并启动 Go 代理（前台）
echo "[*] 编译 Go 代理..."
cd "$WORKSPACE/cmd"
go build -o llm-guard-agent main.go
echo "    编译成功 ✓"

echo "[*] 启动 Go 代理..."
echo "    日志同步输出到终端，Ctrl+C 退出（ONNX 服务将继续运行）"
echo "────────────────────────────────────────────────────────────"
cd "$WORKSPACE"
exec ./cmd/llm-guard-agent 2>&1 | tee -a "$AGENT_LOG"
