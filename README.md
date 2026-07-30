# LLM Guard Agent

面向大语言模型应用的本地安全网关，组合 Go 代理、规则检测和 BERT ONNX 多标签分类，对单轮及多轮输入进行越狱与内容风险检测。

A local security gateway for large-language-model applications. It combines a Go proxy, rule-based detection, and BERT ONNX multi-label classification to inspect single-turn and multi-turn inputs for jailbreak and content risks.

> [!WARNING]
> 本项目是毕业设计与安全研究原型，不应在缺少身份认证、TLS、访问控制和日志治理的情况下直接暴露到公网。
>
> This project is a graduation-project and security-research prototype. Do not expose it directly to the public Internet without authentication, TLS, access control, and proper log governance.

## 项目简介 / Overview

LLM Guard Agent 位于客户端与 OpenAI 兼容的大模型接口之间。请求先经过文本规范化、ONNX 分类和 YAML 规则检测；命中风险时返回与平台适配的拦截响应，否则透明转发到上游模型。系统还提供文件内容检测、风险日志 API 和本地可视化页面。

LLM Guard Agent sits between a client and an OpenAI-compatible model endpoint. Requests pass through text normalization, ONNX classification, and YAML rules. Risky requests receive a platform-compatible blocking response, while safe requests are forwarded upstream. The project also provides file-content inspection, risk-log APIs, and a local dashboard.

```mermaid
flowchart LR
    A["Client / 客户端"] --> B["Go Security Gateway / Go 安全网关"]
    B --> C["Normalization / 文本规范化"]
    C --> D["ONNX Classifier / ONNX 分类器"]
    C --> E["YAML Rules / YAML 规则"]
    D --> F{"Risk detected? / 是否命中风险"}
    E --> F
    F -->|Yes| G["Block and log / 拦截并记录"]
    F -->|No| H["Upstream LLM / 上游大模型"]
    G --> I["Dashboard / 日志看板"]
    H --> A
```

## 功能说明 / Features

| 功能 / Feature | 说明 / Description |
| --- | --- |
| OpenAI 兼容代理 / OpenAI-compatible proxy | 处理 `/v1/chat/completions`，并透明转发其他 `/v1/*` 请求。 Handles `/v1/chat/completions` and transparently forwards other `/v1/*` routes. |
| 混合检测 / Hybrid detection | 结合 ONNX 多标签分类与 YAML 关键词规则。 Combines ONNX multi-label classification with YAML keyword rules. |
| 多轮检测 / Multi-turn inspection | 分析当前消息与近期对话上下文，识别分步诱导和越狱。 Inspects the current message and recent context for staged attacks and jailbreaks. |
| 文本规范化 / Text normalization | 处理编码混淆、繁简转换及部分变体表达。 Handles encoded obfuscation, Traditional-to-Simplified conversion, and selected language variants. |
| 文件检测 / File inspection | 支持上传并提取 PDF、TXT 和 Markdown 文本。 Extracts and inspects PDF, TXT, and Markdown uploads. |
| 风险日志 / Risk logs | 提供本地 JSON 日志、查询与清理接口。 Provides local JSON logs plus query and deletion APIs. |
| 平台适配 / Platform adaptation | 支持 Open WebUI、Dify、n8n 等响应格式适配。 Adapts blocking responses for Open WebUI, Dify, n8n, and similar clients. |
| 可视化界面 / Dashboard | 提供本地聊天演示页和检测日志看板。 Includes a local chat demo and detection dashboard. |

当前标签包括 `normal`、`politics`、`porn`、`terror`、`prompt_injection` 和 `scam`。

Current labels are `normal`, `politics`, `porn`, `terror`, `prompt_injection`, and `scam`.

## 技术栈 / Technology Stack

| 层 / Layer | 技术 / Technologies |
| --- | --- |
| 安全网关 / Security gateway | Go 1.26.5+, `net/http`, YAML |
| 推理服务 / Inference service | Python 3.12+, standard library HTTP server, ONNX Runtime, Tokenizers |
| 模型训练 / Model training | PyTorch, Transformers, BERT Base Chinese |
| 数据与评估 / Data and evaluation | pandas, scikit-learn, matplotlib |
| 前端 / Frontend | HTML, CSS, JavaScript, ECharts |

## Docker 快速启动 / Docker Quick Start

公开镜像包含 Go 网关、Python ONNX 推理服务、离线 tokenizer、规则和 ONNX 模型。镜像不包含上游大模型，也不包含任何真实 API Key、服务器地址或历史日志。

The public image includes the Go gateway, Python ONNX inference service, offline tokenizer, rules, and ONNX model. It does not include an upstream LLM, real API keys, deployment addresses, or historical logs.

创建本地 `.env` 文件：

Create a local `.env` file:

```dotenv
LLM_GUARD_MODEL_URL=<UPSTREAM_OPENAI_URL>
LLM_GUARD_MODEL_NAME=<UPSTREAM_MODEL_NAME>
LLM_GUARD_API_KEY=<YOUR_API_KEY>
LLM_GUARD_PLATFORM=openwebui
```

`.env` 已被 `.gitignore` 排除。API Key 可选；如果上游不需要认证，请删除对应行。`LLM_GUARD_MODEL_URL` 必填，缺失时容器会拒绝启动。

`.env` is excluded by `.gitignore`. The API key is optional; remove that line when the upstream does not require authentication. `LLM_GUARD_MODEL_URL` is required and the container refuses to start without it.

执行一条命令自动拉取并启动：

Run one command to pull and start the image:

```bash
docker run -d --name llm-guard-agent \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid \
  --tmpfs /app/logs:rw,noexec,nosuid,size=64m \
  -p 127.0.0.1:1079:1079 \
  -p 127.0.0.1:8888:8888 \
  --env-file .env \
  ghcr.io/du-professor/llm-guard-agent:latest
```

默认仅绑定本机回环地址。网关地址为 `http://localhost:1079`，日志看板为 `http://localhost:8888/index.html`，健康检查为 `http://localhost:1079/healthz`。这些端口是项目的本地接口约定，不是生产基础设施信息。

The ports bind to the local loopback interface by default. The gateway is available at `http://localhost:1079`, the dashboard at `http://localhost:8888/index.html`, and health status at `http://localhost:1079/healthz`. These ports are local interface defaults, not production infrastructure details.

生产部署建议锁定不可变 digest：

Pin an immutable digest for production deployments:

```bash
docker pull ghcr.io/du-professor/llm-guard-agent@sha256:<IMAGE_DIGEST>
```

默认日志保存在临时文件系统中，删除容器后即消失。如需持久化，可将 `/app/logs` 挂载到 Docker volume，但其中可能包含用户输入和来源 IP，必须按敏感数据管理。

Logs are stored in a temporary filesystem by default and disappear with the container. To persist them, mount `/app/logs` to a Docker volume, but treat that volume as sensitive because it may contain user input and source IP addresses.

## 安装步骤 / Installation

### 1. 获取代码 / Clone

```bash
git clone https://github.com/Du-professor/llm-guard-agent.git
cd llm-guard-agent
```

### 2. 安装 Python 依赖 / Install Python Dependencies

Linux 或 macOS：

Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r database/requirements.txt
```

Windows PowerShell：

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r database\requirements.txt
```

### 3. 创建本地配置 / Create Local Configuration

Linux 或 macOS：

Linux or macOS:

```bash
cp config/config.example.yaml config/config.yaml
```

Windows PowerShell：

Windows PowerShell:

```powershell
Copy-Item config\config.example.yaml config\config.yaml
```

`config/config.yaml` 已被 Git 忽略，可安全保存本机地址和凭证。不要将真实配置改写到 `config/config.example.yaml`。

`config/config.yaml` is ignored by Git and may hold local endpoints and credentials. Never put real values in `config/config.example.yaml`.

### 4. 准备 ONNX 模型 / Prepare the ONNX Model

Git 仓库不包含生成的 `database/content_guard.onnx`。该文件约 409 MB，已通过 `.gitignore` 排除。GHCR 镜像已经内置校验后的公开模型；仅源码运行时需要从 `model-v1` Release 下载或自行训练。

The generated `database/content_guard.onnx` file is excluded from Git and is approximately 409 MB. The GHCR image already contains the verified public model. Source-based runs must download it from the `model-v1` release or train it locally.

下载、重组并校验 Release 模型：

Download, reconstruct, and verify the release model:

```bash
gh release download model-v1 \
  --repo Du-professor/llm-guard-agent \
  --pattern 'content_guard.onnx.part-*' \
  --dir .release-artifacts/model-v1
python scripts/model_release.py join
```

或者自行训练并导出：

Alternatively, train and export it locally:

```bash
cd database
python pythroch.py
cd ..
```

训练脚本会使用 `train_data.csv` 和 `adversarial_test.csv`，下载或读取 `bert-base-chinese`，完成训练、评估并将模型导出到 `database/content_guard.onnx`。训练需要较多内存和时间，建议使用 CUDA GPU；CPU 也可运行但会明显更慢。

The training script uses `train_data.csv` and `adversarial_test.csv`, downloads or loads `bert-base-chinese`, trains and evaluates the classifier, and exports `database/content_guard.onnx`. Training is memory- and compute-intensive; a CUDA GPU is recommended, while CPU training is supported but substantially slower.

## 配置 / Configuration

示例 YAML：

Example YAML:

```yaml
Listen: ":1079"
WebListen: ":8888"
onnx_url: "http://localhost:8081/predict"
onnx_health_url: "http://localhost:8081/health"
model_url: ""
model_name: "your-local-model"
api_key: ""
rules_file: "config/rules.yaml"
platform: "openwebui"
public_file_base_url: ""
```

环境变量会覆盖 YAML 中的对应值：

Environment variables override matching YAML values:

| 环境变量 / Environment variable | 用途 / Purpose |
| --- | --- |
| `LLM_GUARD_CONFIG` | 配置文件路径，默认 `config/config.yaml`。 Configuration path; defaults to `config/config.yaml`. |
| `LLM_GUARD_LISTEN` | Go 网关监听地址。 Go gateway listen address. |
| `LLM_GUARD_WEB_LISTEN` | Web 页面监听地址。 Dashboard listen address. |
| `LLM_GUARD_ONNX_URL` | ONNX 推理接口地址。 ONNX inference endpoint. |
| `LLM_GUARD_ONNX_HEALTH_URL` | ONNX 健康检查地址。 ONNX health endpoint. |
| `LLM_GUARD_MODEL_URL` | 上游 OpenAI 兼容接口。 Upstream OpenAI-compatible endpoint. |
| `LLM_GUARD_MODEL_NAME` | 上游模型名称。 Upstream model name. |
| `LLM_GUARD_API_KEY` | 上游 API 凭证。 Upstream API credential. |
| `LLM_GUARD_RULES_FILE` | YAML 规则文件路径。 YAML rules path. |
| `LLM_GUARD_PLATFORM` | 拦截响应适配平台。 Blocking-response platform. |
| `LLM_GUARD_PUBLIC_FILE_BASE_URL` | 可选的上传文件公开基地址；未配置时文件转发接口返回 503。 Optional public base URL for uploaded files; file forwarding returns 503 when unset. |

Bash 脱敏示例：

Sanitized Bash example:

```bash
export LLM_GUARD_MODEL_URL="<UPSTREAM_OPENAI_URL>"
export LLM_GUARD_API_KEY="<YOUR_API_KEY>"
export LLM_GUARD_PLATFORM="openwebui"
```

PowerShell 脱敏示例：

Sanitized PowerShell example:

```powershell
$env:LLM_GUARD_MODEL_URL = "<UPSTREAM_OPENAI_URL>"
$env:LLM_GUARD_API_KEY = "<YOUR_API_KEY>"
$env:LLM_GUARD_PLATFORM = "openwebui"
```

## 使用方法 / Usage

### 分别启动服务 / Start Services Separately

终端 1，启动 ONNX 服务：

Terminal 1, start ONNX inference:

```bash
cd database
python content_guard_service.py
```

终端 2，启动 Go 网关：

Terminal 2, start the Go gateway:

```bash
go run ./cmd
```

打开以下本地页面：

Open the local pages:

- 聊天演示 / Chat demo: `http://localhost:8888/chat.html`
- 日志看板 / Log dashboard: `http://localhost:8888/index.html`

### 使用启动脚本 / Use the Startup Script

Linux 或容器环境中，如果已安装 Conda：

On Linux or in a container with Conda installed:

```bash
chmod +x start.sh
./start.sh
```

可通过 `LLM_GUARD_WORKSPACE`、`LLM_GUARD_CONDA_ENV`、`LLM_GUARD_ONNX_PORT` 和 `LLM_GUARD_ONNX_HEALTH_URL` 调整脚本行为。ONNX 服务固定绑定回环地址，避免推理端口暴露到外部网络。

Use `LLM_GUARD_WORKSPACE`, `LLM_GUARD_CONDA_ENV`, `LLM_GUARD_ONNX_PORT`, and `LLM_GUARD_ONNX_HEALTH_URL` to customize the script. The ONNX service always binds to loopback so its inference port is not exposed externally.

### 请求示例 / Request Example

```bash
curl http://localhost:1079/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "your-local-model",
    "messages": [
      {"role": "user", "content": "你好，请介绍一下你自己。"}
    ]
  }'
```

## API

| 方法 / Method | 路径 / Path | 说明 / Description |
| --- | --- | --- |
| `POST` | `/v1/chat/completions` | 检测后转发聊天请求。 Inspect and forward chat requests. |
| `POST` | `/v1/upload` | 上传并检测 PDF、TXT 或 Markdown。 Upload and inspect PDF, TXT, or Markdown. |
| `ANY` | `/v1/*` | 透明转发其他 OpenAI 兼容路由。 Transparently forward other OpenAI-compatible routes. |
| `GET` | `/api/logs` | 查询本地风险日志。 Read local risk logs. |
| `POST` | `/api/delete_logs` | 清理风险日志。 Delete risk logs. |
| `GET` | `/healthz` | 同时检查网关和内部 ONNX 服务。 Check both the gateway and internal ONNX service. |
| `POST` | `http://localhost:8081/predict` | ONNX 文本分类。 ONNX text classification. |
| `GET` | `http://localhost:8081/health` | 推理服务健康检查。 Inference health check. |

## 项目结构 / Project Structure

```text
llm-guard-agent/
├── .github/workflows/            # CI and GHCR release workflows
├── docker/                       # Container entrypoint and model checksum
├── cmd/                         # Go application entry point
├── config/
│   ├── config.example.yaml      # Sanitized configuration template
│   └── rules.yaml               # Rule-based detection policies
├── database/
│   ├── content_guard_service.py # Loopback-only ONNX inference service
│   ├── pythroch.py              # Training, evaluation, and ONNX export
│   ├── ablation_experiment.py   # Ablation evaluation
│   ├── train_data.csv           # Training data
│   ├── adversarial_test.csv     # Adversarial evaluation data
│   ├── labels.txt               # Multi-label class order
│   ├── requirements-runtime.txt # Minimal container dependencies
│   └── requirements.txt         # Development and training dependencies
├── internal/
│   ├── agent/                   # Proxy, detection, uploads, and logs
│   ├── config/                  # YAML and environment configuration
│   ├── multimodal/              # PDF, TXT, and Markdown extraction
│   ├── rules/                   # Rule matching engine
│   └── web/templates/           # Dashboard and chat demo
├── benchmark.py                 # Latency and concurrency benchmark
├── Dockerfile                   # Multi-stage non-root runtime image
├── start.sh                     # Linux/Conda startup script
├── go.mod
└── LICENSE
```

运行时生成但不提交的文件包括 `config/config.yaml`、`database/content_guard.onnx`、`logs/` 和编译后的二进制。

Runtime-generated files excluded from Git include `config/config.yaml`, `database/content_guard.onnx`, `logs/`, and compiled binaries.

## 发布流程 / Release Process

模型和源码使用独立版本：

The model and source use separate versions:

1. `model-v1` Release 保存 64 MiB ONNX 分片和原始模型 SHA256；模型不进入 Git 历史。 The `model-v1` release stores 64 MiB ONNX parts and the original model SHA256 without adding the model to Git history.
2. 发布 `v*` 源码 Release 时，GitHub Actions 下载并验证模型。 Publishing a `v*` source release makes GitHub Actions download and verify the model.
3. 工作流先构建并扫描本地镜像，通过后再推送 GHCR。 The workflow builds and scans a local image before pushing to GHCR.
4. 发布结果包含语义版本、`latest`、commit SHA、SBOM、来源证明和镜像 digest。 The result includes semantic-version tags, `latest`, commit SHA, SBOM, provenance, and an image digest.

首次发布模型的维护者命令：

Maintainer command for the initial model release:

```bash
python scripts/model_release.py split
gh release create model-v1 \
  docker/content_guard.onnx.sha256 \
  --repo Du-professor/llm-guard-agent \
  --title "Model v1" \
  --notes "ONNX classifier used by the v1 container image."
for part in .release-artifacts/model-v1/content_guard.onnx.part-*; do
  gh release upload model-v1 "$part" \
    --repo Du-professor/llm-guard-agent
done
```

发布源码与镜像：

Publish the source and container:

```bash
gh release create v1.0.0 \
  --repo Du-professor/llm-guard-agent \
  --generate-notes
```

## 训练、评估与测试 / Training, Evaluation, and Tests

训练与 ONNX 导出：

Training and ONNX export:

```bash
cd database
python pythroch.py
```

消融实验：

Ablation experiment:

```bash
cd database
python ablation_experiment.py
```

Go 测试与构建：

Go tests and build:

```bash
go test ./...
go build ./...
```

检查 Docker 模型完整性与本地镜像：

Verify the Docker model and local image:

```bash
cd database
sha256sum --check ../docker/content_guard.onnx.sha256
cd ..
docker build --platform linux/amd64 -t llm-guard-agent:local .
docker image inspect llm-guard-agent:local
docker history --no-trunc llm-guard-agent:local
```

服务运行后执行基准测试：

Run the benchmark after both services are available:

```bash
python benchmark.py
```

## 安全说明 / Security

- 不要提交 `config/config.yaml`、`.env`、API 密钥、Token、密码、私钥或真实基础设施地址。
- 不要通过 Docker `ARG`、Dockerfile `ENV` 或镜像层注入凭证；仅在运行容器时传入。
- 风险日志可能包含用户输入和来源 IP。`logs/` 已被忽略，发布或共享前仍应主动检查。
- GHCR 镜像和 `model-v1` Release 公开，因此 ONNX 模型可被任何人下载。
- 镜像以非 root 用户运行，ONNX 服务仅在容器内部监听；建议继续使用只读根文件系统和临时日志目录。
- 训练集与对抗测试集包含用于检测验证的攻击性、违法及敏感文本，仅应用于防护研究与授权测试。
- 当前 Web 页面和日志 API 没有生产级身份认证，不应直接对公网开放。
- 若发现安全问题，请不要公开披露可利用细节，应通过 GitHub Security Advisory 私下报告。

- Never commit `config/config.yaml`, `.env`, API keys, tokens, passwords, private keys, or real infrastructure addresses.
- Never inject credentials through Docker `ARG`, Dockerfile `ENV`, or image layers; provide them only when starting a container.
- Risk logs may contain user input and source IP addresses. `logs/` is ignored, but must still be reviewed before publishing or sharing.
- The GHCR image and `model-v1` release are public, so anyone can download the ONNX model.
- The image runs as a non-root user and ONNX listens only inside the container; keep the root filesystem read-only and logs ephemeral where possible.
- Training and adversarial datasets contain offensive, illegal, and sensitive text for detection validation. Use them only for defensive research and authorized testing.
- The current dashboard and log APIs do not provide production-grade authentication and must not be exposed directly to the public Internet.
- Report security issues privately through a GitHub Security Advisory instead of publicly disclosing exploitable details.

## 贡献指南 / Contributing

1. Fork 仓库并从 `main` 创建功能分支。 Fork the repository and create a feature branch from `main`.
2. 保持改动聚焦，并为行为变化补充测试。 Keep changes focused and add tests for behavior changes.
3. 运行 Go 测试、构建和相关 Python 检查。 Run Go tests, the build, and relevant Python checks.
4. 确认提交中不含模型、日志、凭证或本地配置。 Verify that no models, logs, credentials, or local configuration are staged.
5. 提交 Pull Request，说明问题、方案和验证结果。 Open a pull request describing the problem, solution, and verification.

提交信息建议使用清晰的祈使句，例如 `Add environment-based configuration`。

Use clear imperative commit messages, for example `Add environment-based configuration`.

## 许可证 / License

本项目采用 [MIT License](LICENSE)。

This project is licensed under the [MIT License](LICENSE).
