# LLM Guard Agent

面向 OpenAI 兼容大模型应用的本地安全网关。项目组合 Go 代理、YAML 规则检测与 BERT ONNX 多标签分类，对单轮、多轮和文件输入进行越狱与内容风险检测。

A local security gateway for OpenAI-compatible LLM applications. It combines a Go proxy, YAML rules, and BERT ONNX multi-label classification to inspect single-turn, multi-turn, and file inputs for jailbreak and content risks.

## 项目简介 / Overview

LLM Guard Agent 部署在客户端和上游模型之间。聊天请求先经过文本规范化、ONNX 分类和规则检测；命中风险时返回兼容 OpenAI 的拦截响应，否则转发至用户配置的上游接口。项目同时提供受 Basic Auth 保护的聊天演示和风险日志看板。

LLM Guard Agent sits between clients and an upstream model. Chat requests pass through text normalization, ONNX classification, and rule inspection. Risky requests receive an OpenAI-compatible blocking response; safe requests are forwarded to the user-configured upstream endpoint. A Basic-Auth-protected chat demo and risk dashboard are included.

### 系统架构 / System architecture

下图展示客户端适配、Go 代理网关、六阶段检测流水线、ONNX 推理服务、
YAML 规则库、审计日志和鉴权看板之间的关系。图中 ONNX 端口 `8001`
为早期示意值；当前默认配置使用仅监听回环地址的 `8081`，且不对外发布。

The diagram shows how client adapters, the Go proxy, the six-stage detection
pipeline, the ONNX inference service, YAML rules, audit logs, and the
authenticated dashboard work together. The `8001` ONNX port shown in the
diagram is an earlier illustrative value. The current default is loopback-only
`8081`, which is not published externally.

![LLM Guard Agent system architecture showing client adapters, the Go gateway, the detection pipeline, ONNX inference, rules, logs, and the dashboard](docs/images/llm-guard-system-architecture.png)

### 请求流程 / Request flow

下方流程图概括安全网关对单次请求的规范化、混合检测、拦截或转发路径。

The following flowchart summarizes normalization, hybrid inspection, and the
block-or-forward path for one request.

```mermaid
flowchart LR
    A["Client / 客户端"] --> B["Go gateway :1079 / 安全网关"]
    B --> C["Normalization / 文本规范化"]
    C --> D["ONNX classifier / ONNX 分类"]
    C --> E["YAML rules / YAML 规则"]
    D --> F{"Risk detected? / 命中风险？"}
    E --> F
    F -->|Yes| G["Block and log / 拦截并记录"]
    F -->|No| H["Upstream LLM / 上游模型"]
    G --> I["Authenticated dashboard :8888 / 鉴权看板"]
    H --> A
```

## 功能说明 / Features

| 功能 / Feature | 说明 / Description |
| --- | --- |
| OpenAI 兼容代理 / OpenAI-compatible proxy | 检测 `/v1/chat/completions`，透明转发受限的其他 `/v1/*` 请求。 Inspects `/v1/chat/completions` and transparently forwards other restricted `/v1/*` requests. |
| 混合检测 / Hybrid detection | 组合 ONNX 多标签分类与 YAML 规则。 Combines ONNX multi-label classification with YAML rules. |
| 多轮检测 / Multi-turn inspection | 检查当前输入和近期上下文中的分步诱导与越狱行为。 Detects staged attacks and jailbreak attempts across recent context. |
| 文本规范化 / Text normalization | 处理零宽字符、编码混淆、繁简转换及部分变体表达。 Handles zero-width characters, encoded obfuscation, Traditional Chinese, and selected variants. |
| 文件检测 / File inspection | 仅接受并解析 PDF、UTF-8 TXT 和 Markdown；图片与 DOCX 返回 `415`。 Accepts only PDF, UTF-8 TXT, and Markdown; images and DOCX return `415`. |
| 远程文件防护 / Remote-file protection | 默认禁止远程抓取，仅精确允许配置的主机，并限制协议、重定向、大小和超时。 Remote fetches are denied by default and constrained by exact hosts, schemes, redirects, size, and timeout. |
| 风险日志 / Risk logs | 风险内容和来源 IP 写入权限受限的本地日志，并只通过鉴权看板访问。 Risk content and source IPs are written to permission-restricted local logs available only through the authenticated dashboard. |
| 本地化前端 / Offline frontend | Marked、DOMPurify、Highlight.js、ECharts 和字体均内置，无第三方浏览器请求。 Marked, DOMPurify, Highlight.js, ECharts, and fonts are bundled with no third-party browser requests. |

模型标签为 `normal`、`politics`、`porn`、`terror`、`prompt_injection` 和 `scam`。

Model labels are `normal`, `politics`, `porn`, `terror`, `prompt_injection`, and `scam`.

## Docker 一键启动 / Docker Quick Start

公开 GHCR 镜像包含 Go 网关、Python ONNX 服务、离线 tokenizer、规则、前端和校验后的公开模型。镜像不包含上游大模型、真实凭证、本地配置或历史日志。

The public GHCR image contains the Go gateway, Python ONNX service, offline tokenizer, rules, frontend assets, and the verified public model. It contains no upstream LLM, real credentials, local configuration, or historical logs.

### 1. 创建运行配置 / Create Runtime Configuration

```bash
cp .env.example .env
```

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

编辑 `.env` 并填写留空的必填值。下方代码块仅是脱敏格式示例，尖括号占位符不得原样使用。上游地址必须是完整的 HTTP(S) `/v1/chat/completions` 端点；看板令牌至少 16 字节，建议使用 32 字节随机值。

Edit `.env` and fill in the blank required values. The block below is a redacted format example only; do not use the angle-bracket placeholders literally. The upstream URL must be a complete HTTP(S) `/v1/chat/completions` endpoint. The dashboard token must contain at least 16 bytes; a random 32-byte value is recommended.

```dotenv
LLM_GUARD_MODEL_URL=<UPSTREAM_OPENAI_CHAT_COMPLETIONS_URL>
LLM_GUARD_MODEL_NAME=<UPSTREAM_MODEL_NAME>
LLM_GUARD_API_KEY=<YOUR_OPTIONAL_API_KEY>
LLM_GUARD_DASHBOARD_TOKEN=<GENERATE_A_RANDOM_DASHBOARD_TOKEN>
LLM_GUARD_PLATFORM=openwebui
LLM_GUARD_ALLOWED_FETCH_HOSTS=
LLM_GUARD_UPSTREAM_TIMEOUT=120s
```

生成随机看板令牌 / Generate a random dashboard token:

```bash
openssl rand -hex 32
```

`.env` 已由 `.gitignore` 排除。上游无需认证时删除 `LLM_GUARD_API_KEY` 行，不要填写空的真实凭证。

`.env` is excluded by `.gitignore`. Remove `LLM_GUARD_API_KEY` when the upstream needs no authentication; never place real credentials in committed files.

### 2. 启动 / Start

使用加固的 Compose 配置：

Use the hardened Compose configuration:

```bash
docker compose up -d
```

或直接运行：

Or run directly:

```bash
docker run -d --name llm-guard-agent \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 \
  --tmpfs /app/logs:rw,noexec,nosuid,nodev,uid=10001,gid=10001,mode=0700,size=64m \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  -p 127.0.0.1:1079:1079 \
  -p 127.0.0.1:8888:8888 \
  --env-file .env \
  ghcr.io/du-professor/llm-guard-agent:latest
```

### 3. 访问 / Access

| 地址 / URL | 用途 / Purpose |
| --- | --- |
| `http://localhost:1079/healthz` | 网关与内部 ONNX 健康检查。 Gateway and internal ONNX health check. |
| `http://localhost:8888/chat.html` | 受保护的聊天演示。 Protected chat demo. |
| `http://localhost:8888/index.html` | 受保护的风险日志看板。 Protected risk dashboard. |

浏览器会显示 Basic Auth 登录框。固定用户名为 `llm-guard`，密码是 `.env` 中的 `LLM_GUARD_DASHBOARD_TOKEN`。

The browser displays a Basic Auth prompt. Use the fixed username `llm-guard` and the `LLM_GUARD_DASHBOARD_TOKEN` value from `.env` as the password.

默认只绑定本机回环地址。`1079` 和 `8888` 是公开接口约定，不代表真实基础设施。ONNX 端口只监听容器回环地址且不发布。

Both ports bind to local loopback by default. `1079` and `8888` are public interface conventions, not real infrastructure details. The ONNX port listens only on container loopback and is not published.

需要可复现部署时锁定发布页提供的不可变摘要：

Pin the immutable digest from the release page for reproducible deployments:

```bash
docker pull ghcr.io/du-professor/llm-guard-agent@sha256:<IMAGE_DIGEST>
```

## 安装步骤 / Source Installation

### 前置条件 / Prerequisites

- Go `1.26.5+`
- Python `3.12`
- GitHub CLI，可选，用于下载模型 / GitHub CLI, optional, for model download
- Node.js `20.15.1`，仅用于重新生成或测试前端资产 / Node.js `20.15.1`, only for regenerating or testing frontend assets

### 1. 获取源码 / Clone

```bash
git clone https://github.com/Du-professor/llm-guard-agent.git
cd llm-guard-agent
```

### 2. 安装最小推理依赖 / Install Minimal Inference Dependencies

Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --no-deps --require-hashes \
  -r database/requirements-runtime.txt
```

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --no-deps --require-hashes `
  -r database\requirements-runtime.txt
```

`requirements-runtime.txt` 锁定 Python 3.12 的 Linux AMD64 与 Windows AMD64 wheel 哈希。容器发布必须使用该哈希锁文件。

`requirements-runtime.txt` pins Python 3.12 wheel hashes for Linux AMD64 and Windows AMD64. Container releases must use this hashed lock file.

### 3. 创建本地配置 / Create Local Configuration

```bash
cp config/config.example.yaml config/config.yaml
```

Windows PowerShell:

```powershell
Copy-Item config\config.example.yaml config\config.yaml
```

`config/config.yaml` 和 `.env` 均不会被 Git 跟踪。将真实值保留在这些本地文件或运行时环境变量中。

Neither `config/config.yaml` nor `.env` is tracked by Git. Keep real values in these local files or runtime environment variables.

### 4. 获取 ONNX 模型 / Obtain the ONNX Model

Git 历史不包含 `database/content_guard.onnx`。`model-v1` Release 中的七个 `content_guard.onnx.part-*` 文件是同一模型按顺序切分的分片，不是七个重复模型；前六片各 64 MiB，最后一片为剩余内容，分片哈希自然各不相同。

Git history does not contain `database/content_guard.onnx`. The seven `content_guard.onnx.part-*` assets in the `model-v1` release are sequential chunks of one model, not seven duplicate models. The first six are 64 MiB each and the final part contains the remainder, so every part has a different hash.

下载、重组并自动校验：

Download, reconstruct, and verify automatically:

```bash
gh release download model-v1 \
  --repo Du-professor/llm-guard-agent \
  --pattern 'content_guard.onnx.part-*' \
  --dir .release-artifacts/model-v1
python scripts/model_release.py join
```

最终文件信息 / Expected reconstructed file:

| 项目 / Item | 值 / Value |
| --- | --- |
| 路径 / Path | `database/content_guard.onnx` |
| 大小 / Size | `409,317,722` bytes |
| SHA256 | `5dc3f115063966f8bfff2f19ff3402381625ef383cc981d05cf51b672671488f` |

手动校验 / Manual verification:

```bash
cd database
sha256sum --check ../docker/content_guard.onnx.sha256
```

Windows PowerShell:

```powershell
(Get-FileHash database\content_guard.onnx -Algorithm SHA256).Hash.ToLowerInvariant()
```

## 配置 / Configuration

环境变量覆盖 YAML。空环境变量也会覆盖可选 YAML 值，因此可显式清除本地 API Key。

Environment variables override YAML. Empty environment variables also override optional YAML values, allowing a local API key to be explicitly cleared.

| 环境变量 / Environment variable | 必填 / Required | 用途 / Purpose |
| --- | --- | --- |
| `LLM_GUARD_CONFIG` | No | 配置文件路径，默认 `config/config.yaml`。 Configuration path; default `config/config.yaml`. |
| `LLM_GUARD_LISTEN` | No | 网关监听地址。 Gateway listen address. |
| `LLM_GUARD_WEB_LISTEN` | No | 看板监听地址。 Dashboard listen address. |
| `LLM_GUARD_ONNX_URL` | No | 内部 ONNX 推理端点。 Internal ONNX inference endpoint. |
| `LLM_GUARD_ONNX_HEALTH_URL` | No | 内部 ONNX 健康端点。 Internal ONNX health endpoint. |
| `LLM_GUARD_MODEL_URL` | Yes | 完整的上游 `/v1/chat/completions` URL。 Complete upstream `/v1/chat/completions` URL. |
| `LLM_GUARD_MODEL_NAME` | No | 传给上游及拦截响应的模型名称。 Model name used upstream and in blocking responses. |
| `LLM_GUARD_API_KEY` | No | 上游认证凭证；不会写入日志。 Upstream credential; never written to logs. |
| `LLM_GUARD_DASHBOARD_TOKEN` | Yes | 8888 端口 Basic Auth 密码，16 至 4096 字节。 Basic Auth password for port 8888, 16 to 4096 bytes. |
| `LLM_GUARD_RULES_FILE` | No | YAML 规则文件路径。 YAML rules path. |
| `LLM_GUARD_PLATFORM` | No | `openwebui`、`dify` 等拦截响应适配。 Blocking-response adaptation such as `openwebui` or `dify`. |
| `LLM_GUARD_ALLOWED_FETCH_HOSTS` | No | 逗号分隔的精确 `host` 或 `host:port`；默认空即禁止远程抓取。 Comma-separated exact `host` or `host:port`; empty denies remote fetches. |
| `LLM_GUARD_UPSTREAM_TIMEOUT` | No | 上游总超时，默认 `120s`，最大 `30m`。 Total upstream timeout; default `120s`, maximum `30m`. |
| `LLM_GUARD_PUBLIC_FILE_BASE_URL` | No | 上传文件临时回调基地址；未设置时 `/v1/upload` 检测后返回 `503`，不会转发。 Temporary callback base URL; when unset, `/v1/upload` inspects then returns `503` without forwarding. |

`LLM_GUARD_ALLOWED_FETCH_HOSTS` 不支持通配符。只解析结构化 `file_url`、`image_url` 或 `input_file` URL，普通聊天文本中的 URL 不会被抓取。请求仅允许 HTTP/HTTPS、最多三次重定向、10 MiB 响应和 10 秒总超时。

`LLM_GUARD_ALLOWED_FETCH_HOSTS` does not support wildcards. Only structured `file_url`, `image_url`, or `input_file` URLs are considered; URLs in ordinary chat text are never fetched. Fetches are limited to HTTP/HTTPS, three redirects, 10 MiB, and ten seconds.

## 使用方法与 API / Usage and API

### 本地源码运行 / Run from Source

Terminal 1:

```bash
cd database
python content_guard_service.py
```

Terminal 2:

```bash
export LLM_GUARD_MODEL_URL="<UPSTREAM_OPENAI_CHAT_COMPLETIONS_URL>"
export LLM_GUARD_DASHBOARD_TOKEN="<RANDOM_DASHBOARD_TOKEN>"
go run ./cmd
```

Windows PowerShell:

```powershell
$env:LLM_GUARD_MODEL_URL = "<UPSTREAM_OPENAI_CHAT_COMPLETIONS_URL>"
$env:LLM_GUARD_DASHBOARD_TOKEN = "<RANDOM_DASHBOARD_TOKEN>"
go run ./cmd
```

### 请求示例 / Request Example

```bash
curl http://localhost:1079/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "<UPSTREAM_MODEL_NAME>",
    "messages": [
      {"role": "user", "content": "你好，请介绍一下你自己。"}
    ]
  }'
```

### 路由隔离 / Route Isolation

| 端口 / Port | 方法与路径 / Method and path | 说明 / Description |
| --- | --- | --- |
| `1079` | `POST /v1/chat/completions` | 检测并转发聊天请求。 Inspect and forward chat requests. |
| `1079` | `POST /v1/upload` | 检查 PDF、TXT 或 Markdown；图片和 DOCX 返回 `415`。 Inspect PDF, TXT, or Markdown; images and DOCX return `415`. |
| `1079` | `GET/POST/DELETE /v1/*` | 大小受限的透明代理。 Size-limited transparent proxy. |
| `1079` | `GET /healthz` | 网关和内部 ONNX 健康检查。 Gateway and internal ONNX health check. |
| `1079` | `GET /tmp/<random-token>` | 仅在当前上传请求期间可用的临时文件。 Temporary file active only during the current upload request. |
| `8888` | `GET /chat.html` | 鉴权聊天演示。 Authenticated chat demo. |
| `8888` | `GET /index.html` | 鉴权日志看板。 Authenticated log dashboard. |
| `8888` | `GET /api/logs` | 鉴权日志查询，响应不可缓存。 Authenticated non-cacheable log query. |
| `8888` | `POST /api/delete_logs` | 鉴权日志删除。 Authenticated log deletion. |
| `8888` | `POST /demo/chat/completions` | 聊天演示专用的受保护代理。 Protected proxy used only by the chat demo. |

两个端口使用独立路由器：1079 不提供看板、日志或静态资源；8888 不提供公开 `/v1/*`。1079 为保持 OpenAI 兼容不额外增加访问令牌，因此应继续绑定回环地址或置于用户自己的 TLS 和访问控制之后。

The ports use independent routers: 1079 exposes no dashboard, logs, or static assets, while 8888 exposes no public `/v1/*`. Port 1079 adds no extra token to preserve OpenAI compatibility, so keep it loopback-only or place it behind your own TLS and access control.

## 技术栈 / Technology Stack

| 层 / Layer | 技术 / Technologies |
| --- | --- |
| 网关 / Gateway | Go 1.26.5, `net/http`, YAML v3 |
| 推理 / Inference | Python 3.12, NumPy 2.5.1, ONNX Runtime 1.27.0, Tokenizers 0.23.1, OpenCC 1.4.1 |
| 模型训练 / Training | PyTorch, Transformers, BERT Base Chinese |
| 前端 / Frontend | HTML, CSS, JavaScript, Marked 18.0.7, DOMPurify 3.4.12, Highlight.js 11.11.1, ECharts 6.1.0 |
| 发布 / Release | Docker Buildx, GHCR, Trivy, Gitleaks, SBOM, GitHub attestations |

前端第三方资产版本、SHA256 和许可证见 `internal/web/static/vendor/vendor-manifest.json` 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

Frontend asset versions, SHA256 values, and licenses are documented in `internal/web/static/vendor/vendor-manifest.json` and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## 项目结构 / Project Structure

```text
llm-guard-agent/
├── .github/workflows/             # CI and GHCR release workflows
├── cmd/                           # Go entry point
├── config/
│   ├── config.example.yaml        # Sanitized configuration template
│   └── rules.yaml                 # Rule policies
├── database/
│   ├── content_guard_service.py   # Loopback-only ONNX service
│   ├── hf_cache/                  # Offline tokenizer
│   ├── pythroch.py                # Training and ONNX export
│   ├── train_data.csv             # Defensive training data
│   ├── adversarial_test.csv       # Defensive adversarial tests
│   └── requirements-runtime.txt   # Hashed minimal runtime lock
├── docker/
│   ├── entrypoint.sh              # Multi-process container entrypoint
│   └── content_guard.onnx.sha256  # Public model checksum
├── internal/
│   ├── agent/                     # Detection, proxy, upload, and logs
│   ├── config/                    # YAML and environment configuration
│   ├── health/                    # Combined health check
│   ├── multimodal/                # PDF/TXT/Markdown extraction
│   ├── rules/                     # Rule engine
│   ├── server/                    # Isolated gateway/dashboard routers
│   └── web/                       # Templates and local static assets
├── scripts/                       # Model and frontend release utilities
├── test/frontend/                 # CSP and XSS regression tests
├── compose.yaml                   # Hardened one-command deployment
├── Dockerfile                     # Multi-stage non-root image
├── package-lock.json              # Frontend supply-chain lock
├── THIRD_PARTY_NOTICES.md
└── LICENSE
```

Docker 白名单上下文排除训练数据、报告、日志、`.env`、本地配置、Git 历史和构建缓存，仅显式放行发布时重组的 `content_guard.onnx`。

The Docker allowlist context excludes training data, reports, logs, `.env`, local configuration, Git history, and build caches. Only the reconstructed release `content_guard.onnx` is explicitly allowed.

## 训练、导出与测试 / Training, Export, and Tests

自行训练和导出模型：

Train and export the model:

```bash
python -m pip install -r database/requirements.txt
cd database
python pythroch.py
```

训练与对抗数据包含用于防护验证的攻击性、违法和敏感样本，不是生产用户数据，只能用于防御研究和授权测试。

Training and adversarial datasets contain offensive, illegal, and sensitive samples for defensive validation. They are not production user data and must be used only for defensive research and authorized testing.

本地验证：

Local verification:

```bash
go test ./...
go test -race ./...
go build ./...
npm ci --ignore-scripts
npm run check:frontend
npm test
npm audit --registry=https://registry.npmjs.org --audit-level=high
python -m compileall -q database scripts
docker build --platform linux/amd64 -t llm-guard-agent:local .
```

GitHub CI 还执行 `govulncheck`、`pip-audit`、Gitleaks 和 Trivy。发布工作流校验七个模型分片与最终 SHA256，生成 SBOM、provenance 和不可变镜像 digest。

GitHub CI additionally runs `govulncheck`, `pip-audit`, Gitleaks, and Trivy. The release workflow verifies all seven model parts and the final SHA256, then emits an SBOM, provenance, and immutable image digest.

## 安全说明 / Security

- 真实 API Key、Token、密码、数据库连接串和基础设施地址只能通过运行时环境变量或被忽略的本地配置注入。
- 不要通过 Docker `ARG`、Dockerfile `ENV`、镜像标签或构建日志传入凭证。
- 控制台日志不记录用户输入、模型输出、来源 IP、User-Agent、上游 URL、响应正文或原始上游错误。
- 风险日志会保存被拦截内容和来源 IP；单条内容最多保留 64 KiB，目录权限为 `0700`、文件为 `0600`，看板响应为 `no-store`。
- 浏览器聊天历史和模型选择保存在该本地站点的 `localStorage` 中。共享浏览器配置前请清除站点数据。
- 持久化 `/app/logs` 后应按敏感数据卷管理，限制访问并设置保留周期。
- 公开 GHCR 镜像和 `model-v1` Release 意味着 ONNX 模型可被任何人下载。
- 发现漏洞时请通过 GitHub Security Advisory 私下报告，不要在公开 Issue 中披露可利用细节。

- Real API keys, tokens, passwords, database connection strings, and infrastructure addresses must be injected only through runtime environment variables or ignored local configuration.
- Never pass credentials through Docker `ARG`, Dockerfile `ENV`, image labels, or build logs.
- Console logs exclude user input, model output, source IPs, User-Agent values, upstream URLs, response bodies, and raw upstream errors.
- Risk logs retain blocked content and source IPs, capped at 64 KiB per content field. Directories use `0700`, files use `0600`, and dashboard responses use `no-store`.
- Browser chat history and model selection are stored in this local site's `localStorage`. Clear site data before sharing a browser profile.
- Treat a persistent `/app/logs` mount as sensitive, restrict access, and define retention.
- The public GHCR image and `model-v1` release make the ONNX model downloadable by anyone.
- Report vulnerabilities privately through GitHub Security Advisories, not public issues.

## 贡献指南 / Contributing

1. Fork 仓库并从 `main` 创建功能分支。 Fork the repository and create a feature branch from `main`.
2. 保持修改聚焦，并为安全或行为变化添加回归测试。 Keep changes focused and add regression tests for security or behavior changes.
3. 执行 Go、Python、前端和相关容器检查。 Run the Go, Python, frontend, and relevant container checks.
4. 确认暂存区不含模型、日志、凭证、`.env` 或本地配置。 Confirm the staging area contains no model, logs, credentials, `.env`, or local configuration.
5. 提交 Pull Request，说明问题、实现和验证结果。 Open a pull request describing the problem, implementation, and verification.

## 许可证 / License

本项目采用 [MIT License](LICENSE)。第三方组件保留各自许可证，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

This project is licensed under the [MIT License](LICENSE). Third-party components retain their respective licenses as documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
