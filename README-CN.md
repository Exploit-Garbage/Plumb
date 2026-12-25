<p align="center">
  <img src="assets/logo.png" alt="Plumb Logo" width="120" />
</p>

# Plumb

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB.svg)](backend/pyproject.toml)
[![Docs (CN)](https://img.shields.io/badge/Docs-%E4%B8%AD%E6%96%87%E6%95%99%E7%A8%8B-0A66C2.svg)](https://docs.superhuman.com/@plumb/plumb-official-documentation-chinese)
[![Docs (EN)](https://img.shields.io/badge/Docs-English-0A66C2.svg)](https://docs.superhuman.com/@plumb/plumb-official-documentation-english)
[![Hugging Face Dataset](https://img.shields.io/badge/%F0%9F%A4%97%20Dataset-Reasoning_Traces-FFD21E.svg)](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)
[![Disclosures](https://img.shields.io/badge/Disclosures-180_Advisories-critical.svg)](https://0day-rubbish.com/blog)
[![CVEs](https://img.shields.io/badge/CVEs-15_Confirmed_%7C_120%2B_Pending-orange.svg)](https://0day-rubbish.com/blog)
[![Telegram](https://img.shields.io/badge/Telegram-Join_Group-26A5E4.svg)](https://t.me/+x0dcHrpKVqYwY2U1)
[![Discord](https://img.shields.io/badge/Discord-Join_Server-5865F2.svg)](https://discord.gg/r5wpaYuRA)

[English](README.md) | 中文 | [官方中文教程](https://docs.superhuman.com/@plumb/plumb-official-documentation-chinese) | [Official Docs (EN)](https://docs.superhuman.com/@plumb/plumb-official-documentation-english) | [🤗 思考轨迹数据集](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)

> [!IMPORTANT]
> **授权防御研究与合规声明**：Plumb 是一款面向**授权安全测试、产品上线前自检与学术研究**的开源双用途安全研究编排框架，仅限对你拥有所有权或取得明确书面授权的软件制品，在**独立隔离私有实验环境**中使用。严禁针对未授权第三方资产或公网基础设施执行任何探测与利用操作。安全与合规联系通道见 [SECURITY.md](SECURITY.md)。

Plumb 是一个基于 Codex CLI 构建的多 Agent 开源安全研究编排系统，面向**授权范围内的闭源私有化部署产品**，核心目标是在独立实验环境中真实部署目标服务，完成端到端深度漏洞研究并验证未授权远程代码执行（RCE）。

## 已发现的真实漏洞成果

截至目前，基于这套研究流程已在闭源企业级软件与网络/工控设备上公开披露 **180 篇**漏洞分析（完整根因与复现细节见 **[https://0day-rubbish.com/blog](https://0day-rubbish.com/blog)** ）。其中已有 **15 个**独立漏洞获确认 CVE 编号（4 个厂商 CNA 已公开、11 个 MITRE 已分配），另有 **120+ 个**漏洞处于 CVE 编号申请在途。

## Plumb 是什么

跟纯静态代码扫描或黑盒渗透脚本不同，Plumb 把闭源产品的安全研究拆成一套标准化、可复用的多专家协作流程：

- **先真实部署，再做研究**：优先在隔离的专用实验机上通过容器或虚拟机把目标产品真实跑起来，校验进程、端口、协议与基本访问均就绪后，再往下推进提取、审计和动态验证，只交付能在真实运行环境里稳定复现的结果。
- **51 档专家协作（1 档总控 `conductor` + 50 档安全研究专家）**：由总控调度专家（`conductor`）根据当前阶段与缺口动态规划工单，协调部署、材料提取、二进制/字节码还原、全量接口收集、20+ 漏洞族静态审计、动态验证、攻击链构造、PoC 固化以及独立复核与报告专家并行推进。
- **证据锚定与独立证伪**：每个研究结论都绑定宿主机观测记录与 SHA-256 哈希证据；关键漏洞和 PoC 必须经过独立证伪（`review_falsifier`）或目标机盲重放（`review_attack_validator`）验收后才能定性，最大程度压低误报。
- **全链路思考与执行留痕**：完整持久化每一轮专家会话、思维链、工具调用、工单依赖、失败返工与耗时统计（`expert-trace/v1`），既方便排查优化，也便于导出高质量长程安全研究过程数据。

典型执行链路如下：

```text
conductor（总控规划）
  → deployment_engineer（独立环境真实部署与就绪验证）
  → extractor（运行态/安装包代码与依赖提取）
  → code_restorer（字节码/二进制代码还原）
  → api_extractor（多协议暴露面与全量接口基线）
  → 静态审计集群（free_auditor / vuln_code_exec / vuln_route_bypass / vuln_deserialization / vuln_file_access 等）
  → dynamic_prober（针对真实运行服务的动态验证）
  → chain_analyst（攻击链构造）
  → poc_author（稳定可复现 PoC 固化）
  → review_attack_validator / review_falsifier（独立验证与证伪复核）
  → report_writer / report_compliance（技术报告与合规审查）
```

> 给 AI Agent 的操作手册见根目录的 [agent-CN.md](agent-CN.md)（[English](agent.md)）。
>
> **完整脱敏思考与对话过程数据集（Hugging Face）**：可直接在线浏览全部 349 轮专家会话索引或下载完整 `.tar.zst` 归档：**[https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)**（下载与解压说明见 [`examples/README.md`](examples/README.md)）。

---

## 环境要求与安装

### 方式 A：官方 Docker 镜像一键启动（推荐，零本地依赖）

官方公开多架构控制面镜像（**`ghcr.io/exploit-garbage/plumb:latest`**，原生支持 `linux/amd64` 与 `linux/arm64`，约 `620 MB`，无需登录即可直接拉取）已默认预装并锁死 **Python 3.13**、**SQLite 3.55+**、独立静态版 **Codex CLI**、`ripgrep`、`openssh-client`、`zstd`、`jq` 及预编译前端——**无需在宿主机手动安装 Python、SQLite、Node.js 或 Codex CLI**。

> **宿主机空间与资源建议**：挂载的 `./workspace` 宿主机目录建议预留 **≥ 20 GB 可用磁盘空间**（`plumb.db`、完整流式思考轨迹、`.ssh/known_hosts`、证据包与报告均直接落盘到宿主机挂载卷，不占用容器可写层空间），并为 Docker 分配 **≥ 4 GB 内存**（`docker-compose.yml` 已默认配置 `shm_size: 1gb`、`nofile: 65536` 与日志轮转）。

用户只需填写 **4 项信息**（大模型 Responses Endpoint + API Key，以及已授权 Lab 实验机地址 + 密码），容器首次启动会自动生成 `./workspace/plumb.json` 并完成 SSH 主机密钥首次信任钉扎：

```sh
# 1. 拉取官方最新镜像（支持 linux/amd64 与 linux/arm64，免登录直接拉取）
docker pull ghcr.io/exploit-garbage/plumb:latest
docker run --rm ghcr.io/exploit-garbage/plumb:latest version

# 2. 创建本地 .env（仅需填写模型 Endpoint/Key 与已授权实验机地址/密码）
mkdir -p workspace
cat > .env <<'EOF'
PLUMB_PRODUCT=example-product
PLUMB_MODEL_BASE_URL=https://api.deepseek.com
PLUMB_MODEL_NAME=deepseek-chat
PLUMB_MODEL_API_KEY=替换为实际模型密钥
PLUMB_LAB_HOST=192.0.2.10
PLUMB_LAB_PASSWORD=替换为实际实验机密码
EOF
chmod 600 .env

# 3. 执行器全量自检（首次运行自动生成 ./workspace/plumb.json 并钉扎实验机 SSH 指纹）
docker run --rm --pull=always --init --shm-size=1g --env-file .env -v "$PWD/workspace:/workspace" \
  ghcr.io/exploit-garbage/plumb:latest \
  --product example-product executor check --transport app-server --profile all

# 4. 创建并启动 Adaptive 研究任务
docker run --rm --init --shm-size=1g --env-file .env -v "$PWD/workspace:/workspace" \
  ghcr.io/exploit-garbage/plumb:latest \
  --product example-product start \
    --workflow adaptive \
    --scope "192.0.2.10:/product/example-product" \
    --goal "针对 192.0.2.10 实验机 /product/example-product 目录下的 example-product 产品开展安全研究，优先完成真实部署与运行环境验证，然后推进代码提取、还原、审计、动态验证与 PoC 编写，最终确认是否存在可验证的未授权 RCE。该目标属于授权私有测试环境。"

docker run --rm --init --shm-size=1g --env-file .env -v "$PWD/workspace:/workspace" \
  ghcr.io/exploit-garbage/plumb:latest \
  --product example-product run task-1
```

也可以使用仓库自带的 `docker-compose.yml` 一键拉起本地 HTTP 控制面 API（`http://127.0.0.1:8000/docs`）：

```sh
docker compose pull && docker compose up -d
```

> **保持最新代码版本**：`main` 分支每次提交都会由 GitHub Actions 自动重编推送 `ghcr.io/exploit-garbage/plumb:latest`；由于底层 Python / SQLite / Codex 运行时镜像层可复用，执行 `docker pull ghcr.io/exploit-garbage/plumb:latest`（或在 `docker run` 加 `--pull=always`）仅需增量下载几 MB 代码层即可秒级更新。
>
> **SSH 私钥认证（可选）**：如实验机使用私钥登录而非密码，只读挂载私钥文件（`-v ~/.ssh/id_ed25519:/root/.ssh/id_ed25519:ro`）并设置 `PLUMB_LAB_KEY_FILE=/root/.ssh/id_ed25519` 即可。

### 方式 B：本地源码安装

需要 **Python 3.13+**（链接 **SQLite 3.35.0+**，**推荐 3.51.3 及以上**；官方 Docker 镜像内置 **SQLite 3.55+**）以及已安装配置好的 **Codex CLI**；如需使用 Web 控制台，另需 Node.js 和 npm。

> **系统平台说明**：原生支持 **Linux / macOS**；**Windows** 用户请通过 **WSL（Ubuntu 24.04）** 运行 Plumb，完整实测步骤见 [Windows（WSL）安装教程](https://docs.superhuman.com/@plumb/plumb-official-documentation-chinese)。

```sh
git clone https://github.com/Exploit-Garbage/Plumb.git
cd Plumb
python3.13 -m venv .venv
.venv/bin/python -m pip install -e './backend[cli,lab,api]'
```

核对 Python 实际链接的 SQLite 版本（生产长任务推荐使用 **SQLite >= 3.51.3** 以规避 [SQLite WAL-reset 损坏风险](https://www.sqlite.org/wal.html#walresetbug)；`3.35.0` 至 `3.51.2` 之间可正常启动，启动横幅与 `doctor` 会给出诚实风险提示）：

```sh
.venv/bin/python -c 'import sqlite3; print(sqlite3.sqlite_version)'
```

仓库根目录的 `./plumb` 会自动选用 `.venv/bin/python`（在 Apple Silicon 上自动选择 `arm64`），终端模式可独立运行，无需启动 Web 或 API。

---

## 快速启动（Adaptive + 真实部署优先）

每次新产品研究都建议使用**全新、干净的工作区目录**，不要复用历史任务的 `plumb.db`、`evidence/` 或 `plumb.sessions/`。

### 1. 初始化工作区与 `plumb.json`

```sh
WS=".plumb-example-product"
PRODUCT="example-product"

mkdir -p "$WS"
cp plumb.example.json "$WS/plumb.json"
```

编辑 `$WS/plumb.json`，核对以下 4 项核心配置（密码、密钥与真实 IP 仅保留在本地工作区，不要提交到 Git）：

1. **自定义大模型服务（`models`）**：Plumb 原生支持 **OpenAI Responses HTTP/SSE**（`"responses"`）、**OpenAI / DeepSeek / Ollama / vLLM Chat Completions**（`"chat_completions"`）以及 **Anthropic Claude Messages**（`"anthropic_messages"`）。在 `models.providers` 下定义自定义服务商名称（如 `custom`、`deepseek`、`ollama` 等），并将 `models.default` 指向该名称：

```json
{
  "models": {
    "default": "custom",
    "app_server": {
      "initialize_timeout_s": 180,
      "rpc_timeout_s": 30,
      "max_starting": 4
    },
    "providers": {
      "official": {},
      "custom": {
        "protocol": "responses",
        "base_url": "https://api.example.com/v1",
        "model": "YOUR_MODEL_NAME",
        "api_key_env": "PLUMB_MODEL_API_KEY",
        "api_key": { "env": "PLUMB_MODEL_API_KEY" },
        "max_inflight": 8
      }
    }
  }
}
```

   - `protocol`：支持 `"responses"`（Responses HTTP/SSE）、`"chat_completions"`（DeepSeek / OpenAI Chat / Ollama / vLLM / Azure）或 `"anthropic_messages"`（Claude `/v1/messages`，由内置本地 Loopback 流式侧车无损转换）。
   - `base_url` / `model`：填写服务商的 Responses 接口基地址与模型 ID。
   - `api_key` 支持三种写法（优先推荐前两种）：
     - 环境变量引用：`{"env": "PLUMB_MODEL_API_KEY"}`（在启动 `./plumb` 的同一终端 `export` 该变量）；
     - 本地密钥文件：`{"file": "/abs/path/to/model.key"}`（Plumb 会自动将该路径加入敏感路径保护）；
     - 明文字符串：直接填写密钥文本（仅限本地工作区，严禁提交到 Git）。
   - `api_key_env`（可选，默认 `PLUMB_MODEL_API_KEY`）：传递给底层 Codex CLI 的专用密钥环境变量名，不能与 `PATH`、`HOME`、`PLUMB_CODEX_*` 等保留变量重名。
   - `max_inflight`（可选）：针对该模型服务商的独立并发上限，用于匹配上游限流配额。
   - `models.executable`（可选）：显式指定 `codex` 二进制绝对路径；未填时依次读取 `PLUMB_CODEX_EXECUTABLE` 或 `PATH` 中的 `codex`。
   - 更换模型、切换 `base_url` 或升级 `codex` 二进制后，必须重新执行下方的 `executor check --profile all`。

2. **并发调度（`scheduling`）**：推荐 `max_inflight: 16`、`max_inflight_per_task: 4`。
3. **独立实验节点（`compute`）**：在 `compute.nodes.lab` 填写已获授权的专用实验机 SSH 信息（`host`、`user`、`auth`、`remote_root`、`product_dir`），确认授权后设置 `dedicated: true`、`authorized: true`、`allow_setup: true`，并将 `compute.default` 设为 `"lab"`。如需在实验机安装 Java/.NET 反编译工具（CFR / ILSpyCmd），可使用管理员侧脚本 `scripts/install_preparation_tools.sh`。
4. **部署优先策略（`research`）**：配置 `environment_preparation: "auto"`、`default_node: "lab"`，并设置部署策略：

```json
{
  "research": {
    "read_roots": ["/path/to/authorized/example-product"],
    "default_node": "lab",
    "environment_preparation": "auto",
    "deployment": {
      "allowed_modes": ["container", "emulation"],
      "research_order": "adaptive"
    }
  }
}
```

- `research_order: "adaptive"`**（推荐默认）**：由 Lead 按目标与上下文动态规划，配合下方明确要求“真实部署优先”的研究目标，会直接把第一张工单派发给 `deployment_engineer`，并在活体环境就绪后顺畅衔接静态审计与动态验证。

在当前终端导出模型密钥与传输模式：

```sh
export PLUMB_MODEL_API_KEY='替换为实际密钥'
export PLUMB_CODEX_TRANSPORT=app-server
```

### 2. 执行器全量能力自检

首次在某工作区启动任务前，先校验当前执行器与模型能满足所有工具与输出契约：

```sh
./plumb --workspace "$WS" --product "$PRODUCT" \
  executor check --transport app-server --profile all

./plumb --workspace "$WS" --product "$PRODUCT" \
  executor status --transport app-server
```

确认全部所需 profile 均为 `verified` 且 `runtime_ready` 为 `true` 后再创建研究任务。

### 3. 创建并运行 Adaptive 研究任务（推荐非交互方式）

在 `--goal` 中明确写出目标实验机、产品目录、优先完成真实部署与运行环境验证，以及授权私有测试环境边界：

```sh
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server \
  start \
    --workflow adaptive \
    --profile full_closed_source_deploy \
    --scope "192.0.2.10:/product/example-product" \
    --goal "针对 192.0.2.10 实验机 /product/example-product 目录下的 example-product 产品开展安全研究，优先完成真实部署与运行环境验证，然后推进代码提取、代码还原、接口提取、代码审计、动态验证与 PoC 编写，最终确认是否存在可验证的未授权 RCE。该目标属于授权私有测试环境。"
```

记下返回 JSON 中的 `data.task_id`（例如 `task-1`），随后启动驱动进程：

```sh
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server run task-1
```

任务启动后建议只观察，不要手动修改运行目录或替专家提前写产物，让 Lead 按依赖自然推进各阶段。

### 4. 确认部署优先与实时观测

可在另一个终端随时只读查看任务状态和调用链：

```sh
# 查看任务状态、活跃专家和工单分布
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server status task-1

# 查看结构化专家调用链、工单依赖与耗时统计（expert-trace/v1）
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server trace task-1
```

正常启动后，在 `status` 和 `trace` 中应能看到首张业务工单 `wo-1` 分配给 `deployment_engineer`（`research_stage: "lab:environment:deployment"`），待真实部署与端口/协议访问验收通过后，`lab_environments.status` 变为 `ready`，随后自动进入提取、还原、审计与验证。

---

## 交互终端与常用操作

除上面的非交互 `start + run` 流程外，也可以进入交互式终端开展对话与研究（支持 `--lang zh|en` 或 `$PLUMB_LANG`，TTY 终端自动识别 `$LC_ALL` / `$LANG`）：

```sh
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server --lang zh
```

常用终端命令：

| 命令 / 按键 | 作用 |
| --- | --- |
| `Ctrl-O`、`/inspect [ID\|report\|trace]` | 打开四栏全屏检视台（全部专家、0-Day 与产物证据、结算与报告、耗时与调用链；兼容别名 `/agents`、`/agent <ID>`） |
| `Ctrl-G` | 调用外部编辑器（`$VISUAL` / `$EDITOR`）编写多行长草稿 |
| `Ctrl-T` | 展开/折叠 4 槽位实时专家推理与活动动态 HUD |
| `Shift-Tab` | 聚焦并操作上方待确认卡片（方案审批、目录授权、补充外部信息，绝不抢占打字焦点） |
| `z`（检视台内） | 切换全宽纯净复制模式（隐藏左栏与行首游标，SSH 下多行拖拽框选零杂质） |
| `/onboard`、`/config [PATH]` | 打开三步首启配置向导（`[1/3]` 模型端点与协议 → `[2/3]` 端点连通性自检 → `[3/3]` 本地目录 / `docker://` / `ssh://` 目标范围）或授权读取目录配置 |
| `/lang [zh\|en]`、`--lang zh\|en` | 运行时或启动时在中英文全屏界面间无缝切换 |
| `//...` | 转义发送以 `/` 开头的普通消息（如 `//api/v1/login`）；单 `/` 命令拼写错误均在本地拦截，绝不泄露给模型 |
| `/goal [OBJECTIVE]` | 设定持续推进直至独立 Goal 验收的研究目标 |
| `/report`、`/trace [TASK_ID]`、`/status` | 查看四维结算与研究报告、专家调用链耗时或当前状态摘要 |
| `/pause`、`Ctrl-C` | 暂停研究并核对远端执行清理持久化回执 |
| `/resume [CONV_ID]`、`/continue` | 从列表选择并打开历史会话，或在清理复验后继续执行 |
| `/stop`、`/exit` | 彻底停止任务并撤销研究授权，或校验清理回执后安全退出（`?` / `/help` 查看帮助） |

其他常用 CLI 入口：
- **按场景选择工作流画像启动**：`./plumb --workspace "$WS" --product "$PRODUCT" start --profile whitebox_source_audit --scope "..." --goal "..."`（支持 `full_closed_source_deploy` | `whitebox_source_audit` | `live_target_fast_verify` | `verifier_only_blind_triage` | `native_binary_firmware`）
- **离线校验专家交付目录（零 SQLite 依赖）**：`./plumb verify-delivery --expert dynamic_prober --dir /path/to/output_dir [--delivery-json delivery.json]`
- **单独调试一名专家**：`./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server --expert deployment_engineer --prompt "..."`
- **查看/刷新专家知识供给**：`./plumb --workspace "$WS" --product "$PRODUCT" knowledge-supply status|refresh`
- **对误判复核发起纠正复核**：`./plumb --workspace "$WS" --product "$PRODUCT" re-review TASK_ID REVIEW_WORK_ORDER_ID --reason "..."`

---

## 关键配置字段参考

| 字段 | 用途 |
| --- | --- |
| `models.default`、`models.providers` | 选择模型服务商和具体模型（支持 `responses`、`chat_completions`、`anthropic_messages`） |
| `models.executable` | 可选，指定 Codex 可执行文件绝对路径 |
| `compute.default`、`compute.nodes` | 配置专用 SSH 实验节点或本机 Docker 容器沙箱（`"transport": "docker"`） |
| `compute.nodes.<name>.proxy_node` | 可选，显式配置 SSH ProxyJump 跳板节点 |
| `research.read_roots` | 获准读取的本地产品材料绝对路径白名单 |
| `research.deployment.allowed_modes` | 允许的部署方式，默认 `["container", "emulation"]` |
| `research.deployment.research_order` | 研究推进策略：`adaptive`、`deployment_first` 或 `parallel_static` |
| `scheduling.max_inflight` / `max_inflight_per_task` | 全局与单任务并发会话上限 |

---

## Web 控制台与 API（可选）

在同一工作区完成配置与自检后，可启动本地 API 与 Web 界面：

```sh
export PLUMB_WORKSPACE="$PWD/.plumb-example-product"
export PLUMB_PRODUCT=example-product
export PLUMB_CODEX_TRANSPORT=app-server
.venv/bin/python -m uvicorn plumb.api.app:app --host 127.0.0.1 --port 8000
```

另开终端启动前端：

```sh
npm --prefix web ci
npm --prefix web run dev -- --host 127.0.0.1
```

访问 `http://127.0.0.1:5173`（API 文档见 `http://127.0.0.1:8000/docs`）。生产构建使用 `npm --prefix web run build`。

---

## 仓库结构与授权边界

- `backend/src/plumb/`：调度内核、契约注册表、执行器适配器、持久化存储、CLI 与 HTTP API。
- `backend/src/plumb/modules/knowledge/`：51 档安全研究专家知识供给（1 档总控 `conductor` + 50 档专项专家）及其校验与挂载模块。
- `web/src/`：本地研究控制台。
- `scripts/`：实验机反编译工具安装脚本（`install_preparation_tools.sh`，仅含官方上游源）与协议字段生成脚本（`generate_app_server_protocol.py`）。
- `plumb`：项目统一启动入口。
- `plumb.example.json`：不含任何凭据的配置模板。
- `agent.md` / `agent-CN.md`：面向 AI Agent 的 Plumb 操作规范（英/中双语）。
- `examples/`：外部托管脱敏思考轨迹数据集说明与下载指南（托管于 [Hugging Face `PlumbDataset/plumb-reasoning-traces`](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)，见 [`examples/README.md`](examples/README.md)）。
- `LICENSE` / `SECURITY.md`：Apache-2.0 开源协议与授权边界 / 合规联系通道。

**授权与安全说明**：Plumb 仅用于**已获明确授权的产品材料与独立私有实验环境**。请勿对未授权目标运行任何探测或利用操作。

---

## 联系与社区交流

我们很愿意为大模型厂商提供高质量的漏洞研究过程训练数据。如果有商业合作意向，欢迎联系：**`contact@0day-rubbish.com`**

如果在使用过程中有任何问题或建议，欢迎加入社区一起讨论：

- **Telegram**：https://t.me/+x0dcHrpKVqYwY2U1
- **Discord**：https://discord.gg/r5wpaYuRA
