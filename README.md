<p align="center">
  <img src="assets/logo.png" alt="Plumb Logo" width="120" />
</p>

# Plumb

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB.svg)](backend/pyproject.toml)
[![Docs (EN)](https://img.shields.io/badge/Docs-English-0A66C2.svg)](https://docs.superhuman.com/@plumb/plumb-official-documentation-english)
[![Docs (CN)](https://img.shields.io/badge/Docs-%E4%B8%AD%E6%96%87%E6%95%99%E7%A8%8B-0A66C2.svg)](https://docs.superhuman.com/@plumb/plumb-official-documentation-chinese)
[![Hugging Face Dataset](https://img.shields.io/badge/%F0%9F%A4%97%20Dataset-Reasoning_Traces-FFD21E.svg)](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)
[![Disclosures](https://img.shields.io/badge/Disclosures-180_Advisories-critical.svg)](https://0day-rubbish.com/blog)
[![CVEs](https://img.shields.io/badge/CVEs-15_Confirmed_%7C_120%2B_Pending-orange.svg)](https://0day-rubbish.com/blog)
[![Telegram](https://img.shields.io/badge/Telegram-Join_Group-26A5E4.svg)](https://t.me/+x0dcHrpKVqYwY2U1)
[![Discord](https://img.shields.io/badge/Discord-Join_Server-5865F2.svg)](https://discord.gg/r5wpaYuRA)

English | [中文](README-CN.md) | [Official Docs (EN)](https://docs.superhuman.com/@plumb/plumb-official-documentation-english) | [官方中文文档](https://docs.superhuman.com/@plumb/plumb-official-documentation-chinese) | [🤗 Reasoning Traces Dataset](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)

> [!IMPORTANT]
> **Authorized Defensive Research & Compliance Notice**: Plumb is a dual-use security research orchestration framework intended strictly for **authorized security testing, pre-release auditing, and academic research** on software you own or have explicit written permission to evaluate, running inside **isolated private lab environments**. Never target unauthorized third-party systems or public infrastructure. See [SECURITY.md](SECURITY.md) for security and compliance contacts.

Plumb is an open-source multi-agent security research orchestration system built on top of Codex CLI. It targets **authorized closed-source, privately deployed products**, deploying the real target service inside an isolated lab environment and driving end-to-end vulnerability research through to verified unauthenticated remote code execution (RCE).

## Disclosed Vulnerability Results

Using this workflow, our team has publicly disclosed **180** vulnerability advisories across closed-source enterprise software and network/ICS appliances (full root-cause analyses and reproduction details at **[https://0day-rubbish.com/blog](https://0day-rubbish.com/blog)**). Fifteen distinct findings already have confirmed CVE identifiers (4 published by vendor CNAs and 11 assigned by MITRE), with 120+ additional disclosures currently in the CVE assignment queue.

## What Plumb Is

Instead of running static pattern scanners or ad-hoc black-box pentest prompts, Plumb organizes closed-source vulnerability research into a repeatable multi-agent pipeline:

- **Real deployment before analysis**: Plumb deploys the target product inside an isolated lab host (via container or VM) and verifies running processes, listening ports, protocols, and baseline access before moving into extraction, auditing, and dynamic testing. Every final claim is backed by a live reproducer.
- **51 specialized agents (1 `conductor` orchestrator + 50 domain specialists)**: The `conductor` plans work orders based on actual evidence and gaps, coordinating deployment, artifact extraction, bytecode/binary code restoration, multi-protocol API surface mapping, 20+ vulnerability-class static auditors, dynamic probing, exploit chaining, PoC authoring, independent review, and reporting.
- **Evidence anchoring and independent falsification**: Findings bind directly to host-observed receipts and SHA-256 hashes. Key vulnerabilities and PoCs pass through independent falsification (`review_falsifier`) or clean-room blind replay (`review_attack_validator`) on the target host to keep false positives near zero.
- **Complete thinking and execution traces**: Every session persists full reasoning blocks, tool calls, work-order dependencies, rework cycles, and timing breakdowns (`expert-trace/v1`), making runs auditable and suitable for exporting structured long-horizon security research trajectories.

Typical execution flow:

```text
conductor (orchestration & planning)
  → deployment_engineer (real deployment & readiness check in isolated lab)
  → extractor (extract backend code, configs & dependencies from runtime/installer)
  → code_restorer (restore bytecode/binary artifacts into readable source trees)
  → api_extractor (multi-protocol exposure & full endpoint inventory)
  → static audit cluster (free_auditor / vuln_code_exec / vuln_route_bypass / vuln_deserialization / vuln_file_access ...)
  → dynamic_prober (live verification against the running target service)
  → chain_analyst (multi-step exploit chain construction)
  → poc_author (reproducible standalone PoC authoring)
  → review_attack_validator / review_falsifier (independent blind replay & falsification)
  → report_writer / report_compliance (technical report & compliance check)
```

> For AI coding agents operating Plumb autonomously, see [agent.md](agent.md) ([中文](agent-CN.md)).
>
> **Full Sanitized Reasoning & Dialogue Traces (Hugging Face Dataset)**: Browse all 349 sessions interactively or download the complete `.tar.zst` archives from **[https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)** (see [`examples/README.md`](examples/README.md) for download & extraction instructions).

---

## Requirements & Installation

### Option A: Official Docker Image (Recommended — Zero Local Dependencies)

The official multi-arch public control-plane image (**`ghcr.io/exploit-garbage/plumb:latest`**, `linux/amd64` + `linux/arm64`, ~620 MB) comes pre-packaged with **Python 3.13**, **SQLite 3.55+**, a pinned standalone **Codex CLI**, `ripgrep`, `openssh-client`, `zstd`, `jq`, and the pre-built Web Console — **no local Python, SQLite, Node.js, or Codex setup required**.

> **Recommended Host Resources**: Allocate **>= 20 GB free disk space** on the mounted `./workspace` directory (`plumb.db`, streaming traces, `.ssh/known_hosts`, and reports are persisted directly on host storage, never inside the container layer) and **>= 4 GB RAM** (with `1 GB` `/dev/shm`, pre-configured in `docker-compose.yml`).

You only need to provide **4 inputs** (your LLM Responses endpoint + API key, and your authorized SSH lab host + password):

```sh
# 1. Pull the latest official image (linux/amd64 & linux/arm64, no login required)
docker pull ghcr.io/exploit-garbage/plumb:latest
docker run --rm ghcr.io/exploit-garbage/plumb:latest version

# 2. Create a local .env with ONLY your model endpoint/key and authorized lab host/password
mkdir -p workspace
cat > .env <<'EOF'
PLUMB_PRODUCT=example-product
PLUMB_MODEL_BASE_URL=https://api.deepseek.com
PLUMB_MODEL_NAME=deepseek-chat
PLUMB_MODEL_API_KEY=replace-with-your-model-key
PLUMB_LAB_HOST=192.0.2.10
PLUMB_LAB_PASSWORD=replace-with-your-lab-password
EOF
chmod 600 .env

# 3. Verify executor readiness (auto-generates ./workspace/plumb.json & pins SSH host key on first run)
docker run --rm --pull=always --init --shm-size=1g --env-file .env -v "$PWD/workspace:/workspace" \
  ghcr.io/exploit-garbage/plumb:latest \
  --product example-product executor check --transport app-server --profile all

# 4. Start and run an adaptive research task
docker run --rm --init --shm-size=1g --env-file .env -v "$PWD/workspace:/workspace" \
  ghcr.io/exploit-garbage/plumb:latest \
  --product example-product start \
    --workflow adaptive \
    --scope "192.0.2.10:/product/example-product" \
    --goal "Conduct security research on example-product under /product/example-product on lab host 192.0.2.10. Prioritize real deployment and live verification first, then audit and verify whether unauthenticated RCE exists. Authorized private test environment."

docker run --rm --init --shm-size=1g --env-file .env -v "$PWD/workspace:/workspace" \
  ghcr.io/exploit-garbage/plumb:latest \
  --product example-product run task-1
```

Or launch the local HTTP control-plane API (`http://127.0.0.1:8000/docs`) in one command with `docker-compose.yml` (includes `init: true`, `shm_size: 1gb`, `nofile: 65536`, and log rotation):

```sh
docker compose pull && docker compose up -d
```

> **Stay Up to Date**: Every push to `main` automatically rebuilds `ghcr.io/exploit-garbage/plumb:latest`; because the base runtime layers are cached, `docker pull ghcr.io/exploit-garbage/plumb:latest` (or `--pull=always`) only downloads a few MB of updated code layers in seconds.
>
> **SSH Key Auth (Optional)**: To use an SSH private key instead of `PLUMB_LAB_PASSWORD`, mount it read-only (`-v ~/.ssh/id_ed25519:/root/.ssh/id_ed25519:ro`) and set `PLUMB_LAB_KEY_FILE=/root/.ssh/id_ed25519`.

### Option B: Local Source Install

Requires **Python 3.13+** linked against **SQLite 3.35.0+** (**3.51.3 or newer recommended**; the official Docker image ships **SQLite 3.55+**), plus a configured **Codex CLI**. Node.js and npm are optional and only needed for the local Web console.

> **Platform Support**: Native **Linux / macOS** control plane; on **Windows**, run Plumb inside **WSL (Ubuntu 24.04)** — see the step-by-step [Windows (WSL) Installation Guide](https://docs.superhuman.com/@plumb/plumb-official-documentation-english).

```sh
git clone https://github.com/Exploit-Garbage/Plumb.git
cd Plumb
python3.13 -m venv .venv
.venv/bin/python -m pip install -e './backend[cli,lab,api]'
```

Verify the SQLite version linked by your Python interpreter (**SQLite >= 3.51.3** is recommended for production runs to avoid the [SQLite WAL-reset corruption bug](https://www.sqlite.org/wal.html#walresetbug); runtimes between `3.35.0` and `3.51.2` start normally with a startup/doctor advisory):

```sh
.venv/bin/python -c 'import sqlite3; print(sqlite3.sqlite_version)'
```

The root `./plumb` launcher automatically selects `.venv/bin/python` (and `arm64` on Apple Silicon). Terminal mode works standalone without starting the Web UI or API server.

---

## Quick Start (Adaptive + Real Deployment First)

Start each new target in a **fresh workspace directory**. Do not mix `plumb.db`, `evidence/`, or `plumb.sessions/` from previous runs.

### 1. Initialize Workspace & `plumb.json`

```sh
WS=".plumb-example-product"
PRODUCT="example-product"

mkdir -p "$WS"
cp plumb.example.json "$WS/plumb.json"
```

Edit `$WS/plumb.json` and review the four sections below (keep passwords, API keys, and private hosts strictly in your local workspace—never commit them to Git):

1. **Custom LLM Provider (`models`)**: Plumb supports **OpenAI Responses HTTP/SSE** (`"responses"`), **OpenAI / DeepSeek / Ollama / vLLM Chat Completions** (`"chat_completions"`), and **Anthropic Claude Messages** (`"anthropic_messages"`). Define your provider under `models.providers` and point `models.default` to it:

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

   - `protocol`: `"responses"` (OpenAI Responses HTTP/SSE), `"chat_completions"` (DeepSeek, OpenAI Chat, Ollama, vLLM, Azure), or `"anthropic_messages"` (Claude `/v1/messages`, automatically translated via Plumb's built-in loopback sidecar).
   - `base_url` / `model`: Responses API base URL and model identifier.
   - `api_key`: Supports three formats (the first two are recommended):
     - Environment variable reference: `{"env": "PLUMB_MODEL_API_KEY"}` (export the variable in the same shell running `./plumb`);
     - Local key file: `{"file": "/abs/path/to/model.key"}` (Plumb automatically protects this path from agent reads);
     - Plaintext string: raw key string (local workspace only; never commit).
   - `api_key_env` (optional, default `PLUMB_MODEL_API_KEY`): Dedicated env var name injected for Codex CLI; cannot reuse reserved variables such as `PATH`, `HOME`, or `PLUMB_CODEX_*`.
   - `max_inflight` (optional): Per-provider concurrency cap to match upstream rate limits.
   - `models.executable` (optional): Explicit absolute path to the `codex` binary; otherwise resolves `PLUMB_CODEX_EXECUTABLE` or `codex` on `PATH`.
   - Whenever you change `models.default`, `base_url`, `model`, or `executable`, re-run `executor check --profile all`.

2. **Concurrency (`scheduling`)**: Recommended defaults are `max_inflight: 16` and `max_inflight_per_task: 4`.
3. **Isolated Lab Host (`compute`)**: Fill in SSH credentials and paths (`host`, `user`, `auth`, `remote_root`, `product_dir`) under `compute.nodes.lab`, enable `dedicated: true`, `authorized: true`, and `allow_setup: true`, and set `compute.default` to `"lab"`. To install Java/.NET decompilers (CFR / ILSpyCmd) on the lab host from official upstream sources, use `scripts/install_preparation_tools.sh`.
4. **Deployment-First Research Policy (`research`)**: Set `environment_preparation: "auto"`, `default_node: "lab"`, and your deployment policy:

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

- `research_order: "adaptive"` **(Recommended)**: The Lead plans dynamically; paired with a goal that explicitly prioritizes real deployment, `wo-1` routes directly to `deployment_engineer` while smoothly transitioning into static auditing and dynamic probing once the live lab is ready.

Export your model API key and transport mode in the same shell:

```sh
export PLUMB_MODEL_API_KEY='replace-with-your-key'
export PLUMB_CODEX_TRANSPORT=app-server
```

### 2. Run Executor Preflight Checks

Verify that the configured model and Codex app-server satisfy all tool and structured-output contracts before starting a task:

```sh
./plumb --workspace "$WS" --product "$PRODUCT" \
  executor check --transport app-server --profile all

./plumb --workspace "$WS" --product "$PRODUCT" \
  executor status --transport app-server
```

Confirm every required profile is `verified` and `runtime_ready` is `true`.

### 3. Start and Run an Adaptive Task (Recommended Headless Flow)

Specify the target lab host, product directory, real deployment & verification priority, and authorized private test scope in `--goal`:

```sh
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server \
  start \
    --workflow adaptive \
    --profile full_closed_source_deploy \
    --scope "192.0.2.10:/product/example-product" \
    --goal "Conduct security research on example-product under /product/example-product on lab host 192.0.2.10. Prioritize real deployment and live runtime verification first, then proceed through code extraction, code restoration, API extraction, code auditing, dynamic verification, and PoC authoring to determine whether verifiable unauthenticated RCE exists. This target is an authorized private test environment."
```

Read `data.task_id` from the JSON output (for example `task-1`) and launch the runner:

```sh
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server run task-1
```

Once running, observe without manually modifying workspace files or pre-creating artifacts—let the Lead advance each stage via verified deliveries.

### 4. Verify Deployment-First Dispatch & Observe Progress

From another shell, inspect status and structured traces read-only at any time:

```sh
# Check task state, active experts, and work-order breakdown
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server status task-1

# Export structured call graph, dependencies, and timing (expert-trace/v1)
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server trace task-1
```

In `status` and `trace`, `wo-1` should dispatch to `deployment_engineer` (`research_stage: "lab:environment:deployment"`). Once the live service, ports, and baseline access pass verification, `lab_environments.status` flips to `ready` and the pipeline advances automatically.

---

## Interactive Terminal & Common Commands

You can also launch the interactive TUI (supports `--lang en|zh` or `$PLUMB_LANG`, and auto-detects `$LC_ALL` / `$LANG` on TTY):

```sh
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server --lang en
```

Key commands and shortcuts:

| Command / Key | Behavior |
| --- | --- |
| `Ctrl-O`, `/inspect [ID\|report\|trace]` | Open 4-section full-screen Inspector Drawer (`Experts`, `0-Day & Artifacts`, `Report & Settlement`, `Trace & Timings`; aliases `/agents`, `/agent <ID>`) |
| `Ctrl-G` | Edit multiline prompt drafts in external `$VISUAL` / `$EDITOR` |
| `Ctrl-T` | Toggle the 4-slot live specialist reasoning & activity HUD |
| `Shift-Tab` | Focus & act on pending plan / authorization / external-input cards in the top CardDeck (without hijacking typing) |
| `z` (inside Inspector) | Toggle full-width Copy-Safe zoom mode (hides left nav & cursor for clean SSH drag-selection) |
| `/onboard`, `/config [PATH]` | Interactive 3-step onboarding wizard (`[1/3]` model/protocol → `[2/3]` live connectivity check → `[3/3]` local / `docker://` / `ssh://` scope) or local `read_roots` setup |
| `/lang [en\|zh]`, `--lang en\|zh` | Switch the full-screen interface between English and Chinese at runtime or startup |
| `//...` | Escape a literal leading `/` prompt (e.g. `//api/v1/login`); single-`/` inputs are locally intercepted and never leaked to the model |
| `/goal [OBJECTIVE]` | Set an autonomous research goal driven until independent Goal verification |
| `/report`, `/trace [TASK_ID]`, `/status` | View 4-way settlement & report, call-chain timings, or status summary |
| `/pause`, `Ctrl-C` | Pause execution and verify remote cleanup receipts |
| `/resume [CONV_ID]`, `/continue` | Pick/open a historical conversation or resume after cleanup verification |
| `/stop`, `/exit` | Stop the task and revoke authorization, or verify cleanup and exit (`?` / `/help` for shortcuts) |

Other useful CLI entrypoints:
- **Select workflow profile on start**: `./plumb --workspace "$WS" --product "$PRODUCT" start --profile whitebox_source_audit --scope "..." --goal "..."` (`full_closed_source_deploy` | `whitebox_source_audit` | `live_target_fast_verify` | `verifier_only_blind_triage` | `native_binary_firmware`)
- **Offline L0 delivery gate verification**: `./plumb verify-delivery --expert dynamic_prober --dir /path/to/output_dir [--delivery-json delivery.json]`
- **Debug a single expert**: `./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server --expert deployment_engineer --prompt "..."`
- **Check/refresh knowledge supply**: `./plumb --workspace "$WS" --product "$PRODUCT" knowledge-supply status|refresh`
- **Request corrective re-review**: `./plumb --workspace "$WS" --product "$PRODUCT" re-review TASK_ID REVIEW_WORK_ORDER_ID --reason "..."`

---

## Key Configuration Fields

| Field | Purpose |
| --- | --- |
| `models.default`, `models.providers` | Active LLM provider and model settings (`responses`, `chat_completions`, or `anthropic_messages`) |
| `models.executable` | Optional absolute path to the `codex` binary |
| `compute.default`, `compute.nodes` | Authorized SSH or local Docker (`"transport": "docker"`) lab nodes |
| `compute.nodes.<name>.proxy_node` | Optional explicit SSH jump-host node |
| `research.read_roots` | Allowlist of authorized local material directories (absolute paths) |
| `research.deployment.allowed_modes` | Allowed deployment backends, default `["container", "emulation"]` |
| `research.deployment.research_order` | Pipeline ordering: `adaptive`, `deployment_first`, or `parallel_static` |
| `scheduling.max_inflight` / `max_inflight_per_task` | Global and per-task concurrent session limits |

---

## Web Console & Local API (Optional)

After configuring and passing `executor check` in your workspace, start the local-only API server:

```sh
export PLUMB_WORKSPACE="$PWD/.plumb-example-product"
export PLUMB_PRODUCT=example-product
export PLUMB_CODEX_TRANSPORT=app-server
.venv/bin/python -m uvicorn plumb.api.app:app --host 127.0.0.1 --port 8000
```

In a second terminal, start the Web frontend:

```sh
npm --prefix web ci
npm --prefix web run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173` (OpenAPI docs at `http://127.0.0.1:8000/docs`). Build for production with `npm --prefix web run build`.

---

## Repository Layout & Authorization Scope

- `backend/src/plumb/`: Orchestration kernel, I/O contracts, executor adapters, persistence, CLI, and HTTP API.
- `backend/src/plumb/modules/knowledge/`: Knowledge supply for all 51 security research agents (1 `conductor` + 50 specialists) along with mounting and gate validation.
- `web/src/`: Local research console.
- `scripts/`: Lab decompiler provisioning script (`install_preparation_tools.sh`, official upstream sources only) and protocol field generator (`generate_app_server_protocol.py`).
- `plumb`: Unified CLI launcher.
- `plumb.example.json`: Credential-free configuration template.
- `agent.md` / `agent-CN.md`: Operational guides for AI agents running Plumb.
- `examples/`: Guide & links to the externally hosted sanitized reasoning trace archives on [Hugging Face (`PlumbDataset/plumb-reasoning-traces`)](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces) ([`examples/README.md`](examples/README.md)).
- `LICENSE` / `SECURITY.md`: Apache-2.0 license and authorized-use / compliance contact policy.

**Authorization & Safety Notice**: Plumb is strictly intended for **explicitly authorized software artifacts and isolated private lab environments**. Never run probes or exploit validation against unauthorized targets.

---

## Contact & Community

We are open to partnering with LLM developers and research teams to provide verified, end-to-end vulnerability research trajectories as training data. For commercial or data-partnership inquiries, please contact: **`contact@0day-rubbish.com`**

If you have questions, feedback, or ideas while using Plumb, join the community discussion:

- **Telegram**: https://t.me/+x0dcHrpKVqYwY2U1
- **Discord**: https://discord.gg/r5wpaYuRA
