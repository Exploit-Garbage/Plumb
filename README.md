# Plumb

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB.svg)](backend/pyproject.toml)
[![Disclosures](https://img.shields.io/badge/Disclosures-180_Advisories-critical.svg)](https://0day-rubbish.com/blog)
[![CVEs](https://img.shields.io/badge/CVEs-15_Confirmed_%7C_120%2B_Pending-orange.svg)](https://0day-rubbish.com/blog)
[![Telegram](https://img.shields.io/badge/Telegram-Join_Group-26A5E4.svg)](https://t.me/+x0dcHrpKVqYwY2U1)
[![Discord](https://img.shields.io/badge/Discord-Join_Server-5865F2.svg)](https://discord.gg/r5wpaYuRA)

English | [中文](README-CN.md)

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
> A complete, sanitized end-to-end thinking & dialogue trace archive from a real run is included in [`examples/plumb-akana-20261211-005802.tar.zst`](examples/plumb-akana-20261211-005802.tar.zst).

---

## Requirements & Installation

Requires **Python 3.13+** linked against **SQLite 3.51.3 or newer**, plus a configured **Codex CLI**. Node.js and npm are optional and only needed for the local Web console.

The Python service uses POSIX APIs such as `fcntl` and `pwd`. On Windows, run it in a Linux environment; the Docker Desktop path below provides one.

```sh
git clone https://github.com/Exploit-Garbage/Plumb.git
cd Plumb
python3.13 -m venv .venv
.venv/bin/python -m pip install -e './backend[cli,lab,api]'
```

Verify the SQLite version linked by your Python interpreter (Plumb refuses to open databases below 3.51.3 to avoid the [SQLite WAL-reset corruption bug](https://www.sqlite.org/wal.html#walresetbug)):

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

1. **Custom LLM Provider (`models`)**: Plumb requires an **OpenAI Responses HTTP/SSE** endpoint, and `executor check` requires an explicit configured provider (ambient `official` login alone is not enough for preflight verification). Define your provider under `models.providers` and point `models.default` to it:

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

   - `protocol`: Must be `"responses"` (Responses HTTP/SSE only; Chat Completions-only endpoints are not supported).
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

- `research_order: "adaptive"`: The Lead plans dynamically; paired with a goal that explicitly prioritizes real deployment, `wo-1` routes directly to `deployment_engineer`.
- If you want a host-enforced hard gate that blocks extraction and static auditing until the target service records `ready`, set `research_order` to `"deployment_first"`.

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

You can also launch the interactive TUI:

```sh
./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server
```

Key commands and shortcuts:

| Command / Key | Behavior |
| --- | --- |
| `/agents`, `Ctrl-G` | Overview of all active experts, phases, live actions, and wait reasons |
| `/agent <ID>` | Inspect a specific expert's reasoning, tool calls, artifacts, and evidence |
| `/trace [TASK_ID]` | Inspect per-session call chain, dependencies, and recorded timings |
| `/status`, `/report` | View task status, open items, or final research report |
| `/pause`, `F7` | Pause execution and wait for cleanup confirmation |
| `/resume [TASK_ID]`, `/continue` | Open a historical task and resume after cleanup checks pass |
| `/stop` | Stop the task and revoke its authorization |

Other useful CLI entrypoints:
- **Debug a single expert**: `./plumb --workspace "$WS" --product "$PRODUCT" --transport app-server --expert deployment_engineer --prompt "..."`
- **Check/refresh knowledge supply**: `./plumb --workspace "$WS" --product "$PRODUCT" knowledge-supply status|refresh`
- **Request corrective re-review**: `./plumb --workspace "$WS" --product "$PRODUCT" re-review TASK_ID REVIEW_WORK_ORDER_ID --reason "..."`

---

## Key Configuration Fields

| Field | Purpose |
| --- | --- |
| `models.default`, `models.providers` | Active LLM provider and model settings (Responses HTTP/SSE required) |
| `models.executable` | Optional absolute path to the `codex` binary |
| `compute.default`, `compute.nodes` | Authorized SSH lab nodes (uses explicit node auth; does not read `~/.ssh/config`) |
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

### Docker Desktop local deployment

This path also works from a Windows host with Docker Desktop running Linux containers. Compose publishes the Web console and API **only on host loopback** and keeps the two containers on separate networks. A container-local relay connects to the API on `127.0.0.1`, preserving its loopback peer check.

```sh
mkdir -p .plumb-local
cp plumb.example.json .plumb-local/plumb.json
docker compose up --build -d
docker compose ps
```

On Windows PowerShell, create the workspace with `New-Item -ItemType Directory -Force .plumb-local` and `Copy-Item plumb.example.json .plumb-local\plumb.json` before `docker compose up --build -d`.

Open `http://127.0.0.1:5173` and `http://127.0.0.1:8000/docs`. Edit `.plumb-local/plumb.json` for your authorized product and model provider. The container sets `PLUMB_CODEX_EXECUTABLE` to the native Codex binary; pass `PLUMB_MODEL_API_KEY` from your shell when using the example's custom provider. The Web console can start before a provider or lab host is configured, but research execution requires the normal preflight:

```sh
docker compose exec api plumb --workspace /workspace --product example-product \
  executor check --transport app-server --profile all
```

Keep `.plumb-local/` private; it contains configuration and generated research data and is ignored by Git and the Docker build context. Stop this deployment with `docker compose down`.

---

## Repository Layout & Authorization Scope

- `backend/src/plumb/`: Orchestration kernel, I/O contracts, executor adapters, persistence, CLI, and HTTP API.
- `backend/src/plumb/modules/knowledge/`: Knowledge supply for all 51 security research agents (1 `conductor` + 50 specialists) along with mounting and gate validation.
- `web/src/`: Local research console.
- `scripts/`: Lab decompiler provisioning script (`install_preparation_tools.sh`, official upstream sources only) and protocol field generator (`generate_app_server_protocol.py`).
- `plumb`: Unified CLI launcher.
- `plumb.example.json`: Credential-free configuration template.
- `agent.md` / `agent-CN.md`: Operational guides for AI agents running Plumb.
- `examples/`: Sanitized end-to-end thinking & execution trace sample (`plumb-akana-20261211-005802.tar.zst`).
- `LICENSE` / `SECURITY.md`: Apache-2.0 license and authorized-use security policy.

**Authorization & Safety Notice**: Plumb is strictly intended for **explicitly authorized software artifacts and isolated private lab environments**. Never run probes or exploit validation against unauthorized targets, and never commit local configs, credentials, databases, raw evidence, or research reports to public repositories.

---

## Contact & Community

We are open to partnering with LLM developers and research teams to provide verified, end-to-end vulnerability research trajectories as training data. For commercial or data-partnership inquiries, please contact: **`contact@0day-rubbish.com`**

If you have questions, feedback, or ideas while using Plumb, join the community discussion:

- **Telegram**: https://t.me/+x0dcHrpKVqYwY2U1
- **Discord**: https://discord.gg/r5wpaYuRA
