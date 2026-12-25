#!/usr/bin/env python3
"""Turnkey workspace config & SSH host-key bootstrap for the Plumb control-plane container.

Supports:
  - Cloud / local / LAN model endpoints (PLUMB_MODEL_BASE_URL, optional PLUMB_MODEL_API_KEY,
    PLUMB_MODEL_NAME, PLUMB_MODEL_PROTOCOL, PLUMB_MODEL_ALLOW_INSECURE_HTTP)
  - Optional workflow profile (PLUMB_WORKFLOW_PROFILE)
  - Local-only / Ollama quickstarts (no SSH host/password required)
  - Docker lab sandboxes (PLUMB_LAB_TRANSPORT=docker, optional PLUMB_LAB_CONTAINER)
  - External SSH lab VMs (PLUMB_LAB_HOST + PLUMB_LAB_PASSWORD / PLUMB_LAB_KEY_FILE / mounted ~/.ssh key)
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile


TEMPLATE_PATH = pathlib.Path("/app/plumb.example.json")
ROOT_SSH_DIR = pathlib.Path("/root/.ssh")
ROOT_KNOWN_HOSTS = ROOT_SSH_DIR / "known_hosts"
PLACEHOLDER_HOSTS = {"", "192.0.2.10", "192.0.2.1", "example.com", "YOUR_LAB_HOST"}
UNSET_HOST_PLACEHOLDERS = {"", "example.com", "YOUR_LAB_HOST"}
WORKFLOW_PROFILE_ALIASES = {
    "full_deep_audit": "full_closed_source_deploy",
    "web_blackbox_fast": "live_target_fast_verify",
}


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _parse_int_env(name: str, default: int, *, minimum: int = 1) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
        return value if value >= minimum else default
    except ValueError:
        return default


def _infer_protocol(base_url: str, model_name: str = "") -> str:
    low = (base_url or "").strip().lower()
    low_model = (model_name or "").strip().lower()
    if "anthropic" in low or (low_model.startswith("claude") and "openai" not in low):
        return "anthropic_messages"
    if any(marker in low for marker in ("deepseek", "ollama", "vllm", "lmstudio", "sglang", ":11434", ":8000", ":1234")):
        return "chat_completions"
    return "responses"


def _known_host_present(known_hosts: pathlib.Path, host: str, port: int) -> bool:
    if not known_hosts.is_file() or known_hosts.stat().st_size == 0:
        return False
    lookup = host if port == 22 else f"[{host}]:{port}"
    res = subprocess.run(
        ["ssh-keygen", "-F", lookup, "-f", str(known_hosts)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0


def _root_ssh_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("HOME") or "/root") / ".ssh"


def _can_write_root_known_hosts(ssh_dir: pathlib.Path, known_hosts: pathlib.Path) -> bool:
    if known_hosts.exists():
        return os.access(known_hosts, os.W_OK)
    return os.access(ssh_dir, os.W_OK)


def _sync_known_hosts(ws: pathlib.Path, cfg: dict) -> None:
    """Restore persisted workspace known_hosts and TOFU-pin any new configured SSH lab nodes."""
    ssh_dir = _root_ssh_dir()
    known_hosts = ssh_dir / "known_hosts"
    try:
        ssh_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(ssh_dir, 0o700)
    except OSError:
        pass

    ws_ssh_dir = ws / ".ssh"
    ws_known_hosts = ws_ssh_dir / "known_hosts"

    root_writable = _can_write_root_known_hosts(ssh_dir, known_hosts)
    if root_writable and ws_known_hosts.is_file() and not known_hosts.exists():
        try:
            shutil.copy2(ws_known_hosts, known_hosts)
            os.chmod(known_hosts, 0o600)
        except OSError:
            pass

    if _env("PLUMB_LAB_AUTO_KEYSCAN", "1") == "0":
        return

    compute = cfg.get("compute") or {}
    if not compute.get("default"):
        return
    nodes = compute.get("nodes") or {}
    if not isinstance(nodes, dict):
        return

    added_lines: list[str] = []
    for node in nodes.values():
        if not isinstance(node, dict) or node.get("transport", "ssh") != "ssh":
            continue
        if not node.get("authorized"):
            continue
        host = str(node.get("host") or "").strip()
        if not host or host in PLACEHOLDER_HOSTS:
            continue
        try:
            port = int(node.get("port") or 22)
        except (TypeError, ValueError):
            port = 22
        if _known_host_present(known_hosts, host, port):
            continue
        if _known_host_present(ws_known_hosts, host, port):
            if root_writable:
                try:
                    shutil.copy2(ws_known_hosts, known_hosts)
                    os.chmod(known_hosts, 0o600)
                except OSError:
                    pass
            continue

        try:
            res = subprocess.run(
                ["ssh-keyscan", "-T", "5", "-p", str(port), host],
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        key_lines = [
            line.strip()
            for line in res.stdout.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if key_lines:
            added_lines.extend(key_lines)

    if added_lines:
        ws_ssh_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(ws_ssh_dir, 0o700)
        blob = "\n".join(added_lines) + "\n"
        with ws_known_hosts.open("a", encoding="utf-8") as fh:
            fh.write(blob)
        os.chmod(ws_known_hosts, 0o600)
        if root_writable:
            try:
                with known_hosts.open("a", encoding="utf-8") as fh:
                    fh.write(blob)
                os.chmod(known_hosts, 0o600)
            except OSError:
                pass


def main(template_path: pathlib.Path | None = None) -> int:
    ws = pathlib.Path(_env("PLUMB_WORKSPACE", "/workspace"))
    ws.mkdir(parents=True, exist_ok=True)
    cfg_path = ws / "plumb.json"
    tpl_path = template_path or TEMPLATE_PATH

    force_init = "--init-only" in sys.argv
    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text("utf-8"))
        created = False
    else:
        cfg = json.loads(tpl_path.read_text("utf-8"))
        created = True

    changed = created

    # Clean empty template placeholder password so local-only / keyless runs never trip Secret("")
    tpl_lab = ((cfg.get("compute") or {}).get("nodes") or {}).get("lab")
    if isinstance(tpl_lab, dict) and tpl_lab.get("auth") == {"password": ""}:
        tpl_lab.pop("auth", None)
        changed = True

    # 1. Model provider configuration
    base_url = _env("PLUMB_MODEL_BASE_URL")
    model_name = _env("PLUMB_MODEL_NAME")
    allow_http_raw = _env("PLUMB_MODEL_ALLOW_INSECURE_HTTP").lower()
    if base_url or model_name or allow_http_raw:
        models = cfg.setdefault("models", {})
        providers = models.setdefault("providers", {})
        providers.setdefault("official", {})
        custom = providers.setdefault("custom", {})
        explicit_proto = _env("PLUMB_MODEL_PROTOCOL")
        if explicit_proto:
            custom["protocol"] = explicit_proto
        elif base_url:
            inferred = _infer_protocol(base_url, model_name)
            custom["protocol"] = inferred if inferred != "responses" else (custom.get("protocol") or "responses")
        else:
            custom["protocol"] = custom.get("protocol") or "responses"
        if base_url:
            custom["base_url"] = base_url
        if allow_http_raw in ("1", "true", "yes"):
            custom["allow_insecure_http"] = True
        elif allow_http_raw in ("0", "false", "no"):
            custom["allow_insecure_http"] = False
        if model_name:
            custom["model"] = model_name
        elif not custom.get("model") or custom.get("model") == "YOUR_MODEL_NAME":
            custom["model"] = "deepseek-chat" if "deepseek" in base_url.lower() else "gpt-5.3-codex"
        custom["api_key_env"] = "PLUMB_MODEL_API_KEY"
        custom["api_key"] = {"env": "PLUMB_MODEL_API_KEY"}
        custom.setdefault("max_inflight", _parse_int_env("PLUMB_MODEL_MAX_INFLIGHT", 8))
        models["default"] = "custom"
        models.setdefault(
            "app_server",
            {"initialize_timeout_s": 180, "rpc_timeout_s": 30, "max_starting": 4},
        )
        changed = True

    # 2. Optional workflow profile
    workflow_profile = _env("PLUMB_WORKFLOW_PROFILE")
    if workflow_profile:
        workflow_profile = WORKFLOW_PROFILE_ALIASES.get(workflow_profile, workflow_profile)
        cfg.setdefault("research", {})["workflow_profile"] = workflow_profile
        changed = True

    # 3. Optional lab node configuration (docker container OR external SSH VM; skipped for local-only quickstarts)
    lab_transport = _env("PLUMB_LAB_TRANSPORT").lower()
    lab_host = _env("PLUMB_LAB_HOST")
    lab_container = _env("PLUMB_LAB_CONTAINER")
    lab_password = _env("PLUMB_LAB_PASSWORD")
    lab_key_file = _env("PLUMB_LAB_KEY_FILE")
    lab_volume = _env("PLUMB_LAB_HOST_VOLUME_ROOT")

    is_docker_lab = lab_transport == "docker" or (bool(lab_container) and lab_transport != "ssh")
    has_ssh_lab = not is_docker_lab and bool(lab_host and lab_host not in UNSET_HOST_PLACEHOLDERS)

    if is_docker_lab or has_ssh_lab:
        compute = cfg.setdefault("compute", {})
        nodes = compute.setdefault("nodes", {})
        lab = nodes.setdefault("lab", {})
        lab["user"] = _env("PLUMB_LAB_USER", str(lab.get("user") or "root"))
        lab.setdefault("python", "python3")
        lab["remote_root"] = _env("PLUMB_LAB_REMOTE_ROOT", str(lab.get("remote_root") or "/opt/plumb-lab"))
        lab["product_dir"] = _env("PLUMB_LAB_PRODUCT_DIR", str(lab.get("product_dir") or "/product"))
        lab["dedicated"] = True
        lab["authorized"] = True
        lab["allow_setup"] = True

        if is_docker_lab:
            container_name = (
                lab_container
                or (lab_host if lab_host and lab_host not in PLACEHOLDER_HOSTS else "")
                or str(lab.get("container") or "")
                or "plumb-local-lab"
            )
            lab["transport"] = "docker"
            lab["container"] = container_name
            lab["host"] = container_name
            lab.pop("auth", None)
            if lab_volume:
                lab["host_volume_root"] = lab_volume
        else:
            lab.pop("transport", None)
            lab.pop("container", None)
            lab["host"] = lab_host
            lab["port"] = _parse_int_env("PLUMB_LAB_PORT", int(lab.get("port") or 22))
            if lab_key_file:
                lab["auth"] = {"identity_file": lab_key_file}
            elif lab_password:
                lab["auth"] = {"password": lab_password}
            else:
                lab.pop("auth", None)

        compute["default"] = "lab"
        research = cfg.setdefault("research", {})
        research["default_node"] = "lab"
        research["environment_preparation"] = "auto"
        deployment = research.setdefault("deployment", {})
        deployment.setdefault("allowed_modes", ["container", "emulation"])
        deployment.setdefault("research_order", "adaptive")
        changed = True

    if changed:
        payload = json.dumps(cfg, ensure_ascii=False, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".plumb-json-", dir=str(ws))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, cfg_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    _sync_known_hosts(ws, cfg)

    if force_init:
        action = "Initialized" if created else "Updated"
        print(f"{action} {cfg_path}")
        if not base_url and not is_docker_lab and not has_ssh_lab:
            print("Set PLUMB_MODEL_BASE_URL and PLUMB_MODEL_NAME (plus optional PLUMB_LAB_TRANSPORT=docker or PLUMB_LAB_HOST).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
