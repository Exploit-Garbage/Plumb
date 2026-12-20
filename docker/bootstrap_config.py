#!/usr/bin/env python3
"""Turnkey workspace config & SSH host-key bootstrap for the Plumb control-plane container.

Users only need to provide:
  - Model endpoint & key: PLUMB_MODEL_BASE_URL, PLUMB_MODEL_API_KEY (+ optional PLUMB_MODEL_NAME)
  - Lab host & auth:      PLUMB_LAB_HOST, PLUMB_LAB_PASSWORD (or PLUMB_LAB_KEY_FILE)
                          (+ optional PLUMB_LAB_USER, PLUMB_LAB_PORT, PLUMB_LAB_PRODUCT_DIR,
                           PLUMB_LAB_REMOTE_ROOT)

Generates or updates <PLUMB_WORKSPACE>/plumb.json cleanly without echoing secrets, and
performs Trust-On-First-Use (TOFU) SSH host-key pinning persisted under
<PLUMB_WORKSPACE>/.ssh/known_hosts so Paramiko's RejectPolicy works out of the box across
ephemeral `docker run --rm` invocations while still enforcing real host-key verification.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys


TEMPLATE_PATH = pathlib.Path("/app/plumb.example.json")
ROOT_SSH_DIR = pathlib.Path("/root/.ssh")
ROOT_KNOWN_HOSTS = ROOT_SSH_DIR / "known_hosts"
PLACEHOLDER_HOSTS = {"", "192.0.2.10", "192.0.2.1", "example.com", "YOUR_LAB_HOST"}


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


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


def _can_write_root_known_hosts() -> bool:
    if ROOT_KNOWN_HOSTS.exists():
        return os.access(ROOT_KNOWN_HOSTS, os.W_OK)
    return os.access(ROOT_SSH_DIR, os.W_OK)


def _sync_known_hosts(ws: pathlib.Path, cfg: dict) -> None:
    """Restore persisted workspace known_hosts and TOFU-pin any new configured lab nodes."""
    ROOT_SSH_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(ROOT_SSH_DIR, 0o700)

    ws_ssh_dir = ws / ".ssh"
    ws_known_hosts = ws_ssh_dir / "known_hosts"

    # If operator mounted /root/.ssh/known_hosts read-only, respect it untouched.
    root_writable = _can_write_root_known_hosts()
    if root_writable and ws_known_hosts.is_file() and not ROOT_KNOWN_HOSTS.exists():
        shutil.copy2(ws_known_hosts, ROOT_KNOWN_HOSTS)
        os.chmod(ROOT_KNOWN_HOSTS, 0o600)

    if _env("PLUMB_LAB_AUTO_KEYSCAN", "1") == "0":
        return

    nodes = (cfg.get("compute") or {}).get("nodes") or {}
    if not isinstance(nodes, dict):
        return

    added_lines: list[str] = []
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        host = str(node.get("host") or "").strip()
        if not host or host in PLACEHOLDER_HOSTS:
            continue
        try:
            port = int(node.get("port") or 22)
        except (TypeError, ValueError):
            port = 22
        if _known_host_present(ROOT_KNOWN_HOSTS, host, port):
            continue
        if _known_host_present(ws_known_hosts, host, port):
            if root_writable:
                shutil.copy2(ws_known_hosts, ROOT_KNOWN_HOSTS)
                os.chmod(ROOT_KNOWN_HOSTS, 0o600)
            continue

        # Trust-On-First-Use scan; fail softly so offline/CI checks still succeed.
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
            with ROOT_KNOWN_HOSTS.open("a", encoding="utf-8") as fh:
                fh.write(blob)
            os.chmod(ROOT_KNOWN_HOSTS, 0o600)


def main() -> int:
    ws = pathlib.Path(_env("PLUMB_WORKSPACE", "/workspace"))
    ws.mkdir(parents=True, exist_ok=True)
    cfg_path = ws / "plumb.json"

    force_init = "--init-only" in sys.argv
    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text("utf-8"))
        created = False
    else:
        cfg = json.loads(TEMPLATE_PATH.read_text("utf-8"))
        created = True

    changed = created

    # 1. Model provider configuration (endpoint + model + env-referenced API key)
    base_url = _env("PLUMB_MODEL_BASE_URL")
    model_name = _env("PLUMB_MODEL_NAME")
    if base_url or model_name:
        models = cfg.setdefault("models", {})
        providers = models.setdefault("providers", {})
        providers.setdefault("official", {})
        custom = providers.setdefault("custom", {})
        custom["protocol"] = _env("PLUMB_MODEL_PROTOCOL", "responses")
        if base_url:
            custom["base_url"] = base_url
        if model_name:
            custom["model"] = model_name
        elif not custom.get("model") or custom.get("model") == "YOUR_MODEL_NAME":
            custom["model"] = "deepseek-chat" if "deepseek" in base_url.lower() else "gpt-5.3-codex"
        custom["api_key_env"] = "PLUMB_MODEL_API_KEY"
        custom["api_key"] = {"env": "PLUMB_MODEL_API_KEY"}
        custom.setdefault("max_inflight", int(_env("PLUMB_MODEL_MAX_INFLIGHT", "8")))
        models["default"] = "custom"
        models.setdefault(
            "app_server",
            {"initialize_timeout_s": 180, "rpc_timeout_s": 30, "max_starting": 4},
        )
        changed = True

    # 2. Authorized external SSH lab node configuration (host + password or key file)
    lab_host = _env("PLUMB_LAB_HOST")
    lab_password = os.environ.get("PLUMB_LAB_PASSWORD")
    lab_key_file = _env("PLUMB_LAB_KEY_FILE")
    if lab_host or lab_password is not None or lab_key_file:
        compute = cfg.setdefault("compute", {})
        nodes = compute.setdefault("nodes", {})
        lab = nodes.setdefault("lab", {})
        if lab_host:
            lab["host"] = lab_host
        lab["port"] = int(_env("PLUMB_LAB_PORT", str(lab.get("port") or 22)))
        lab["user"] = _env("PLUMB_LAB_USER", str(lab.get("user") or "root"))
        lab.setdefault("python", "python3")
        lab["remote_root"] = _env("PLUMB_LAB_REMOTE_ROOT", str(lab.get("remote_root") or "/opt/plumb-lab"))
        lab["product_dir"] = _env("PLUMB_LAB_PRODUCT_DIR", str(lab.get("product_dir") or "/product"))
        lab["dedicated"] = True
        lab["authorized"] = True
        lab["allow_setup"] = True
        if lab_key_file:
            lab["auth"] = {"identity_file": lab_key_file}
        elif lab_password is not None:
            lab["auth"] = {"password": lab_password}
        compute["default"] = "lab"

        research = cfg.setdefault("research", {})
        research["default_node"] = "lab"
        research["environment_preparation"] = "auto"
        deployment = research.setdefault("deployment", {})
        deployment.setdefault("allowed_modes", ["container", "emulation"])
        deployment.setdefault("research_order", "adaptive")
        changed = True

    if changed:
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(cfg_path, 0o600)

    # 3. Restore persisted /workspace/.ssh/known_hosts and TOFU-pin new lab host keys
    _sync_known_hosts(ws, cfg)

    if force_init:
        action = "Initialized" if created else "Updated"
        print(f"{action} {cfg_path}")
        if not base_url and not lab_host:
            print("Set PLUMB_MODEL_BASE_URL, PLUMB_MODEL_NAME, PLUMB_MODEL_API_KEY, PLUMB_LAB_HOST, and PLUMB_LAB_PASSWORD (or edit /workspace/plumb.json).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
