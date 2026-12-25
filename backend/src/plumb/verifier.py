"""Standalone SQLite-free L0 delivery and knowledge-supply contract verifier.

Allows external researchers, CI pipelines, and ``plumb verify-delivery`` to run Plumb's
mechanical ``ExpertContract`` ``OutputSlot`` gates and 20-expert deterministic checker
scripts against a plain directory on disk without initializing ``PlumbService`` or SQLite.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

from plumb.contracts.delivery import Delivery
from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, get_expert_contract
from plumb.kernel.port_gate import (
    _DEFAULT_KB_CONTENT_ROOT,
    _match_path_pattern,
    _resolve_checker_path,
    validate_expert_outputs,
)


def _slot_claims_delivery_json(expert_id: str) -> bool:
    contract = get_expert_contract(expert_id)
    for slot in contract.outputs:
        for rule in slot.files:
            if _match_path_pattern('delivery.json', rule.path):
                return True
    return False


def verify_delivery_directory(
    expert_id: str,
    delivery_dir: str | Path,
    *,
    delivery_json: dict | str | Path | None = None,
    kb_root: str | Path | None = None,
) -> dict:
    """Validate an expert's output directory offline against L0 Typed Port contracts."""
    problems: list[str] = []
    if expert_id not in EXPERT_IO_REGISTRY:
        return {
            'passed': False,
            'expert_id': expert_id,
            'file_count': 0,
            'checked_slots': [],
            'problems': [f'Unknown expert_id {expert_id!r}: not registered in EXPERT_IO_REGISTRY.'],
        }

    root = Path(delivery_dir)
    if not root.exists() or not root.is_dir():
        return {
            'passed': False,
            'expert_id': expert_id,
            'file_count': 0,
            'checked_slots': [],
            'problems': [f'Delivery directory does not exist or is not a directory: {str(root)!r}'],
        }

    contract = get_expert_contract(expert_id)
    claims_delivery_file = _slot_claims_delivery_json(expert_id)

    envelope_payload = None
    if isinstance(delivery_json, dict):
        envelope_payload = delivery_json
    elif isinstance(delivery_json, (str, Path)):
        env_path = Path(delivery_json)
        try:
            envelope_payload = json.loads(env_path.read_text(encoding='utf-8'))
        except Exception as exc:
            problems.append(f'Invalid delivery_json file {str(env_path)!r}: {exc}')
    elif not claims_delivery_file and (root / 'delivery.json').is_file():
        try:
            envelope_payload = json.loads((root / 'delivery.json').read_text(encoding='utf-8'))
        except Exception as exc:
            problems.append(f'Invalid delivery.json envelope: {exc}')

    if envelope_payload is not None:
        try:
            Delivery.from_dict(envelope_payload)
        except Exception as exc:
            problems.append(f'Invalid Delivery schema in delivery.json: {exc}')

    artifacts: list[dict] = []
    for file_path in sorted(p for p in root.rglob('*') if p.is_file()):
        rel_posix = file_path.relative_to(root).as_posix()
        if rel_posix == 'delivery.json' and not claims_delivery_file and delivery_json is None:
            continue
        raw_bytes = file_path.read_bytes()
        artifacts.append({
            'relative_path': rel_posix,
            'bytes_data': raw_bytes,
            'bytes': len(raw_bytes),
            'sha256': hashlib.sha256(raw_bytes).hexdigest(),
        })

    gate_errors = validate_expert_outputs(
        expert_id,
        artifacts,
        evidence=None,
        task_id='offline-verify',
        kb_root=Path(kb_root) if kb_root is not None else None,
        store=None,
        work=None,
    )
    problems.extend(gate_errors)

    return {
        'passed': len(problems) == 0,
        'expert_id': expert_id,
        'file_count': len(artifacts),
        'checked_slots': [slot.name for slot in contract.outputs],
        'problems': problems,
    }


def validate_knowledge_supply_contracts(kb_root: str | Path | None = None) -> dict:
    """Verify checker_script resolution and 20-expert STATE_RESULTS isomorphism when present."""
    effective_root = Path(kb_root) if kb_root is not None else _DEFAULT_KB_CONTENT_ROOT
    problems: list[str] = []
    checked_experts = 0

    for expert_id, contract in sorted(EXPERT_IO_REGISTRY.items()):
        expert_dir = effective_root / 'experts' / expert_id
        if not expert_dir.is_dir():
            continue
        checked_experts += 1
        for slot in contract.outputs:
            if not slot.checker_script:
                continue
            resolved = _resolve_checker_path(expert_id, slot.checker_script, effective_root)
            if resolved is None:
                problems.append(
                    f'[{expert_id}] missing checker_script {slot.checker_script!r} under {str(effective_root)!r}'
                )

    spec_path = effective_root / 'common' / 'scripts' / 'static_audit_spec.py'
    experts_dir = effective_root / 'experts'
    if spec_path.is_file() and experts_dir.is_dir():
        spec = importlib.util.spec_from_file_location('_plumb_static_audit_spec_verify', spec_path)
        if spec is not None and spec.loader is not None:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            iso_errors = mod.validate_state_results_isomorphism(effective_root)
            problems.extend(iso_errors)

    return {
        'passed': len(problems) == 0,
        'checked_experts': checked_experts,
        'problems': problems,
    }
