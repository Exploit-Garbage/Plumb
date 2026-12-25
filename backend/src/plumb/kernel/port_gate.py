"""Deterministic L0 Typed Port Output Gate & Declarative Artifact Contract Adapter.

Replaces brittle ``AGENTS.md`` Markdown-tree regex scraping and ad-hoc per-expert kernel schema
checks with declarative validation driven directly from ``plumb.contracts.io_registry``.
"""

from __future__ import annotations

import ast
from collections import Counter
import csv
import fnmatch
import hashlib
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import re
import tempfile
from typing import Sequence

from plumb.contracts.io_registry import (
    FileRule,
    INTERFACE_LOCATION_KEYS,
    OutputSlot,
    PortType,
    VALID_INTERFACE_PROTOCOLS,
    get_expert_contract,
)
from plumb.kernel.artifact_validation import _host_archive_problem

_DEFAULT_KB_CONTENT_ROOT = (
    Path(__file__).resolve().parents[1] / 'modules' / 'knowledge' / 'content'
)
_STATIC_JSON_LIST_COLS = ('evidence_refs', 'point_ids', 'gap_ids')
_STATIC_SUMMARY_FENCE_RE = re.compile(
    r'```json\s+static-audit-summary\s*\n(.*?)```',
    re.DOTALL,
)
_RUNTIME_CAPABILITY_KEYS = (
    'container_up',
    'http_reachable',
    'tcp_service_reachable',
    'local_harness_ready',
    'app_initialized',
    'auth_ready',
    'full_business_ready',
)
_DEPLOYMENT_RESULT_STATE_KEYS = (
    'server_address',
    'has_installation_flow',
    'installation_completed',
    'login_verified',
    'login_page_is_install_state',
    'pages_after_login_accessible',
)
_LEGACY_ROUTE_REGISTRY_REQUIRED = (
    'network_interfaces.csv',
    'route_source_candidates.json',
    'route_registry.json',
    'route_registry_check.json',
    'analysis_report.md',
)
_FORBIDDEN_INTERFACE_LOCATION_KEYS = ('shards', 'interfaces', 'candidates')
_MAX_ROWS_PER_INTERFACE_SHARD = 500
_AUTH_AUDITOR_ALLOW_EMPTY_CSVS = frozenset({
    'hardening_controls.csv',
    'bypass_plan_index.csv',
    'public_sources.csv',
})
_SAFE_FINDING_SEGMENT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$')
_CANONICAL_RCE_AUTH_MODES = frozenset({'unauth_rce', 'auth_rce'})
_RCE_AUTH_MODE_ALIASES = frozenset({
    'unauth_rce',
    'auth_rce',
    'unauthenticated_rce',
    'authenticated_rce',
    'unauth',
    'auth',
    'rce',
    'remote_code_execution',
})
_VALID_CHAIN_RCE_EFFECTS = frozenset({
    'remote_code_execution',
    'unauth_rce',
    'auth_rce',
    'rce',
})
_CHAIN_STATUS_COMPLETE_ALIASES = frozenset({'complete', 'verified', 'done', 'confirmed', 'completed'})


def _normalize_auth_mode_token(value) -> str:
    if not isinstance(value, str):
        return ''
    return re.sub(r'[\s-]+', '_', value.strip().lower())
_EXT_TO_STACKS: dict[str, tuple[str, ...]] = {
    '.jar': ('java', 'jar'),
    '.war': ('java', 'jar', 'war'),
    '.ear': ('java', 'jar'),
    '.class': ('java', 'jar'),
    '.java': ('java',),
    '.jsp': ('java',),
    '.kt': ('java',),
    '.groovy': ('java',),
    '.py': ('python',),
    '.pyw': ('python',),
    '.pyc': ('python', 'pyc'),
    '.pyo': ('python', 'pyc'),
    '.php': ('php',),
    '.phtml': ('php',),
    '.go': ('go',),
    '.js': ('node', 'nodejs'),
    '.mjs': ('node', 'nodejs'),
    '.cjs': ('node', 'nodejs'),
    '.ts': ('node', 'nodejs'),
    '.tsx': ('node', 'nodejs'),
    '.jsx': ('node', 'nodejs'),
    '.dll': ('dotnet',),
    '.exe': ('pe', 'native'),
    '.cs': ('dotnet',),
    '.cshtml': ('dotnet',),
    '.aspx': ('dotnet',),
    '.so': ('elf', 'native'),
    '.elf': ('elf', 'native'),
    '.o': ('elf', 'native'),
    '.dylib': ('elf', 'native'),
    '.apk': ('apk', 'java'),
    '.dex': ('apk', 'java'),
    '.wasm': ('wasm',),
    '.rb': ('ruby',),
    '.c': ('c',),
    '.cpp': ('cpp',),
    '.cc': ('cpp',),
    '.cxx': ('cpp',),
    '.rs': ('rust',),
    '.lua': ('lua',),
}
_COMPILED_EXTENSIONS = frozenset({
    '.jar', '.war', '.ear', '.class', '.pyc', '.pyo', '.dll', '.exe',
    '.so', '.elf', '.o', '.dylib', '.apk', '.dex', '.wasm',
})
_COMPILED_STACK_TAGS = frozenset({
    'jar', 'war', 'ear', 'class', 'pyc', 'apk', 'dex', 'elf', 'native', 'binary', 'pe', 'wasm',
})
_STACK_ALIAS_MAP: dict[str, tuple[str, ...]] = {
    'javascript': ('node', 'nodejs'),
    'typescript': ('node', 'nodejs'),
    'js': ('node', 'nodejs'),
    'ts': ('node', 'nodejs'),
    'node': ('node', 'nodejs'),
    'nodejs': ('node', 'nodejs'),
    'csharp': ('dotnet',),
    'c#': ('dotnet',),
    'golang': ('go',),
    'py': ('python',),
}
_ALLOWED_INTERFACE_PROTOCOLS = frozenset({
    *VALID_INTERFACE_PROTOCOLS,
    'xml-rpc',
    'json-rpc',
})


def _match_path_pattern(rel_path: str, pattern: str) -> bool:
    norm_path = PurePosixPath(rel_path).as_posix().lstrip('/')
    norm_pat = PurePosixPath(pattern).as_posix().lstrip('/')
    if '**' in norm_pat:
        regex_parts: list[str] = ['^']
        i = 0
        while i < len(norm_pat):
            if norm_pat[i:i + 3] == '**/':
                regex_parts.append('(?:.+/)?')
                i += 3
            elif norm_pat[i:i + 2] == '**':
                regex_parts.append('.*')
                i += 2
            elif norm_pat[i] == '*':
                regex_parts.append('[^/]*')
                i += 1
            elif norm_pat[i] == '?':
                regex_parts.append('[^/]')
                i += 1
            else:
                regex_parts.append(re.escape(norm_pat[i]))
                i += 1
        regex_parts.append('$')
        return bool(re.match(''.join(regex_parts), norm_path))
    path_parts = norm_path.split('/')
    pat_parts = norm_pat.split('/')
    if len(path_parts) != len(pat_parts):
        return False
    return all(fnmatch.fnmatchcase(p, g) for p, g in zip(path_parts, pat_parts))


def declarative_output_contract(expert_id: str) -> dict:
    """Build a ``WorkOrder.artifact_contract``-compatible dictionary from ``EXPERT_IO_REGISTRY``.

    Provides both legacy keys (``required_paths``, ``conditional_paths``, ``csv_columns``,
    ``markdown_sections``) and typed-port keys (``csv_headers``, ``json_keys``, ``ports``)
    so ``expert_policy.py`` can drop Markdown-tree regex scraping cleanly.
    """
    contract = get_expert_contract(expert_id)
    required_paths: list[str] = []
    conditional_paths: list[str] = []
    csv_headers: dict[str, list[str]] = {}
    json_keys: dict[str, list[str]] = {}
    ports: list[dict] = []

    for slot in contract.outputs:
        slot_files: list[dict] = []
        for rule in slot.files:
            is_pattern = rule.is_glob or ('*' in rule.path) or ('?' in rule.path)
            if rule.required and (not is_pattern or not slot.allow_empty_denominator):
                if rule.path not in required_paths:
                    required_paths.append(rule.path)
            else:
                if rule.path not in conditional_paths and rule.path not in required_paths:
                    conditional_paths.append(rule.path)
            if rule.csv_columns:
                csv_headers[rule.path] = list(rule.csv_columns)
            if rule.json_required_keys:
                json_keys[rule.path] = list(rule.json_required_keys)
            slot_files.append({
                'path': rule.path,
                'format': rule.format,
                'required': rule.required,
                'is_glob': is_pattern,
                'allow_empty_rows': rule.allow_empty_rows,
                'csv_columns': list(rule.csv_columns),
                'json_required_keys': list(rule.json_required_keys),
            })
        ports.append({
            'name': slot.name,
            'port_type': slot.port_type.value,
            'allow_empty_denominator': slot.allow_empty_denominator,
            'checker_script': slot.checker_script,
            'emits_capabilities': list(slot.emits_capabilities),
            'files': slot_files,
        })

    return {
        'required_paths': required_paths,
        'conditional_paths': conditional_paths,
        'csv_columns': dict(csv_headers),
        'csv_headers': dict(csv_headers),
        'json_keys': json_keys,
        'markdown_sections': {},
        'ports': ports,
    }


def validate_expert_outputs(
    expert_id: str,
    artifacts: Sequence[dict],
    evidence,
    task_id: str,
    kb_root: Path | str | None = None,
    *,
    store=None,
    work=None,
) -> list[str]:
    """Run deterministic L0 Typed Port validation on an expert's submitted artifacts.

    Returns an empty list when all ``OutputSlot`` ``FileRule`` checks and any pinned
    deterministic ``checker_script`` pass; otherwise returns human/machine-actionable error
    strings suitable for immediate rework feedback.
    """
    contract = get_expert_contract(expert_id)
    if not contract.outputs:
        return []

    errors: list[str] = []
    raw_by_path: dict[str, bytes] = {}

    for item in artifacts:
        if not isinstance(item, dict):
            errors.append('artifact entry must be a dict')
            continue
        raw_rel = item.get('relative_path', '')
        if not isinstance(raw_rel, str):
            errors.append(f'invalid artifact relative_path: {raw_rel!r}')
            continue
        if raw_rel != raw_rel.strip() or raw_rel.startswith('/'):
            errors.append(
                f'invalid artifact relative_path {raw_rel!r}: must be a relative path '
                f'without leading slash or surrounding whitespace'
            )
            continue
        rel_path = raw_rel
        if not rel_path or '..' in PurePosixPath(rel_path).parts:
            errors.append(f'invalid artifact relative_path: {rel_path!r}')
            continue
        if rel_path in raw_by_path:
            errors.append(f'duplicate submitted artifact path: {rel_path!r}')
            continue
        try:
            raw_by_path[rel_path] = _read_artifact_bytes(item, evidence, task_id)
        except Exception as exc:
            errors.append(f'cannot read artifact {rel_path!r}: {exc}')

    if errors:
        return errors

    for slot in contract.outputs:
        slot_errors = _validate_slot_rules(
            slot,
            raw_by_path,
            store=store,
            evidence=evidence,
            task_id=task_id,
            work=work,
        )
        errors.extend(slot_errors)
        if slot.checker_script and not slot_errors:
            errors.extend(
                _run_slot_checker_script(
                    expert_id=expert_id,
                    slot=slot,
                    raw_by_path=raw_by_path,
                    kb_root=Path(kb_root) if kb_root is not None else None,
                    work=work,
                )
            )

    if not errors and store is not None and work is not None:
        errors.extend(
            _validate_cross_delivery_uniqueness(
                store=store, evidence=evidence, task_id=task_id,
                work=work, expert_id=expert_id, raw_by_path=raw_by_path,
            )
        )

    return errors


def _validate_cross_delivery_uniqueness(
    *, store, evidence, task_id: str, work, expert_id: str, raw_by_path: dict[str, bytes],
) -> list[str]:
    """Fail-closed L0 guard blocking duplicate active chain_id / poc_id across unrelated deliveries."""
    spec = {
        'chain_analyst': (PortType.ATTACK_CHAIN_SET.value, 'chain_index.csv', 'chain_id'),
        'poc_author': (PortType.VERIFIED_EXPLOIT_SET.value, 'poc_index.csv', 'poc_id'),
    }.get(expert_id)
    if spec is None or evidence is None or not hasattr(store, '_repo'):
        return []
    port_type_val, index_path, id_col = spec
    raw_csv = raw_by_path.get(index_path)
    if not raw_csv:
        return []
    try:
        submitted_ids = {
            str(row.get(id_col) or '').strip()
            for row in csv.DictReader(io.StringIO(raw_csv.decode('utf-8-sig'), newline=''))
            if str(row.get(id_col) or '').strip()
        }
    except Exception:
        return []
    if not submitted_ids:
        return []

    orders = [stored.record for stored in store.list_work_orders(task_id)] if hasattr(store, 'list_work_orders') else []
    orders_by_id = {o.work_order_id: o for o in orders}
    # Only completed replacements retire an old peer; failed/blocked/cancelled replacements never
    # waive duplicate detection. Also walk this work order's own replacement_of ancestor chain.
    replaced_wos = {
        o.replacement_of for o in orders
        if getattr(o, 'replacement_of', '') and getattr(o, 'status', '') == 'completed'
    }
    own_wo = getattr(work, 'work_order_id', '')
    cur_rep = getattr(work, 'replacement_of', '')
    seen_rep: set[str] = set()
    while cur_rep and cur_rep not in seen_rep:
        seen_rep.add(cur_rep)
        replaced_wos.add(cur_rep)
        parent = orders_by_id.get(cur_rep)
        cur_rep = getattr(parent, 'replacement_of', '') if parent is not None else ''

    errors: list[str] = []
    for rec_id, body, _rev in store._repo.list_collection('port_packets', task_id=task_id):
        if (body.get('port_type') != port_type_val
                or body.get('producer_expert_id') != expert_id
                or body.get('status') != 'accepted'):
            continue
        peer_wo = str(body.get('work_order_id') or '')
        if not peer_wo or peer_wo == own_wo or peer_wo in replaced_wos:
            continue
        peer_art = next(
            (art for art in (body.get('artifacts') or ())
             if isinstance(art, dict) and art.get('relative_path') == index_path and art.get('artifact_ref')),
            None,
        )
        if peer_art is None or not evidence.exists(task_id, str(peer_art['artifact_ref'])):
            continue
        try:
            peer_raw = evidence.read_bytes(task_id, str(peer_art['artifact_ref']))
            peer_ids = {
                str(row.get(id_col) or '').strip()
                for row in csv.DictReader(io.StringIO(peer_raw.decode('utf-8-sig'), newline=''))
                if str(row.get(id_col) or '').strip()
            }
        except Exception:
            continue
        dups = sorted(submitted_ids & peer_ids)
        if dups:
            pkt_id = str(body.get('packet_id') or rec_id)
            errors.append(
                f'[duplicate_active_{id_col}] {id_col} {dups!r} already published by active accepted '
                f'{expert_id} work order {peer_wo} ({pkt_id}); do not duplicate existing {id_col} '
                f'without replacement_of or incremental delta scoping (emit only new {id_col}s, '
                f'or replace {peer_wo}).'
            )
    return errors


def _read_artifact_bytes(item: dict, evidence, task_id: str) -> bytes:
    if 'bytes_data' in item and isinstance(item['bytes_data'], (bytes, bytearray)):
        return bytes(item['bytes_data'])
    if 'content' in item and isinstance(item['content'], (bytes, str)):
        val = item['content']
        return val if isinstance(val, bytes) else val.encode('utf-8')
    ref = item.get('artifact_ref')
    if not ref or evidence is None:
        raise ValueError('missing artifact_ref or evidence store')
    return evidence.read_bytes(task_id, str(ref))


def _is_nonneg_int(val) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _validate_interface_location_json(slot_name: str, raw: bytes) -> list[str]:
    try:
        doc = json.loads(raw.decode('utf-8'))
    except Exception:
        return []
    if not isinstance(doc, dict):
        return [f'[{slot_name}] interface_location.json must be a JSON object']

    errors: list[str] = []
    forbidden_present = [k for k in _FORBIDDEN_INTERFACE_LOCATION_KEYS if k in doc]
    if forbidden_present:
        errors.append(
            f'[{slot_name}] interface_location.json must be O(1) and forbids embedded large arrays: '
            f'{forbidden_present!r}'
        )

    missing_keys = [k for k in INTERFACE_LOCATION_KEYS if k not in doc]
    if missing_keys:
        errors.append(
            f'[{slot_name}] interface_location.json missing required keys '
            f'{missing_keys!r} (required={list(INTERFACE_LOCATION_KEYS)!r})'
        )

    if doc.get('schema') != 'interface-inventory/v1':
        errors.append(
            f"[{slot_name}] interface_location.json schema must equal 'interface-inventory/v1', "
            f"got {doc.get('schema')!r}"
        )

    inv_dir = doc.get('inventory_dir_abs')
    if (
        not isinstance(inv_dir, str)
        or not inv_dir.strip()
        or '\x00' in inv_dir
        or not inv_dir.startswith('/')
        or '..' in PurePosixPath(inv_dir).parts
    ):
        errors.append(
            f'[{slot_name}] interface_location.json inventory_dir_abs must be an absolute POSIX path'
        )

    shard_count = doc.get('shard_count')
    interface_count = doc.get('interface_count')
    if not _is_nonneg_int(shard_count):
        errors.append(
            f'[{slot_name}] interface_location.json shard_count must be a nonnegative integer'
        )
    if not _is_nonneg_int(interface_count):
        errors.append(
            f'[{slot_name}] interface_location.json interface_count must be a nonnegative integer'
        )
    if _is_nonneg_int(shard_count) and _is_nonneg_int(interface_count):
        if interface_count > 0 and shard_count == 0:
            errors.append(
                f'[{slot_name}] interface_location.json shard_count must be >= 1 when interface_count > 0'
            )
        elif interface_count > 0 and interface_count > shard_count * _MAX_ROWS_PER_INTERFACE_SHARD:
            errors.append(
                f'[{slot_name}] interface_location.json interface_count ({interface_count}) exceeds '
                f'{_MAX_ROWS_PER_INTERFACE_SHARD}-row shard capacity ({shard_count} * {_MAX_ROWS_PER_INTERFACE_SHARD})'
            )

    proto_counts = doc.get('protocol_counts')
    if not isinstance(proto_counts, dict):
        errors.append(
            f'[{slot_name}] interface_location.json protocol_counts must be a JSON object'
        )
    else:
        bad_protos = [
            k for k in proto_counts
            if not isinstance(k, str) or k.strip().lower() not in _ALLOWED_INTERFACE_PROTOCOLS
        ]
        if bad_protos:
            errors.append(
                f'[{slot_name}] interface_location.json protocol_counts contains invalid protocols: '
                f'{bad_protos!r}'
            )
        bad_vals = [k for k, v in proto_counts.items() if not _is_nonneg_int(v)]
        if bad_vals:
            errors.append(
                f'[{slot_name}] interface_location.json protocol_counts values must be nonnegative '
                f'integers (invalid keys: {bad_vals!r})'
            )
        elif _is_nonneg_int(interface_count):
            total_proto = sum(proto_counts.values())
            if total_proto != interface_count:
                errors.append(
                    f'[{slot_name}] interface_location.json protocol_counts sum ({total_proto}) '
                    f'must equal interface_count ({interface_count})'
                )

    sample_id = doc.get('sample_interface_id')
    if not isinstance(sample_id, str):
        errors.append(
            f'[{slot_name}] interface_location.json sample_interface_id must be a string'
        )
    elif _is_nonneg_int(interface_count) and interface_count > 0 and not sample_id.strip():
        errors.append(
            f'[{slot_name}] interface_location.json sample_interface_id must be nonempty when '
            f'interface_count > 0'
        )

    if doc.get('coverage_state') not in ('complete', 'partial'):
        errors.append(
            f"[{slot_name}] interface_location.json coverage_state must be 'complete' or 'partial'"
        )

    open_gaps = doc.get('open_gaps')
    if not isinstance(open_gaps, list) or not all(_valid_open_gap_entry(g) for g in open_gaps):
        errors.append(
            f'[{slot_name}] interface_location.json open_gaps must be an array of nonempty strings '
            f'or compact gap objects'
        )

    ev_refs = doc.get('evidence_refs')
    if not isinstance(ev_refs, list) or not all(isinstance(r, str) and r.strip() for r in ev_refs):
        errors.append(
            f'[{slot_name}] interface_location.json evidence_refs must be an array of nonempty strings'
        )

    return errors


def _valid_open_gap_entry(entry) -> bool:
    if isinstance(entry, str):
        return bool(entry.strip())
    if isinstance(entry, dict) and entry:
        try:
            encoded = json.dumps(entry, ensure_ascii=False)
        except (TypeError, ValueError):
            return False
        return len(encoded) <= 2048 and any(
            isinstance(v, str) and bool(v.strip()) for v in entry.values()
        )
    return False


def _validate_restoration_location_json(slot_name: str, rel_path: str, raw: bytes) -> list[str]:
    try:
        doc = json.loads(raw.decode('utf-8'))
    except Exception:
        return []
    if not isinstance(doc, dict):
        return [f'[{slot_name}] {rel_path!r} must be a JSON object']

    errors: list[str] = []
    if doc.get('coverage_contract') != 'restoration-coverage/v3':
        errors.append(
            f"[{slot_name}] {rel_path!r} coverage_contract must equal 'restoration-coverage/v3'"
        )
    artifact_id = doc.get('artifact_id')
    if not isinstance(artifact_id, str) or not artifact_id.strip():
        errors.append(f'[{slot_name}] {rel_path!r} artifact_id must be a nonempty string')

    src_root = doc.get('source_root_abs')
    if (
        not isinstance(src_root, str)
        or not src_root.strip()
        or '\x00' in src_root
        or not src_root.startswith('/')
        or '..' in PurePosixPath(src_root).parts
    ):
        errors.append(
            f'[{slot_name}] {rel_path!r} source_root_abs must be an absolute POSIX path'
        )

    closure = doc.get('carrier_closure')
    if not isinstance(closure, dict):
        errors.append(f'[{slot_name}] {rel_path!r} carrier_closure must be a JSON object')
    else:
        req_fields = (
            'primary_code_carrier_count',
            'restored_primary_carrier_count',
            'unresolved_primary_carrier_count',
            'unknown_code_carrier_count',
        )
        bad = [f for f in req_fields if not _is_nonneg_int(closure.get(f))]
        if bad:
            errors.append(
                f'[{slot_name}] {rel_path!r} carrier_closure fields must be nonnegative integers: '
                f'{bad!r}'
            )
        else:
            primary = closure['primary_code_carrier_count']
            restored = closure['restored_primary_carrier_count']
            unresolved = closure['unresolved_primary_carrier_count']
            if restored + unresolved != primary:
                errors.append(
                    f'[{slot_name}] {rel_path!r} carrier_closure must reconcile '
                    f'restored_primary_carrier_count ({restored}) + '
                    f'unresolved_primary_carrier_count ({unresolved}) == '
                    f'primary_code_carrier_count ({primary})'
                )
    return errors


def _has_nonempty_locator(val) -> bool:
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, dict):
        return any(isinstance(v, str) and bool(v.strip()) for v in val.values())
    return False


def _validate_extraction_location_json(slot_name: str, raw: bytes) -> list[str]:
    try:
        doc = json.loads(raw.decode('utf-8'))
    except Exception:
        return []
    problem = _host_archive_problem(doc)
    return [f'[{slot_name}] extraction_location.json invalid: {problem}'] if problem else []


def _validate_lightweight_static_points(
    slot_name: str,
    raw_by_path: dict[str, bytes],
) -> list[str]:
    errors: list[str] = []
    point_json_folders: set[str] = set()
    point_aux_folders: set[str] = set()

    for rel_path in sorted(raw_by_path):
        parts = PurePosixPath(rel_path).parts
        if len(parts) >= 2 and parts[0] == 'points':
            folder_id = parts[1]
            if len(parts) == 3 and parts[2] == 'point.json':
                point_json_folders.add(folder_id)
            else:
                point_aux_folders.add(folder_id)

        if not _match_path_pattern(rel_path, 'points/*/point.json'):
            continue
        folder_point_id = parts[1]
        try:
            point_obj = json.loads(raw_by_path[rel_path].decode('utf-8'))
        except Exception:
            continue
        if not isinstance(point_obj, dict):
            errors.append(f'[{slot_name}] {rel_path!r} must be a JSON object')
            continue

        raw_pid = point_obj.get('point_id')
        if not isinstance(raw_pid, str) or not raw_pid.strip():
            errors.append(f'[{slot_name}] {rel_path!r} point_id must be a nonempty string')
        elif raw_pid != folder_point_id:
            errors.append(
                f'[{slot_name}] {rel_path!r} point_id {raw_pid!r} does not match '
                f'directory {folder_point_id!r}'
            )

        is_refuted_point = str(point_obj.get('coverage_status') or '').strip().lower() in (
            'refuted', 'not_applicable',
        )
        if not is_refuted_point and not (
            _has_nonempty_locator(point_obj.get('entry_point'))
            or _has_nonempty_locator(point_obj.get('location'))
            or _has_nonempty_locator(point_obj.get('sink'))
        ):
            errors.append(
                f'[{slot_name}] {rel_path!r} requires nonempty entry_point or location'
            )

        vuln_cls = point_obj.get('vuln_class')
        cls_state = point_obj.get('expert_class_state')
        if not (
            (isinstance(vuln_cls, str) and vuln_cls.strip())
            or (isinstance(cls_state, str) and cls_state.strip())
        ):
            errors.append(
                f'[{slot_name}] {rel_path!r} requires nonempty vuln_class or expert_class_state'
            )

        ev_refs = point_obj.get('evidence_refs')
        if (
            not isinstance(ev_refs, list)
            or not ev_refs
            or not all(isinstance(r, str) and r.strip() for r in ev_refs)
        ):
            errors.append(
                f'[{slot_name}] {rel_path!r} requires evidence_refs as a nonempty list of '
                f'nonempty strings'
            )

    for orphan_folder in sorted(point_aux_folders - point_json_folders):
        errors.append(
            f'[{slot_name}] points/{orphan_folder}/ auxiliary files require '
            f'points/{orphan_folder}/point.json'
        )
    return errors


_VALID_TRIGGER_RESULTS = frozenset({
    'yes_on_target', 'no_on_target', 'unknown', 'inconclusive', 'not_reproduced', 'blocked',
})
_VALID_AUTH_SCOPES = frozenset({
    'unauthenticated', 'authenticated_only', 'not_applicable',
})
_CONTRADICTORY_ACHIEVED_STATUSES = frozenset({
    'achieved', 'confirmed', 'passed', 'succeeded', 'complete_exploit',
})


def _validate_trigger_verdicts_csv(slot_name: str, raw: bytes) -> list[str]:
    """Fail-closed L0 consistency check for review_attack_validator trigger_verdicts.csv.

    Preserves compatibility with minimal 5-column test CSVs while forbidding contradictory
    self-declared ``status=achieved`` on non-triggered rows (e.g. ``no_on_target``) and
    validating explicit ``auth_scope`` enum values when the column is present.
    """
    errors: list[str] = []
    try:
        text = raw.decode('utf-8')
        reader = csv.DictReader(io.StringIO(text, newline=''))
        fieldnames = [str(name or '').strip() for name in (reader.fieldnames or ())]
        rows = list(reader)
    except Exception as exc:
        return [f'[{slot_name}] trigger_verdicts.csv is unreadable: {exc}']

    if 'trigger_result' not in fieldnames and 'verdict' not in fieldnames:
        return [f"[{slot_name}] trigger_verdicts.csv must include a 'trigger_result' or 'verdict' column"]

    has_status = 'status' in fieldnames
    has_evidence_ref = 'evidence_ref' in fieldnames
    has_auth_scope = 'auth_scope' in fieldnames
    for idx, row in enumerate(rows, 1):
        tr = str(row.get('trigger_result') or row.get('verdict') or '').strip().lower()
        if not tr or tr not in _VALID_TRIGGER_RESULTS:
            errors.append(
                f'[{slot_name}] trigger_verdicts.csv row {idx}: invalid trigger_result {tr!r}; '
                f'expected one of {sorted(_VALID_TRIGGER_RESULTS)}'
            )
            continue
        if has_status:
            st = str(row.get('status') or '').strip().lower()
            if tr != 'yes_on_target' and st in _CONTRADICTORY_ACHIEVED_STATUSES:
                errors.append(
                    f'[{slot_name}] trigger_verdicts.csv row {idx}: trigger_result={tr!r} '
                    f'contradicts status={st!r}; non-triggered rows must never declare achieved'
                )
        if has_evidence_ref and tr == 'yes_on_target':
            if not str(row.get('evidence_ref') or '').strip():
                errors.append(
                    f'[{slot_name}] trigger_verdicts.csv row {idx}: trigger_result=yes_on_target '
                    f'requires a non-empty evidence_ref'
                )
        if has_auth_scope:
            scope = str(row.get('auth_scope') or '').strip().lower()
            if not scope or scope not in _VALID_AUTH_SCOPES:
                errors.append(
                    f'[{slot_name}] trigger_verdicts.csv row {idx}: invalid auth_scope {scope!r}; '
                    f'expected one of {sorted(_VALID_AUTH_SCOPES)}'
                )
    return errors


def _accepted_active_chain_ids(store, evidence, task_id: str, *, unauth_only: bool = False) -> set[str] | None:
    """Return active, non-stale, non-withdrawn chain_ids from accepted chain_analyst deliveries."""
    if (
        store is None
        or evidence is None
        or not task_id
        or not hasattr(store, 'list_work_orders')
    ):
        return None
    from plumb.kernel.product_findings import (
        _accepted_deliveries,
        _chain_references_withdrawn_vuln,
        _delivery_artifact,
        _has_stale_upstream_packet,
    )

    try:
        chain_entries = _accepted_deliveries(store, task_id, 'chain_analyst')
    except Exception:
        return None
    if not chain_entries:
        return set()
    active_chain_ids: set[str] = set()
    for c_entry in chain_entries:
        if _has_stale_upstream_packet(store, task_id, {c_entry.work_order_id}):
            continue
        c_art = _delivery_artifact(c_entry.delivery, 'chain_index.csv')
        if c_art is None:
            continue
        try:
            c_rows = _parse_csv_dicts(evidence.read_bytes(task_id, c_art['artifact_ref']))
        except Exception:
            continue
        for c_row in c_rows:
            cid = str(c_row.get('chain_id') or '').strip()
            if not cid:
                continue
            if unauth_only and (
                c_row.get('auth_mode') != 'unauth_rce' or c_row.get('chain_status') != 'complete'
            ):
                continue
            if _chain_references_withdrawn_vuln(store, task_id, c_row):
                continue
            active_chain_ids.add(cid)
    return active_chain_ids


def _accepted_unauth_rce_poc_keys(store, evidence, task_id: str) -> set[tuple[str, str]]:
    """Return active, non-stale, non-withdrawn stable 3-of-3 unauth_rce (poc_id, chain_id) pairs."""
    if (
        store is None
        or evidence is None
        or not task_id
        or not hasattr(store, 'list_work_orders')
    ):
        return set()
    from plumb.kernel.product_findings import (
        _accepted_deliveries,
        _chain_references_withdrawn_vuln,
        _delivery_artifact,
        _has_stale_upstream_packet,
    )

    keys: set[tuple[str, str]] = set()
    try:
        poc_entries = _accepted_deliveries(store, task_id, 'poc_author')
        chain_entries = _accepted_deliveries(store, task_id, 'chain_analyst')
    except Exception:
        return set()

    active_chain_ids: set[str] | None = None
    if chain_entries:
        active_chain_ids = set()
        for c_entry in chain_entries:
            if _has_stale_upstream_packet(store, task_id, {c_entry.work_order_id}):
                continue
            c_art = _delivery_artifact(c_entry.delivery, 'chain_index.csv')
            if c_art is None:
                continue
            try:
                c_rows = _parse_csv_dicts(evidence.read_bytes(task_id, c_art['artifact_ref']))
            except Exception:
                continue
            for c_row in c_rows:
                cid = c_row.get('chain_id') or ''
                if (
                    cid
                    and c_row.get('auth_mode') == 'unauth_rce'
                    and c_row.get('chain_status') == 'complete'
                    and not _chain_references_withdrawn_vuln(store, task_id, c_row)
                ):
                    active_chain_ids.add(cid)

    for entry in poc_entries:
        if _has_stale_upstream_packet(store, task_id, {entry.work_order_id}):
            continue
        art = _delivery_artifact(entry.delivery, 'poc_index.csv')
        if art is None:
            continue
        try:
            raw = evidence.read_bytes(task_id, art['artifact_ref'])
            rows = _parse_csv_dicts(raw)
        except Exception:
            continue
        for row in rows:
            if (
                row.get('auth_mode') == 'unauth_rce'
                and row.get('status') == 'stable_artifact'
                and row.get('stability_result') == '3_of_3'
            ):
                pid = row.get('poc_id') or ''
                cid = row.get('chain_id') or ''
                if pid and cid:
                    if active_chain_ids is not None and cid not in active_chain_ids:
                        continue
                    keys.add((pid, cid))
    return keys


def _validate_product_report_bundle(
    slot_name: str,
    raw_by_path: dict[str, bytes],
    *,
    store=None,
    evidence=None,
    task_id: str = '',
    work=None,
    report_json_has_parse_error: bool = False,
) -> list[str]:
    """Fail-closed L0 validator for PRODUCT_REPORT_BUNDLE canonical paths and bindings."""
    errors: list[str] = []
    is_limited_report = getattr(work, 'research_stage', '') == 'host:limited_report'
    required_unauth_pocs = (
        set()
        if is_limited_report
        else _accepted_unauth_rce_poc_keys(store, evidence, task_id)
    )

    if 'report.json' not in raw_by_path:
        if required_unauth_pocs:
            missing_desc = ', '.join(f'({pid}, {cid})' for pid, cid in sorted(required_unauth_pocs))
            errors.append(
                f'[{slot_name}] missing required report.json to bind accepted stable unauth_rce PoCs: '
                f'{missing_desc}'
            )
        return errors

    if report_json_has_parse_error:
        return errors

    try:
        rep_doc = json.loads(raw_by_path['report.json'].decode('utf-8'))
    except Exception:
        return errors

    if not isinstance(rep_doc, dict):
        return [f'[{slot_name}] report.json must be a JSON object']
    if 'findings' not in rep_doc or not isinstance(rep_doc.get('findings'), list):
        return [f"[{slot_name}] report.json must contain a 'findings' list (use [] when no PoCs exist)"]

    seen_keys: set[tuple[str, str]] = set()
    covered_unauth_keys: set[tuple[str, str]] = set()

    for idx, finding in enumerate(rep_doc['findings']):
        if not isinstance(finding, dict):
            errors.append(f'[{slot_name}] report.json findings[{idx}] must be a JSON object')
            continue

        raw_auth = finding.get('auth_mode')
        raw_cid = finding.get('chain_id')
        raw_pid = finding.get('poc_id')
        raw_rpath = finding.get('report_path')

        has_poc_id = raw_pid not in (None, '')
        auth_norm = _normalize_auth_mode_token(raw_auth)
        is_rce_finding = (
            raw_auth in _CANONICAL_RCE_AUTH_MODES
            or has_poc_id
            or auth_norm in _RCE_AUTH_MODE_ALIASES
        )

        if not is_rce_finding:
            if raw_rpath not in (None, ''):
                if not isinstance(raw_rpath, str) or raw_rpath != raw_rpath.strip() or raw_rpath.startswith('/'):
                    errors.append(
                        f'[{slot_name}] report.json findings[{idx}].report_path {raw_rpath!r} '
                        f'must be a clean relative path without leading slash or whitespace'
                    )
                elif raw_rpath not in raw_by_path:
                    errors.append(
                        f'[{slot_name}] report.json findings[{idx}].report_path {raw_rpath!r} '
                        f'was not staged in delivery artifacts'
                    )
            continue

        row_valid = True
        if not isinstance(raw_auth, str) or raw_auth not in _CANONICAL_RCE_AUTH_MODES:
            errors.append(
                f'[{slot_name}] report.json findings[{idx}].auth_mode {raw_auth!r} '
                f"must equal exact 'unauth_rce' or 'auth_rce'"
            )
            row_valid = False
        if not isinstance(raw_cid, str) or not _SAFE_FINDING_SEGMENT_RE.fullmatch(raw_cid):
            errors.append(
                f'[{slot_name}] report.json findings[{idx}].chain_id {raw_cid!r} '
                f'must be a non-empty safe identifier (<=80 chars, no whitespace or slashes)'
            )
            row_valid = False
        if not isinstance(raw_pid, str) or not _SAFE_FINDING_SEGMENT_RE.fullmatch(raw_pid):
            errors.append(
                f'[{slot_name}] report.json findings[{idx}].poc_id {raw_pid!r} '
                f'must be a non-empty safe identifier (<=80 chars, no whitespace or slashes)'
            )
            row_valid = False
        if not row_valid:
            continue

        pair = (raw_pid, raw_cid)
        if pair in seen_keys:
            errors.append(
                f'[{slot_name}] report.json findings[{idx}] duplicates (poc_id={raw_pid!r}, chain_id={raw_cid!r})'
            )
            continue
        seen_keys.add(pair)

        expected_rpath = f'reports/{raw_auth}/{raw_cid}/{raw_pid}/analysis_report.md'
        if not isinstance(raw_rpath, str) or raw_rpath != expected_rpath:
            errors.append(
                f'[{slot_name}] report.json findings[{idx}].report_path {raw_rpath!r} '
                f'must equal canonical {expected_rpath!r}'
            )
        elif expected_rpath not in raw_by_path:
            errors.append(
                f'[{slot_name}] report.json findings[{idx}].report_path {expected_rpath!r} '
                f'was not staged in delivery artifacts'
            )
        else:
            try:
                content_text = raw_by_path[expected_rpath].decode('utf-8')
            except UnicodeDecodeError as exc:
                errors.append(
                    f'[{slot_name}] canonical report {expected_rpath!r} is not valid UTF-8: {exc}'
                )
            else:
                if not content_text.strip():
                    errors.append(
                        f'[{slot_name}] canonical report {expected_rpath!r} must not be empty'
                    )

        if raw_auth == 'unauth_rce':
            covered_unauth_keys.add(pair)

    if required_unauth_pocs:
        missing_unauth = sorted(required_unauth_pocs - covered_unauth_keys)
        if missing_unauth:
            expected_list = [
                f'({pid}, {cid}) -> reports/unauth_rce/{cid}/{pid}/analysis_report.md'
                for pid, cid in missing_unauth
            ]
            errors.append(
                f'[{slot_name}] report.json findings is missing accepted stable unauth_rce PoC mapping(s): '
                + '; '.join(expected_list)
            )

    if 'accepted_attack_chains' in rep_doc:
        staged_chains = rep_doc.get('accepted_attack_chains')
        if not isinstance(staged_chains, list):
            errors.append(f"[{slot_name}] report.json 'accepted_attack_chains' must be a list when present")
        else:
            valid_active_chains = _accepted_active_chain_ids(store, evidence, task_id, unauth_only=False)
            seen_staged: set[str] = set()
            for idx, item in enumerate(staged_chains):
                if not isinstance(item, dict):
                    errors.append(
                        f'[{slot_name}] report.json accepted_attack_chains[{idx}] must be a JSON object'
                    )
                    continue
                cid = item.get('chain_id')
                if not isinstance(cid, str) or not _SAFE_FINDING_SEGMENT_RE.fullmatch(cid):
                    errors.append(
                        f'[{slot_name}] report.json accepted_attack_chains[{idx}].chain_id {cid!r} '
                        'must be a non-empty safe identifier'
                    )
                    continue
                if cid in seen_staged:
                    errors.append(
                        f'[{slot_name}] report.json accepted_attack_chains[{idx}] duplicates chain_id {cid!r}'
                    )
                    continue
                seen_staged.add(cid)
                if item.get('poc_solidified') is not False:
                    errors.append(
                        f'[{slot_name}] report.json accepted_attack_chains[{idx}].poc_solidified '
                        'must explicitly be false (solidified 3/3 PoCs belong in findings[])'
                    )
                if valid_active_chains is not None and cid not in valid_active_chains:
                    errors.append(
                        f'[{slot_name}] report.json accepted_attack_chains[{idx}].chain_id {cid!r} '
                        'does not match any active non-withdrawn accepted chain_analyst delivery'
                    )

    return errors


def _validate_poc_replay_evidence_l0(
    slot_name: str,
    ev_path: str,
    raw_bytes: bytes,
    *,
    poc_id: str,
    chain_id: str,
    actual_sha: str,
    evidence=None,
    task_id: str = '',
) -> list[str]:
    """Mirror product_findings._validate_replay_evidence structural checks at L0."""
    try:
        doc = json.loads(raw_bytes.decode('utf-8'))
    except (UnicodeError, json.JSONDecodeError) as exc:
        return [f'[{slot_name}] {ev_path!r} is not valid UTF-8 JSON: {exc}']
    if not isinstance(doc, dict):
        return [f'[{slot_name}] {ev_path!r} must be a JSON object']

    errs: list[str] = []
    if doc.get('poc_id') != poc_id or doc.get('chain_id') != chain_id:
        errs.append(
            f'[{slot_name}] {ev_path!r} identities (poc_id={doc.get("poc_id")!r}, '
            f'chain_id={doc.get("chain_id")!r}) do not match poc_index.csv ({poc_id!r}, {chain_id!r})'
        )
    if doc.get('auth_mode') != 'unauth_rce':
        errs.append(f"[{slot_name}] {ev_path!r} auth_mode must equal 'unauth_rce'")
    if doc.get('stability_result') != '3_of_3':
        errs.append(f"[{slot_name}] {ev_path!r} stability_result must equal '3_of_3'")
    ev_sha = doc.get('poc_sha256')
    if not isinstance(ev_sha, str) or ev_sha != ev_sha.strip() or ev_sha.lower() != actual_sha:
        errs.append(
            f'[{slot_name}] {ev_path!r} poc_sha256 {ev_sha!r} does not match staged poc.py sha256 {actual_sha!r}'
        )
    replays = doc.get('successful_replays')
    if not isinstance(replays, list) or len(replays) != 3:
        errs.append(f'[{slot_name}] {ev_path!r} must contain exactly 3 successful_replays entries')
        return errs

    run_ids: set[str] = set()
    receipt_refs: set[str] = set()
    fingerprints: set[str] = set()
    for r_idx, replay in enumerate(replays):
        if not isinstance(replay, dict):
            errs.append(f'[{slot_name}] {ev_path!r} successful_replays[{r_idx}] must be an object')
            continue
        run_id = replay.get('run_id', '')
        raw_ref = str(replay.get('server_evidence_ref', '') or '').strip()
        ref = raw_ref
        if evidence is not None and task_id and ref and not evidence.exists(task_id, ref) and ref.startswith('ev:'):
            stripped_ref = ref[3:].strip()
            if stripped_ref and evidence.exists(task_id, stripped_ref):
                ref = stripped_ref
        fp = replay.get('environment_fingerprint', '')
        if not run_id or run_id in run_ids:
            errs.append(f'[{slot_name}] {ev_path!r} successful_replays[{r_idx}].run_id is missing or duplicated')
        if not ref or ref in receipt_refs:
            errs.append(
                f'[{slot_name}] {ev_path!r} successful_replays[{r_idx}].server_evidence_ref is missing or duplicated'
            )
        elif evidence is not None and task_id and not evidence.exists(task_id, ref):
            errs.append(
                f'[{slot_name}] {ev_path!r} successful_replays[{r_idx}].server_evidence_ref {raw_ref!r} '
                f'does not exist in task evidence store'
            )
        if not fp:
            errs.append(
                f'[{slot_name}] {ev_path!r} successful_replays[{r_idx}].environment_fingerprint is missing'
            )
        if replay.get('chain_id') != chain_id:
            errs.append(
                f'[{slot_name}] {ev_path!r} successful_replays[{r_idx}].chain_id '
                f'{replay.get("chain_id")!r} does not match {chain_id!r}'
            )
        r_sha = replay.get('poc_sha256')
        if not isinstance(r_sha, str) or r_sha != r_sha.strip() or r_sha.lower() != actual_sha:
            errs.append(
                f'[{slot_name}] {ev_path!r} successful_replays[{r_idx}].poc_sha256 '
                f'{r_sha!r} does not match staged poc.py sha256 {actual_sha!r}'
            )
        if run_id:
            run_ids.add(run_id)
        if ref:
            receipt_refs.add(ref)
        if fp:
            fingerprints.add(str(fp))
    if fingerprints and len(fingerprints) != 1:
        errs.append(
            f'[{slot_name}] {ev_path!r} successful_replays must share a single environment_fingerprint '
            f'(got {sorted(fingerprints)!r})'
        )
    return errs


def _validate_verified_exploit_set(
    slot_name: str,
    raw_by_path: dict[str, bytes],
    *,
    evidence=None,
    task_id: str = '',
) -> list[str]:
    """Fail-closed L0 validator for VERIFIED_EXPLOIT_SET aligned with product_findings.py."""
    errors: list[str] = []
    seen_poc_ids: set[str] = set()
    for idx, row in enumerate(_parse_csv_dicts(raw_by_path['poc_index.csv'])):
        raw_pid = row.get('poc_id') or ''
        if raw_pid:
            if raw_pid in seen_poc_ids:
                errors.append(f'[{slot_name}] poc_index.csv row[{idx}] duplicates poc_id {raw_pid!r}')
            seen_poc_ids.add(raw_pid)

        raw_amode = row.get('auth_mode') or ''
        amode_norm = _normalize_auth_mode_token(raw_amode)
        if amode_norm in _RCE_AUTH_MODE_ALIASES and raw_amode not in _CANONICAL_RCE_AUTH_MODES:
            errors.append(
                f'[{slot_name}] poc_index.csv row[{idx}].auth_mode {raw_amode!r} '
                f"must equal exact 'unauth_rce' or 'auth_rce'"
            )
            continue

        if raw_amode == 'unauth_rce' and row.get('status') == 'stable_artifact':
            raw_cid = row.get('chain_id') or ''
            raw_spath = row.get('script_path') or ''
            raw_stab = row.get('stability_result') or ''
            raw_sha = row.get('script_sha256') or ''

            id_ok = True
            if not _SAFE_FINDING_SEGMENT_RE.fullmatch(raw_pid):
                errors.append(
                    f'[{slot_name}] poc_index.csv row[{idx}] stable unauth_rce PoC requires valid poc_id '
                    f'(got {raw_pid!r})'
                )
                id_ok = False
            if not _SAFE_FINDING_SEGMENT_RE.fullmatch(raw_cid):
                errors.append(
                    f'[{slot_name}] poc_index.csv row[{idx}] stable unauth_rce PoC requires valid nonempty chain_id '
                    f'(got {raw_cid!r})'
                )
                id_ok = False
            if raw_stab != '3_of_3':
                errors.append(
                    f"[{slot_name}] poc_index.csv row[{idx}] stable unauth_rce PoC stability_result "
                    f"{raw_stab!r} must equal '3_of_3'"
                )
            if not id_ok:
                continue

            expected_spath = f'poc/unauth_rce/{raw_cid}/poc.py'
            actual_sha = ''
            if raw_spath != expected_spath:
                errors.append(
                    f'[{slot_name}] poc_index.csv row[{idx}] script_path {raw_spath!r} '
                    f'must equal canonical {expected_spath!r}'
                )
            elif expected_spath not in raw_by_path:
                errors.append(
                    f'[{slot_name}] poc_index.csv row[{idx}] script_path {expected_spath!r} '
                    f'was not staged in delivery artifacts'
                )
            else:
                if not raw_by_path[expected_spath]:
                    errors.append(
                        f'[{slot_name}] poc_index.csv row[{idx}] staged {expected_spath!r} must not be empty'
                    )
                else:
                    actual_sha = hashlib.sha256(raw_by_path[expected_spath]).hexdigest()
                    if not raw_sha or raw_sha != raw_sha.strip():
                        errors.append(
                            f'[{slot_name}] poc_index.csv row[{idx}] stable unauth_rce PoC requires '
                            f'non-empty script_sha256 without surrounding whitespace (expected {actual_sha!r})'
                        )
                    elif raw_sha.lower() != actual_sha:
                        errors.append(
                            f'[{slot_name}] poc_index.csv row[{idx}] script_sha256 {raw_sha!r} '
                            f'does not match staged {expected_spath!r} sha256 {actual_sha!r}'
                        )

            repro_path = f'poc/unauth_rce/{raw_cid}/repro.md'
            ev_path = f'poc/unauth_rce/{raw_cid}/evidence.json'
            for req_sub in (repro_path, ev_path):
                if req_sub not in raw_by_path:
                    errors.append(
                        f'[{slot_name}] stable unauth_rce PoC {raw_cid!r} missing required staged file {req_sub!r}'
                    )
            if repro_path in raw_by_path:
                try:
                    if not raw_by_path[repro_path].decode('utf-8').strip():
                        errors.append(f'[{slot_name}] {repro_path!r} must not be empty')
                except UnicodeDecodeError as exc:
                    errors.append(f'[{slot_name}] {repro_path!r} is not valid UTF-8: {exc}')
            if ev_path in raw_by_path and actual_sha:
                errors.extend(
                    _validate_poc_replay_evidence_l0(
                        slot_name,
                        ev_path,
                        raw_by_path[ev_path],
                        poc_id=raw_pid,
                        chain_id=raw_cid,
                        actual_sha=actual_sha,
                        evidence=evidence,
                        task_id=task_id,
                    )
                )
    return errors


def _validate_attack_chain_set(slot_name: str, raw_by_path: dict[str, bytes]) -> list[str]:
    """Fail-closed L0 validator for ATTACK_CHAIN_SET aligned with product_findings.py."""
    errors: list[str] = []
    seen_chain_ids: set[str] = set()
    for idx, row in enumerate(_parse_csv_dicts(raw_by_path['chain_index.csv'])):
        raw_cid = row.get('chain_id') or ''
        raw_fid = row.get('family_id') or ''
        raw_amode = row.get('auth_mode') or ''
        raw_status = row.get('chain_status') or ''

        if not _SAFE_FINDING_SEGMENT_RE.fullmatch(raw_cid):
            errors.append(
                f'[{slot_name}] chain_index.csv row[{idx}].chain_id {raw_cid!r} '
                f'must be a non-empty safe identifier (<=80 chars, no whitespace or slashes)'
            )
        else:
            if raw_cid in seen_chain_ids:
                errors.append(f'[{slot_name}] chain_index.csv row[{idx}] duplicates chain_id {raw_cid!r}')
            seen_chain_ids.add(raw_cid)

        if not _SAFE_FINDING_SEGMENT_RE.fullmatch(raw_fid):
            errors.append(
                f'[{slot_name}] chain_index.csv row[{idx}].family_id {raw_fid!r} '
                f'must be a non-empty safe identifier (<=80 chars, no whitespace or slashes)'
            )

        amode_norm = _normalize_auth_mode_token(raw_amode)
        if amode_norm in _RCE_AUTH_MODE_ALIASES and raw_amode not in _CANONICAL_RCE_AUTH_MODES:
            errors.append(
                f'[{slot_name}] chain_index.csv row[{idx}].auth_mode {raw_amode!r} '
                f"must equal exact 'unauth_rce' or 'auth_rce'"
            )
        if raw_amode == 'unauth_rce':
            if raw_status.strip().lower() in _CHAIN_STATUS_COMPLETE_ALIASES and raw_status != 'complete':
                errors.append(
                    f"[{slot_name}] chain_index.csv row[{idx}].chain_status {raw_status!r} "
                    f"must equal exact 'complete' for a completed unauth_rce chain"
                )
            if raw_status == 'complete':
                raw_effect = row.get('final_effect') or ''
                norm_effect = re.sub(r'[^a-z0-9]+', '_', raw_effect.lower()).strip('_')
                if norm_effect not in _VALID_CHAIN_RCE_EFFECTS:
                    errors.append(
                        f'[{slot_name}] chain_index.csv row[{idx}].final_effect {raw_effect!r} '
                        f'for complete unauth_rce chain must normalize to one of '
                        f'{sorted(_VALID_CHAIN_RCE_EFFECTS)}'
                    )
    return errors


def _validate_slot_rules(
    slot: OutputSlot,
    raw_by_path: dict[str, bytes],
    *,
    store=None,
    evidence=None,
    task_id: str = '',
    work=None,
) -> list[str]:
    errors: list[str] = []
    file_errors_by_path: dict[str, list[str]] = {}
    submitted_paths = sorted(raw_by_path)

    if slot.port_type == PortType.ROUTE_REGISTRY:
        has_pointer = 'interface_location.json' in raw_by_path
        if not has_pointer:
            for req_path in _LEGACY_ROUTE_REGISTRY_REQUIRED:
                if req_path not in raw_by_path:
                    errors.append(
                        f'[{slot.name}] missing required artifact {req_path!r} '
                        f'(or submit O(1) pointer interface_location.json)'
                    )
        for rule in slot.files:
            if rule.path in raw_by_path:
                single_errs = _validate_single_file(slot, rule, rule.path, raw_by_path[rule.path])
                errors.extend(single_errs)
                if rule.path == 'interface_location.json' and not single_errs:
                    errors.extend(
                        _validate_interface_location_json(
                            slot.name, raw_by_path['interface_location.json']
                        )
                    )
        return errors

    if slot.port_type == PortType.RESTORED_SOURCE_TREE:
        matched_locs = [
            p for p in submitted_paths
            if _match_path_pattern(p, 'restored_code/*/location.json') or p == 'location.json'
        ]
        if not matched_locs:
            errors.append(
                f"[{slot.name}] required artifact pattern 'restored_code/*/location.json' "
                f'matched zero files'
            )
            return errors
        for rule in slot.files:
            is_pattern = rule.is_glob or ('*' in rule.path) or ('?' in rule.path)
            matched = (
                [p for p in submitted_paths if _match_path_pattern(p, rule.path)]
                if is_pattern
                else ([rule.path] if rule.path in raw_by_path else [])
            )
            for rel_path in matched:
                single_errs = _validate_single_file(slot, rule, rel_path, raw_by_path[rel_path])
                errors.extend(single_errs)
                if not single_errs:
                    errors.extend(
                        _validate_restoration_location_json(
                            slot.name, rel_path, raw_by_path[rel_path]
                        )
                    )
        return errors

    for rule in slot.files:
        is_pattern = rule.is_glob or ('*' in rule.path) or ('?' in rule.path)
        if is_pattern:
            matched = [p for p in submitted_paths if _match_path_pattern(p, rule.path)]
            if not matched and rule.required and not slot.allow_empty_denominator:
                errors.append(
                    f'[{slot.name}] required artifact pattern {rule.path!r} matched zero files'
                )
                continue
        else:
            matched = [rule.path] if rule.path in raw_by_path else []
            if not matched:
                if rule.required:
                    errors.append(f'[{slot.name}] missing required artifact {rule.path!r}')
                continue

        for rel_path in matched:
            single_errs = _validate_single_file(slot, rule, rel_path, raw_by_path[rel_path])
            if single_errs:
                file_errors_by_path.setdefault(rel_path, []).extend(single_errs)
                errors.extend(single_errs)

    if slot.port_type == PortType.EXTRACTED_TREE and 'extraction_location.json' in raw_by_path and not errors:
        errors.extend(
            _validate_extraction_location_json(slot.name, raw_by_path['extraction_location.json'])
        )

    if slot.port_type == PortType.STATIC_CANDIDATE_BUNDLE and not slot.checker_script and not errors:
        errors.extend(_validate_lightweight_static_points(slot.name, raw_by_path))

    if slot.port_type == PortType.PRODUCT_REPORT_BUNDLE:
        errors.extend(
            _validate_product_report_bundle(
                slot.name,
                raw_by_path,
                store=store,
                evidence=evidence,
                task_id=task_id,
                work=work,
                report_json_has_parse_error=bool(file_errors_by_path.get('report.json')),
            )
        )

    if slot.port_type == PortType.ATTACK_REPLAY_VERDICT_SET and 'trigger_verdicts.csv' in raw_by_path and not errors:
        errors.extend(_validate_trigger_verdicts_csv(slot.name, raw_by_path['trigger_verdicts.csv']))

    if slot.port_type == PortType.ATTACK_CHAIN_SET and 'chain_index.csv' in raw_by_path and not errors:
        errors.extend(_validate_attack_chain_set(slot.name, raw_by_path))

    if slot.port_type == PortType.VERIFIED_EXPLOIT_SET and 'poc_index.csv' in raw_by_path and not errors:
        errors.extend(
            _validate_verified_exploit_set(
                slot.name,
                raw_by_path,
                evidence=evidence,
                task_id=task_id,
            )
        )

    return errors


def _validate_single_file(
    slot: OutputSlot,
    rule: FileRule,
    rel_path: str,
    raw: bytes,
) -> list[str]:
    fmt = rule.format
    if fmt == 'binary':
        if not raw:
            return [f'[{slot.name}] binary artifact {rel_path!r} must not be empty']
        return []

    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        return [f'[{slot.name}] artifact {rel_path!r} is not valid UTF-8: {exc}']

    if fmt == 'json':
        if not text.strip():
            return [f'[{slot.name}] JSON artifact {rel_path!r} is empty']
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            return [f'[{slot.name}] artifact {rel_path!r} is not valid JSON: {exc}']
        if rule.json_required_keys:
            if not isinstance(parsed, dict):
                return [f'[{slot.name}] JSON artifact {rel_path!r} must be a JSON object']
            missing_keys = [k for k in rule.json_required_keys if k not in parsed]
            if missing_keys:
                return [
                    f'[{slot.name}] JSON artifact {rel_path!r} missing required keys: '
                    f'{missing_keys!r}'
                ]
        return []

    if fmt == 'csv':
        text = text.lstrip('\ufeff')
        if not text.strip():
            return [f'[{slot.name}] CSV artifact {rel_path!r} has no header line']
        try:
            reader = csv.DictReader(io.StringIO(text, newline=''))
            actual_cols = tuple(reader.fieldnames or ())
            rows = list(reader)
        except csv.Error as exc:
            return [f'[{slot.name}] CSV artifact {rel_path!r} could not be parsed: {exc}']
        if not actual_cols:
            return [f'[{slot.name}] CSV artifact {rel_path!r} has an empty header']
        if rule.csv_columns and actual_cols != rule.csv_columns:
            return [
                f'[{slot.name}] CSV artifact {rel_path!r} header mismatch: '
                f'expected {list(rule.csv_columns)!r}, got {list(actual_cols)!r}'
            ]
        for idx, row in enumerate(rows, 1):
            if None in row or any(v is None for v in row.values()):
                return [
                    f'[{slot.name}] CSV artifact {rel_path!r} row {idx} column count '
                    f'does not match header'
                ]
        allow_empty_csv = (
            rule.allow_empty_rows
            or slot.allow_empty_denominator
            or (
                slot.port_type == PortType.HARDENING_BYPASS_PLAN_SET
                and PurePosixPath(rel_path).name in _AUTH_AUDITOR_ALLOW_EMPTY_CSVS
            )
        )
        if not rows and not allow_empty_csv:
            return [f'[{slot.name}] CSV artifact {rel_path!r} must contain at least one data row']
        return []

    if fmt == 'python':
        if not text.strip():
            return [f'[{slot.name}] Python artifact {rel_path!r} must not be empty']
        try:
            ast.parse(text, filename=rel_path)
        except SyntaxError as exc:
            return [
                f'[{slot.name}] Python artifact {rel_path!r} has syntax error at '
                f'line {exc.lineno}: {exc.msg}'
            ]
        return []

    # 'markdown' | 'text'
    if not text.strip():
        return [f'[{slot.name}] text artifact {rel_path!r} must not be empty']
    return []


def _resolve_checker_path(
    expert_id: str,
    checker_rel: str,
    kb_root: Path | None,
) -> Path | None:
    script_name = PurePosixPath(checker_rel).name
    candidates: list[Path] = []
    if kb_root is not None:
        candidates.extend([
            kb_root / checker_rel,
            kb_root / 'experts' / expert_id / 'scripts' / script_name,
            kb_root / expert_id / 'docs' / 'scripts' / script_name,
            kb_root / expert_id / 'scripts' / script_name,
        ])
    candidates.append(_DEFAULT_KB_CONTENT_ROOT / checker_rel)
    for path in candidates:
        if path.is_file():
            return path
    return None


def _load_script_module(script_path: Path, module_tag: str):
    spec = importlib.util.spec_from_file_location(module_tag, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'unable to load checker module from {script_path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _format_checker_problem(slot_name: str, item) -> str:
    if isinstance(item, str):
        return f'[{slot_name}] {item}'
    if isinstance(item, dict):
        code = item.get('code', 'checker.error')
        loc = item.get('artifact') or item.get('location') or '$'
        ptr = item.get('pointer', '')
        msg = item.get('message', str(item))
        target = f'{loc}:{ptr}' if ptr else str(loc)
        return f'[{slot_name}] ({code} @ {target}) {msg}'
    return f'[{slot_name}] {item!r}'


def _resolve_static_audit_coverage_policy(
    script_path: Path,
    work=None,
) -> dict:
    if work is not None:
        ac = getattr(work, 'artifact_contract', None)
        if isinstance(ac, dict):
            static_cfg = ac.get('static_audit')
            if isinstance(static_cfg, dict):
                cp = static_cfg.get('coverage_policy')
                if isinstance(cp, dict) and cp.get('unit'):
                    return dict(cp)
            port_cp = ac.get('port_static_coverage_policy')
            if isinstance(port_cp, dict) and port_cp.get('unit'):
                return dict(port_cp)
        # Respect the frozen WorkOrder contract at runtime (never mutate unbound work behind its back).
        return {}
    agents_md = script_path.parent.parent / 'AGENTS.md'
    if agents_md.is_file():
        try:
            text = agents_md.read_text(encoding='utf-8')
            match = re.match(r'^---\s*\n(.*?)\n---', text, re.DOTALL)
            if match:
                from plumb.kernel.expert_policy import _static_audit_coverage

                return _static_audit_coverage(match.group(1))
        except Exception:
            pass
    return {'version': 1, 'unit': 'interface_identity', 'required_sub_item_ids': []}


def _run_slot_checker_script(
    *,
    expert_id: str,
    slot: OutputSlot,
    raw_by_path: dict[str, bytes],
    kb_root: Path | None,
    work=None,
) -> list[str]:
    script_path = _resolve_checker_path(expert_id, slot.checker_script, kb_root)
    if script_path is None:
        return [f'[{slot.name}] checker script not found: {slot.checker_script!r}']

    mod_name = f'_plumb_port_checker_{expert_id}_{script_path.stem}'
    module = _load_script_module(script_path, mod_name)
    script_name = script_path.name

    if script_name == 'dynamic_verification_check.py':
        files_text = {
            rel: raw.decode('utf-8', errors='replace')
            for rel, raw in raw_by_path.items()
        }
        problems = module.check({'expert_id': expert_id, 'files': files_text}) or ()
        return [_format_checker_problem(slot.name, item) for item in problems]

    if script_name == 'static_audit_check.py':
        coverage_policy = _resolve_static_audit_coverage_policy(script_path, work=work)
        snapshot, prep_errors = _build_static_audit_snapshot(
            expert_id, slot.name, raw_by_path, coverage_policy=coverage_policy,
        )
        if prep_errors:
            return prep_errors
        problems = module.check(snapshot) or ()
        return [_format_checker_problem(slot.name, item) for item in problems]

    if script_name == 'route_registry_check.py':
        if 'interface_location.json' in raw_by_path and 'route_registry.json' not in raw_by_path:
            return []
        return _run_route_registry_checker(module, slot.name, raw_by_path)

    if hasattr(module, 'check'):
        files_text = {
            rel: raw.decode('utf-8', errors='replace')
            for rel, raw in raw_by_path.items()
        }
        problems = module.check({'expert_id': expert_id, 'files': files_text}) or ()
        return [_format_checker_problem(slot.name, item) for item in problems]

    return []


def _build_static_audit_snapshot(
    expert_id: str,
    slot_name: str,
    raw_by_path: dict[str, bytes],
    *,
    coverage_policy: dict | None = None,
) -> tuple[dict, list[str]]:
    errors: list[str] = []
    matrix_text = raw_by_path['coverage_matrix.csv'].decode('utf-8')
    matrix_rows: list[dict] = []
    for idx, raw_row in enumerate(csv.DictReader(io.StringIO(matrix_text, newline='')), 1):
        parsed_row = dict(raw_row)
        for list_col in _STATIC_JSON_LIST_COLS:
            cell = (raw_row.get(list_col) or '').strip()
            if not cell:
                parsed_row[list_col] = []
                continue
            try:
                val = json.loads(cell)
            except json.JSONDecodeError:
                errors.append(
                    f'[{slot_name}] coverage_matrix.csv row {idx} column {list_col!r} '
                    f'must be a JSON array string'
                )
                parsed_row[list_col] = []
                continue
            if not isinstance(val, list):
                errors.append(
                    f'[{slot_name}] coverage_matrix.csv row {idx} column {list_col!r} '
                    f'must decode to a JSON list'
                )
                parsed_row[list_col] = []
            else:
                parsed_row[list_col] = val
        matrix_rows.append(parsed_row)

    recon_raw = (
        raw_by_path.get('coverage_reconciliation.json')
        or raw_by_path.get('reconciliation.json')
        or b'{}'
    )
    recon = json.loads(recon_raw.decode('utf-8'))
    points: dict[str, dict] = {}
    for rel_path, raw in sorted(raw_by_path.items()):
        if _match_path_pattern(rel_path, 'points/*/point.json'):
            parts = PurePosixPath(rel_path).parts
            folder_point_id = parts[1]
            point_obj = json.loads(raw.decode('utf-8'))
            if not isinstance(point_obj, dict):
                errors.append(f'[{slot_name}] {rel_path!r} must be a JSON object')
                continue
            declared_id = str(point_obj.get('point_id') or folder_point_id)
            if declared_id != folder_point_id:
                errors.append(
                    f'[{slot_name}] {rel_path!r} point_id {declared_id!r} does not match '
                    f'directory {folder_point_id!r}'
                )
            points[folder_point_id] = point_obj

    # Verify every candidate point_id cited in coverage_matrix.csv has a matching point.json
    for idx, row in enumerate(matrix_rows, 1):
        if row.get('result') == 'candidate' and not row.get('point_ids'):
            errors.append(
                f'[{slot_name}] coverage_matrix.csv row {idx} has result="candidate" '
                f'without any point_ids'
            )
        for pid in row.get('point_ids') or ():
            if str(pid) not in points:
                errors.append(
                    f'[{slot_name}] coverage_matrix.csv row {idx} cites point_id {pid!r} '
                    f'without points/{pid}/point.json'
                )

    report_summary: dict = {}
    if 'analysis_report.md' in raw_by_path:
        report_text = raw_by_path['analysis_report.md'].decode('utf-8')
        match = _STATIC_SUMMARY_FENCE_RE.search(report_text)
        if match:
            try:
                loaded = json.loads(match.group(1))
                if isinstance(loaded, dict):
                    report_summary = loaded
            except json.JSONDecodeError:
                pass

    snapshot = {
        'expert_id': expert_id,
        'coverage_policy': dict(coverage_policy) if isinstance(coverage_policy, dict) else {},
        'rows': matrix_rows,
        'groups': recon.get('groups', []) if isinstance(recon, dict) else [],
        'traces': recon.get('traces', []) if isinstance(recon, dict) else [],
        'gaps': recon.get('gaps', []) if isinstance(recon, dict) else [],
        'points': points,
        'report': report_summary,
        'documents': {
            rel: raw.decode('utf-8', errors='replace')
            for rel, raw in raw_by_path.items()
        },
    }
    return snapshot, errors


def _run_route_registry_checker(
    module,
    slot_name: str,
    raw_by_path: dict[str, bytes],
) -> list[str]:
    with tempfile.TemporaryDirectory(prefix='plumb_route_gate_') as tmp:
        root = Path(tmp)
        for rel_path, raw in raw_by_path.items():
            dest = root / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)

        csv_path = root / 'network_interfaces.csv'
        registry_path = root / 'route_registry.json'
        report_path = root / 'analysis_report.md'
        rows, problems = module.load_csv(csv_path)
        registry, reg_problems = module.load_registry(registry_path)
        problems = list(problems) + list(reg_problems)

        protocol_counts: Counter = Counter()
        unresolved_count = 0
        if registry.get('schema') in getattr(module, 'SCHEMAS', ()):
            protocol_counts, check_errors = module.check_registry(registry, rows)
            problems.extend(check_errors)
            sources = registry.get('route_sources')
            if isinstance(sources, list):
                unresolved_count = sum(
                    1 for s in sources
                    if isinstance(s, dict) and s.get('closure_status') == 'unresolved'
                )

        unresolved_nodes = registry.get('unresolved_nodes')
        open_gap_count = (
            sum(
                1 for n in unresolved_nodes
                if isinstance(n, dict) and n.get('status') == 'open'
            )
            if isinstance(unresolved_nodes, list) else 0
        )
        is_v2 = registry.get('schema') == 'api-route-registry/v2'
        if is_v2 or report_path.is_file():
            problems.extend(
                module.check_report(
                    report_path,
                    len(rows),
                    protocol_counts,
                    unresolved_count,
                    open_gap_count,
                    require_gap_count=is_v2,
                )
            )
        cand_path = root / 'route_source_candidates.json'
        if cand_path.is_file() and hasattr(module, 'load_candidate_inventory'):
            inv, cand_errs = module.load_candidate_inventory(cand_path)
            problems.extend(cand_errs)
            if inv:
                _summary, disp_errs = module.check_candidate_inventory(inv, registry)
                problems.extend(disp_errs)

        return [_format_checker_problem(slot_name, item) for item in problems]


def extract_packet_capabilities_and_meta(
    expert_id: str,
    slot_name: str,
    artifacts: Sequence[dict],
    evidence,
    task_id: str,
) -> tuple[tuple[str, ...], dict]:
    """Derive truthful runtime capability tags and compact ``summary_meta`` from slot outputs.

    Prevents ``deployment_engineer`` from falsely emitting ``auth_ready`` when only unauth HTTP
    is reachable, and extracts ``referenced_points`` / ``point_ids`` so downstream packets can
    be marked ``stale`` automatically if an upstream vulnerability is withdrawn.
    """
    contract = get_expert_contract(expert_id)
    slot = next((s for s in contract.outputs if s.name == slot_name), None)
    raw_by_path: dict[str, bytes] = {}
    for item in artifacts:
        if isinstance(item, dict) and item.get('relative_path'):
            try:
                raw_by_path[str(item['relative_path']).lstrip('/')] = _read_artifact_bytes(
                    item, evidence, task_id
                )
            except Exception:
                continue

    caps: list[str] = []
    meta: dict = {}

    if slot is not None:
        if slot.port_type in (PortType.RUNTIME_ENV_STATE, PortType.SMOKE_READY_STATE):
            caps = _extract_runtime_capabilities(slot, raw_by_path)
            if 'deployment_result.json' in raw_by_path:
                try:
                    dep_doc = json.loads(raw_by_path['deployment_result.json'].decode('utf-8'))
                except Exception:
                    dep_doc = {}
                if isinstance(dep_doc, dict):
                    for key in ('server_address', 'instance_id', 'container', 'container_name', 'runtime_status'):
                        val = dep_doc.get(key)
                        if isinstance(val, str) and val.strip():
                            meta[key] = val.strip()
                    if 'instance_id' not in meta and meta.get('container'):
                        meta['instance_id'] = meta['container']
                    elif 'instance_id' not in meta and meta.get('container_name'):
                        meta['instance_id'] = meta['container_name']
                    for comp_key in ('product_components', 'active_components', 'deployed_components'):
                        comp_val = dep_doc.get(comp_key)
                        if isinstance(comp_val, list):
                            cleaned = [str(c).strip() for c in comp_val if str(c).strip()][:20]
                            if cleaned:
                                meta['product_components'] = cleaned
                                break
        elif slot.port_type == PortType.CREDENTIAL_INVENTORY:
            if (
                _csv_nonempty(raw_by_path.get('hardcoded_credentials.csv'))
                or _csv_nonempty(raw_by_path.get('credentials_secrets.csv'))
                or (
                    expert_id == 'unauth_identity_harvester'
                    and _has_harvested_identity_proof(raw_by_path, require_poc=False)
                )
            ):
                caps = [c for c in slot.emits_capabilities]
        elif slot.port_type == PortType.HARVESTED_IDENTITY_SET:
            if _has_harvested_identity_proof(raw_by_path, require_poc=True):
                caps = [c for c in slot.emits_capabilities]
        else:
            caps = list(slot.emits_capabilities)

        detected_stacks, has_compiled_stack = _extract_detected_stacks(
            raw_by_path, evidence=evidence, task_id=task_id,
        )
        if detected_stacks:
            meta['detected_stacks'] = sorted(detected_stacks)

        if slot.port_type == PortType.EXTRACTED_TREE:
            ext_doc = {}
            if 'extraction_location.json' in raw_by_path:
                try:
                    ext_doc = json.loads(raw_by_path['extraction_location.json'].decode('utf-8'))
                except Exception:
                    ext_doc = {}
                if isinstance(ext_doc, dict):
                    if isinstance(ext_doc.get('extracted_root_abs'), str) and ext_doc['extracted_root_abs'].strip():
                        meta['extracted_root_abs'] = ext_doc['extracted_root_abs']
                    if _is_nonneg_int(ext_doc.get('file_count')):
                        meta['file_count'] = ext_doc['file_count']
                    elif _is_nonneg_int(ext_doc.get('entry_count')):
                        meta['file_count'] = ext_doc['entry_count']
                    if isinstance(ext_doc.get('file_index_path'), str) and ext_doc['file_index_path'].strip():
                        meta['file_index_path'] = ext_doc['file_index_path']
            authoritative_ext_inventory = isinstance(ext_doc, dict) and (
                ext_doc.get('source_readable') is True
                or _doc_has_exhaustive_source_readable_inventory(ext_doc)
            )
            if (isinstance(ext_doc, dict) and ext_doc.get('source_readable') is True) or (
                authoritative_ext_inventory and bool(detected_stacks) and not has_compiled_stack
            ):
                caps.append('source_readable')
        elif slot.port_type == PortType.RESTORED_SOURCE_TREE:
            saw_closure = False
            agg_primary = 0
            agg_restored = 0
            agg_unresolved = 0
            agg_unknown = 0
            agg_disassembled = 0
            agg_resource_extracted = 0
            source_roots: list[str] = []
            for rel_path in sorted(raw_by_path):
                if _match_path_pattern(rel_path, 'restored_code/*/location.json') or rel_path == 'location.json':
                    try:
                        res_doc = json.loads(raw_by_path[rel_path].decode('utf-8'))
                    except Exception:
                        res_doc = {}
                    if isinstance(res_doc, dict):
                        sroot = res_doc.get('source_root_abs')
                        if isinstance(sroot, str) and sroot.strip():
                            sroot_clean = sroot.strip()
                            if 'source_root_abs' not in meta:
                                meta['source_root_abs'] = sroot_clean
                            if sroot_clean not in source_roots:
                                source_roots.append(sroot_clean)
                        closure = res_doc.get('carrier_closure')
                        if isinstance(closure, dict):
                            saw_closure = True
                            agg_primary += int(closure.get('primary_code_carrier_count', 0) or 0)
                            agg_restored += int(closure.get('restored_primary_carrier_count', 0) or 0)
                            agg_unresolved += int(closure.get('unresolved_primary_carrier_count', 0) or 0)
                            agg_unknown += int(closure.get('unknown_code_carrier_count', 0) or 0)
                            agg_disassembled += int(
                                res_doc.get('disassembled_carrier_count')
                                if res_doc.get('disassembled_carrier_count') is not None
                                else (closure.get('disassembled_carrier_count', 0) or 0)
                            )
                            agg_resource_extracted += int(
                                res_doc.get('resource_extracted_carrier_count')
                                if res_doc.get('resource_extracted_carrier_count') is not None
                                else (closure.get('resource_extracted_carrier_count', 0) or 0)
                            )
            if len(source_roots) > 1:
                meta['source_roots'] = source_roots
            has_javap_artifact = any(
                p.lower().endswith(('.javap', '.javap.txt')) for p in raw_by_path
            )
            if agg_disassembled == 0 and has_javap_artifact:
                agg_disassembled = 1
            if saw_closure:
                meta['carrier_closure'] = {
                    'primary_code_carrier_count': agg_primary,
                    'restored_primary_carrier_count': agg_restored,
                    'unresolved_primary_carrier_count': agg_unresolved,
                    'unknown_code_carrier_count': agg_unknown,
                }
                if agg_disassembled > 0:
                    meta['disassembled_carrier_count'] = agg_disassembled
                if agg_resource_extracted > 0:
                    meta['resource_extracted_carrier_count'] = agg_resource_extracted
                if (agg_primary > 0 or agg_unknown > 0) and agg_restored == 0:
                    # Honest provenance: javap disassembly or resource extraction is NEVER source_text.
                    meta['restoration_completeness'] = 'none'
                    meta['degraded'] = True
                    if agg_disassembled > 0:
                        caps.append('disassembly_available')
                    else:
                        caps.append('restoration_metadata_only')
                elif (agg_primary > 0 and (agg_restored < agg_primary or agg_unresolved > 0)) or agg_unknown > 0:
                    caps.append('source_readable')
                    caps.append('partial_source_readable')
                    if agg_disassembled > 0:
                        caps.append('disassembly_available')
                    meta['restoration_completeness'] = 'partial'
                    meta['degraded'] = True
                else:
                    caps.append('source_readable')
                    meta['restoration_completeness'] = 'complete'
            else:
                caps.append('source_readable')
                meta['restoration_completeness'] = 'complete'
        elif slot.port_type == PortType.ROUTE_REGISTRY:
            if 'interface_location.json' in raw_by_path:
                try:
                    loc_doc = json.loads(raw_by_path['interface_location.json'].decode('utf-8'))
                except Exception:
                    loc_doc = {}
                if isinstance(loc_doc, dict):
                    if _is_nonneg_int(loc_doc.get('interface_count')):
                        meta['interface_count'] = loc_doc['interface_count']
                    if _is_nonneg_int(loc_doc.get('shard_count')):
                        meta['shard_count'] = loc_doc['shard_count']
                    if isinstance(loc_doc.get('inventory_dir_abs'), str) and loc_doc['inventory_dir_abs'].strip():
                        meta['inventory_dir_abs'] = loc_doc['inventory_dir_abs'].strip()
                    if isinstance(loc_doc.get('protocol_counts'), dict):
                        meta['protocol_counts'] = dict(loc_doc['protocol_counts'])
                    if isinstance(loc_doc.get('coverage_state'), str) and loc_doc['coverage_state']:
                        meta['coverage_state'] = loc_doc['coverage_state']
                    raw_gaps = loc_doc.get('open_gaps')
                    if isinstance(raw_gaps, list):
                        gap_briefs: list[str] = []
                        for item in raw_gaps:
                            if isinstance(item, str) and item.strip():
                                gap_briefs.append(item.strip()[:140])
                            elif isinstance(item, dict):
                                gid = str(item.get('gap_id') or '').strip()
                                reason = str(item.get('reason') or item.get('description') or '').strip()
                                text = f'{gid}: {reason}' if (gid and reason) else (gid or reason)
                                if text:
                                    gap_briefs.append(text[:140])
                        if gap_briefs:
                            meta['open_gaps'] = gap_briefs[:8]
                            meta['open_gap_count'] = len(gap_briefs)
                    if _is_nonneg_int(loc_doc.get('unknown_auth_boundary_count')):
                        meta['unknown_auth_boundary_count'] = loc_doc['unknown_auth_boundary_count']
                    else:
                        unknown_auth = (
                            _count_local_unknown_auth_boundaries(meta['inventory_dir_abs'])
                            if meta.get('inventory_dir_abs') else None
                        )
                        if unknown_auth is None:
                            unknown_auth = _extract_evidence_int_metric(
                                loc_doc, evidence, task_id, 'unknown_auth_boundary_count',
                            )
                        if unknown_auth is not None:
                            meta['unknown_auth_boundary_count'] = unknown_auth
                    if _is_nonneg_int(loc_doc.get('unresolved_prefix_count')):
                        meta['unresolved_prefix_count'] = loc_doc['unresolved_prefix_count']
                    else:
                        unresolved_pref = _extract_evidence_int_metric(
                            loc_doc, evidence, task_id, 'unresolved_prefix_count',
                        )
                        if unresolved_pref is not None and unresolved_pref > 0:
                            meta['unresolved_prefix_count'] = unresolved_pref
                    for int_key in ('unauthenticated_count', 'anonymous_count'):
                        if _is_nonneg_int(loc_doc.get(int_key)):
                            meta['unauthenticated_count'] = loc_doc[int_key]
                            break
                    for bool_key in ('has_file_upload', 'has_serialization', 'has_template_or_script'):
                        if isinstance(loc_doc.get(bool_key), bool) and loc_doc[bool_key]:
                            meta[bool_key] = True
                    if meta.get('inventory_dir_abs'):
                        _populate_local_shard_surface_signals(meta['inventory_dir_abs'], meta)
            elif 'network_interfaces.csv' in raw_by_path:
                rows = _parse_csv_dicts(raw_by_path['network_interfaces.csv'])
                meta['interface_count'] = len(rows)
                unknown_auth = sum(
                    1 for row in rows
                    if str(row.get('auth_boundary') or '').strip().lower() in ('', 'unknown', 'tbd', 'unverified')
                )
                if unknown_auth:
                    meta['unknown_auth_boundary_count'] = unknown_auth
                _scan_route_rows_for_surface_signals(rows, meta)
        elif slot.port_type == PortType.SUPPLY_CHAIN_INVENTORY:
            sc_rows = _parse_csv_dicts(raw_by_path.get('supply_chain.csv', b''))
            vuln_rows = _parse_csv_dicts(raw_by_path.get('component_vulnerabilities.csv', b''))
            if sc_rows:
                meta['component_count'] = len(sc_rows)
            if vuln_rows:
                meta['vulnerable_component_count'] = len(vuln_rows)
            _scan_supply_chain_for_surface_signals([*sc_rows, *vuln_rows], meta)
        elif slot.port_type == PortType.CREDENTIAL_INVENTORY:
            for cred_csv in ('hardcoded_credentials.csv', 'credentials_secrets.csv'):
                if cred_csv in raw_by_path:
                    meta['credential_count'] = _csv_row_count(raw_by_path[cred_csv])
                    break
        elif slot.port_type == PortType.HARDENING_BYPASS_PLAN_SET:
            for plan_csv in ('bypass_plan_index.csv', 'bypass_plans.csv'):
                if plan_csv in raw_by_path:
                    meta['bypass_plan_count'] = _csv_row_count(raw_by_path[plan_csv])
                    break
        elif slot.port_type == PortType.VERIFIED_BYPASS_SET:
            for byp_csv in ('hardening_bypasses.csv', 'verified_bypasses.csv'):
                if byp_csv in raw_by_path:
                    meta['verified_bypass_count'] = _csv_row_count(raw_by_path[byp_csv])
                    break
        elif slot.port_type == PortType.STATIC_CANDIDATE_BUNDLE:
            point_ids: list[str] = []
            for p in sorted(raw_by_path):
                if not _match_path_pattern(p, 'points/*/point.json'):
                    continue
                try:
                    pdoc = json.loads(raw_by_path[p].decode('utf-8'))
                except Exception:
                    pdoc = {}
                if isinstance(pdoc, dict) and str(pdoc.get('coverage_status') or '').strip().lower() in (
                    'refuted', 'not_applicable',
                ):
                    continue
                point_ids.append(PurePosixPath(p).parts[1])
            meta['candidate_count'] = len(point_ids)
            meta['candidate_point_count'] = len(point_ids)
            meta['point_ids'] = point_ids
        elif slot.port_type == PortType.DYNAMIC_VERIFICATION_SET:
            if 'dynamic_verification_result.json' in raw_by_path:
                try:
                    doc = json.loads(raw_by_path['dynamic_verification_result.json'].decode('utf-8'))
                except Exception:
                    doc = {}
                if isinstance(doc, dict):
                    items = doc.get('verified_vulnerabilities') or []
                    exists_keys = [
                        f"{it.get('source_expert_id', '')}:{it.get('point_id', '')}"
                        for it in items
                        if isinstance(it, dict) and it.get('verdict', 'exists') == 'exists'
                    ]
                    meta['exists_count'] = len(exists_keys)
                    meta['verified_keys'] = exists_keys
                    for src_key, count_key in (
                        ('condition_blocked_vulnerabilities', 'condition_blocked_count'),
                        ('not_reproduced_vulnerabilities', 'not_reproduced_count'),
                        ('refuted_vulnerabilities', 'refuted_count'),
                        ('untested_vulnerabilities', 'untested_count'),
                    ):
                        raw_list = doc.get(src_key)
                        if isinstance(raw_list, list) and raw_list:
                            meta[count_key] = len(raw_list)
                    if isinstance(doc.get('target_ref'), str) and doc['target_ref'].strip():
                        meta['target_ref'] = doc['target_ref'].strip()
                    fp = doc.get('environment_fingerprint')
                    if isinstance(fp, dict):
                        inst = str(fp.get('instance_id') or fp.get('container') or '').strip()
                        if inst:
                            meta['target_instance_id'] = inst
        elif slot.port_type in (PortType.ATTACK_CHAIN_SET, PortType.AGGREGATED_CHAIN_SET):
            refs: set[str] = set()
            if 'chain_index.csv' in raw_by_path:
                rows = _parse_csv_dicts(raw_by_path['chain_index.csv'])
                meta['chain_count'] = len(rows)
                refs.update(_extract_referenced_points_from_rows(rows))
            if 'chains.json' in raw_by_path:
                try:
                    c_doc = json.loads(raw_by_path['chains.json'].decode('utf-8'))
                except Exception:
                    c_doc = None
                if isinstance(c_doc, dict) and isinstance(c_doc.get('chains'), list):
                    for c_item in c_doc['chains']:
                        if isinstance(c_item, dict):
                            for k in ('vuln_keys', 'referenced_points', 'point_ids'):
                                vals = c_item.get(k)
                                if isinstance(vals, list):
                                    refs.update(str(v).strip() for v in vals if str(v).strip())
            if 'state_graph.json' in raw_by_path:
                try:
                    sg_doc = json.loads(raw_by_path['state_graph.json'].decode('utf-8'))
                except Exception:
                    sg_doc = None
                if isinstance(sg_doc, dict) and isinstance(sg_doc.get('frontiers'), list):
                    closed_states = {'done', 'pruned', 'falsified', 'closed', 'completed', 'exhausted'}
                    open_frontiers: list[str] = []
                    for item in sg_doc['frontiers']:
                        if isinstance(item, dict):
                            st = str(item.get('status') or 'open').strip().lower()
                            if st in closed_states:
                                continue
                            label = str(item.get('id') or item.get('name') or item.get('target') or item.get('domain') or '').strip()
                            if label:
                                open_frontiers.append(label[:64])
                        elif isinstance(item, str) and item.strip():
                            open_frontiers.append(item.strip()[:64])
                    if open_frontiers:
                        meta['open_frontiers_count'] = len(open_frontiers)
                        meta['open_frontiers'] = open_frontiers[:6]
            if refs:
                meta['referenced_points'] = sorted(refs)
        elif slot.port_type == PortType.BINARY_EXPLOIT_ARTIFACT_SET:
            refs: set[str] = set()
            row_count = 0
            for bin_csv in (
                'module_resolution_index.csv',
                'reclaim_index.csv',
                'fake_object_index.csv',
                'oracle_index.csv',
                'binary_exploit_index.csv',
            ):
                if bin_csv in raw_by_path:
                    rows = _parse_csv_dicts(raw_by_path[bin_csv])
                    row_count += len(rows)
                    refs.update(_extract_referenced_points_from_rows(rows))
                    for row in rows:
                        for col in ('point_id', 'point_ids', 'vuln_key', 'vuln_keys', 'primitive_id'):
                            raw_val = str(row.get(col) or '').strip()
                            if not raw_val:
                                continue
                            if raw_val.startswith('['):
                                try:
                                    parsed_list = json.loads(raw_val)
                                    if isinstance(parsed_list, list):
                                        for item in parsed_list:
                                            tok = str(item or '').strip()
                                            if tok:
                                                refs.add(tok)
                                        continue
                                except json.JSONDecodeError:
                                    pass
                            for tok in re.split(r'[;,\s|]+', raw_val):
                                if tok.strip():
                                    refs.add(tok.strip())
            meta['artifact_row_count'] = row_count
            if refs:
                meta['point_ids'] = sorted(refs)
                meta['referenced_points'] = sorted(refs)
        elif slot.port_type == PortType.VERIFIED_EXPLOIT_SET:
            if 'poc_index.csv' in raw_by_path:
                rows = _parse_csv_dicts(raw_by_path['poc_index.csv'])
                meta['poc_count'] = len(rows)
                meta['chain_ids'] = sorted(
                    {r.get('chain_id', '') for r in rows if r.get('chain_id')}
                )
                refs = _extract_referenced_points_from_rows(rows)
                if refs:
                    meta['referenced_points'] = sorted(refs)

    return tuple(dict.fromkeys(caps)), meta


_UNAUTH_BOUNDARY_VALUES = frozenset({
    'unauthenticated', 'unauth', 'none', 'public', 'anonymous', 'open', 'no_auth', 'false',
})
_SERIALIZATION_SURFACE_TOKENS = (
    'fastjson', 'jackson', 'xstream', 'hessian', 'kryo', 'pickle', 'marshal',
    'objectinputstream', 'deserializ', 'snakeyaml', 'pyyaml', 'commons-collections', 'shiro',
)
_UPLOAD_SURFACE_TOKENS = ('upload', 'multipart', 'commons-fileupload', 'multer')
_TEMPLATE_SURFACE_TOKENS = (
    'freemarker', 'velocity', 'thymeleaf', 'jinja', 'mako', 'ognl', 'spel',
    'mvel', 'groovy', 'rhino', 'nashorn', 'aviator', 'qlexpress', 'ssti',
)


def _scan_route_rows_for_surface_signals(rows: Sequence[dict], meta: dict) -> None:
    unauth = 0
    for row in rows:
        ab = str(row.get('auth_boundary') or '').strip().lower()
        if ab in _UNAUTH_BOUNDARY_VALUES:
            unauth += 1
        blob = ' '.join(str(v) for v in row.values() if v).lower()
        if not meta.get('has_file_upload') and any(tok in blob for tok in _UPLOAD_SURFACE_TOKENS):
            meta['has_file_upload'] = True
        if not meta.get('has_serialization') and any(tok in blob for tok in _SERIALIZATION_SURFACE_TOKENS):
            meta['has_serialization'] = True
        if not meta.get('has_template_or_script') and any(tok in blob for tok in _TEMPLATE_SURFACE_TOKENS):
            meta['has_template_or_script'] = True
    if unauth and 'unauthenticated_count' not in meta:
        meta['unauthenticated_count'] = unauth


def _populate_local_shard_surface_signals(inventory_dir_abs: str, meta: dict) -> None:
    try:
        inv_dir = Path(inventory_dir_abs)
        if not inv_dir.is_dir():
            return
        shard_files = sorted(
            p for p in inv_dir.iterdir()
            if p.is_file() and p.name.startswith('interfaces_') and p.name.endswith('.csv')
        )
        if not shard_files:
            return
        all_rows: list[dict] = []
        for shard_path in shard_files[:64]:
            all_rows.extend(_parse_csv_dicts(shard_path.read_bytes()))
        if all_rows:
            _scan_route_rows_for_surface_signals(all_rows, meta)
    except Exception:
        return


def _scan_supply_chain_for_surface_signals(rows: Sequence[dict], meta: dict) -> None:
    for row in rows:
        blob = ' '.join(str(v) for v in row.values() if v).lower()
        if not meta.get('has_serialization') and any(tok in blob for tok in _SERIALIZATION_SURFACE_TOKENS):
            meta['has_serialization'] = True
        if not meta.get('has_file_upload') and any(tok in blob for tok in _UPLOAD_SURFACE_TOKENS):
            meta['has_file_upload'] = True
        if not meta.get('has_template_or_script') and any(tok in blob for tok in _TEMPLATE_SURFACE_TOKENS):
            meta['has_template_or_script'] = True


def _count_local_unknown_auth_boundaries(inventory_dir_abs: str) -> int | None:
    """Count rows with unknown/blank auth_boundary if the shard directory is locally readable."""
    try:
        inv_dir = Path(inventory_dir_abs)
        if not inv_dir.is_dir():
            return None
        shard_files = sorted(
            p for p in inv_dir.iterdir()
            if p.is_file() and p.name.startswith('interfaces_') and p.name.endswith('.csv')
        )
        if not shard_files:
            return None
        unknown_count = 0
        for shard_path in shard_files[:200]:
            with shard_path.open(encoding='utf-8', newline='') as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    val = str(row.get('auth_boundary') or '').strip().lower()
                    if val in ('', 'unknown', 'tbd', 'unverified'):
                        unknown_count += 1
        return unknown_count
    except Exception:
        return None


def _add_stack_token(stacks: set[str], compiled: list[bool], raw_token: str) -> None:
    token = str(raw_token or '').strip().lower()
    if not token:
        return
    if token.startswith('.'):
        mapped = _EXT_TO_STACKS.get(token)
        if mapped:
            stacks.update(mapped)
        if token in _COMPILED_EXTENSIONS:
            compiled[0] = True
        return
    if '.' in token and token.rsplit('.', 1)[-1]:
        _scan_path_for_stacks(token, stacks, compiled)
        return
    mapped = _STACK_ALIAS_MAP.get(token)
    if mapped:
        stacks.update(mapped)
    else:
        stacks.add(token)
    if token in _COMPILED_STACK_TAGS:
        compiled[0] = True


def _scan_path_for_stacks(path_str: str, stacks: set[str], compiled: list[bool]) -> None:
    text = str(path_str or '').strip()
    if not text:
        return
    name = PurePosixPath(text.replace('\\', '/')).name.lower()
    if not name or '.' not in name:
        return
    if '.so.' in name or name.endswith('.so'):
        stacks.update(('elf', 'native'))
        compiled[0] = True
        return
    ext = '.' + name.rsplit('.', 1)[-1]
    mapped = _EXT_TO_STACKS.get(ext)
    if mapped:
        stacks.update(mapped)
    if ext in _COMPILED_EXTENSIONS:
        compiled[0] = True


def _scan_local_dir_for_stacks(dir_path: str, stacks: set[str], compiled: list[bool], *, limit: int = 500) -> None:
    if not isinstance(dir_path, str) or not dir_path.startswith('/'):
        return
    try:
        root = Path(dir_path)
        if not root.is_dir():
            return
        seen = 0
        for entry in root.rglob('*'):
            if seen >= limit:
                break
            if entry.is_file():
                _scan_path_for_stacks(entry.name, stacks, compiled)
                seen += 1
    except OSError:
        return


def _scan_local_index_file_for_stacks(index_path: str, stacks: set[str], compiled: list[bool], *, limit: int = 2000) -> None:
    if not isinstance(index_path, str) or not index_path.startswith('/'):
        return
    try:
        path = Path(index_path)
        if not path.is_file():
            return
        with path.open('r', encoding='utf-8', errors='replace') as handle:
            for idx, line in enumerate(handle):
                if idx >= limit:
                    break
                token = line.strip()
                if token:
                    _scan_path_for_stacks(token, stacks, compiled)
    except OSError:
        return


def _scan_interface_dir_for_stacks(inv_dir: str, stacks: set[str], compiled: list[bool]) -> None:
    if not isinstance(inv_dir, str) or not inv_dir.startswith('/'):
        return
    try:
        root = Path(inv_dir)
        if not root.is_dir():
            return
        for csv_path in sorted(root.glob('interfaces_*.csv'))[:16]:
            if not csv_path.is_file():
                continue
            for row in _parse_csv_dicts(csv_path.read_bytes()):
                src = row.get('source_path') or ''
                if src:
                    _scan_path_for_stacks(src, stacks, compiled)
    except OSError:
        return


def _extract_stacks_from_doc(doc: dict, stacks: set[str], compiled: list[bool]) -> None:
    for list_key in ('detected_stacks', 'stacks', 'runtime_stacks', 'tech_stacks', 'languages'):
        val = doc.get(list_key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    _add_stack_token(stacks, compiled, item)
        elif isinstance(val, str) and val.strip():
            for part in re.split(r'[,;\s]+', val.strip()):
                if part:
                    _add_stack_token(stacks, compiled, part)

    for ext_map_key in ('extension_counts', 'extensions', 'file_extensions'):
        ext_val = doc.get(ext_map_key)
        if isinstance(ext_val, dict):
            for ext_key, count in ext_val.items():
                if isinstance(ext_key, str) and (not isinstance(count, (int, float)) or count > 0):
                    key = ext_key.strip().lower()
                    _add_stack_token(stacks, compiled, key if key.startswith('.') else '.' + key)
        elif isinstance(ext_val, list):
            for ext_item in ext_val:
                if isinstance(ext_item, str) and ext_item.strip():
                    key = ext_item.strip().lower()
                    _add_stack_token(stacks, compiled, key if key.startswith('.') else '.' + key)

    for files_key in ('files', 'sample_files', 'entries', 'carriers', 'restored_files', 'primary_carriers'):
        items = doc.get(files_key)
        if not isinstance(items, list):
            continue
        for item in items[:500]:
            if isinstance(item, str):
                _scan_path_for_stacks(item, stacks, compiled)
            elif isinstance(item, dict):
                for pkey in ('path', 'relative_path', 'name', 'file', 'source_path'):
                    if isinstance(item.get(pkey), str):
                        _scan_path_for_stacks(item[pkey], stacks, compiled)

    for path_key in ('archive_path', 'source_ref'):
        if isinstance(doc.get(path_key), str):
            _scan_path_for_stacks(doc[path_key], stacks, compiled)

    if isinstance(doc.get('file_index_path'), str):
        _scan_local_index_file_for_stacks(doc['file_index_path'], stacks, compiled)
    if isinstance(doc.get('extracted_root_abs'), str):
        _scan_local_dir_for_stacks(doc['extracted_root_abs'], stacks, compiled)
    if isinstance(doc.get('source_root_abs'), str):
        _scan_local_dir_for_stacks(doc['source_root_abs'], stacks, compiled)
    if isinstance(doc.get('inventory_dir_abs'), str):
        _scan_interface_dir_for_stacks(doc['inventory_dir_abs'], stacks, compiled)


def _extract_evidence_int_metric(doc: dict, evidence, task_id: str, metric_key: str) -> int | None:
    if evidence is None or not task_id or not isinstance(doc, dict):
        return None
    refs = doc.get('evidence_refs')
    if not isinstance(refs, list):
        return None
    for ref in refs[:16]:
        if not isinstance(ref, str) or not ref.strip():
            continue
        try:
            raw = evidence.read_bytes(task_id, ref.strip())
            obs = json.loads(raw.decode('utf-8', errors='replace'))
        except Exception:
            continue
        envelopes: list[dict] = []
        if isinstance(obs, dict):
            if isinstance(obs.get('result'), dict):
                envelopes.append(obs['result'])
            envelopes.append(obs)
        candidates: list[dict] = list(envelopes)
        for env_obj in envelopes:
            stdout_txt = env_obj.get('stdout')
            if isinstance(stdout_txt, str) and '{' in stdout_txt:
                for line in reversed(stdout_txt.splitlines()):
                    line_s = line.strip()
                    if line_s.startswith('{') and line_s.endswith('}'):
                        try:
                            candidates.insert(0, json.loads(line_s))
                        except Exception:
                            pass
                try:
                    candidates.insert(0, json.loads(stdout_txt))
                except Exception:
                    pass
        for cand in candidates:
            if isinstance(cand, dict) and _is_nonneg_int(cand.get(metric_key)):
                return cand[metric_key]
    return None


_EVIDENCE_PATH_TOKEN_RE = re.compile(r'[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}\b')


def _scan_evidence_refs_for_stacks(
    doc: dict,
    evidence,
    task_id: str,
    stacks: set[str],
    compiled: list[bool],
) -> None:
    if evidence is None or not task_id or not isinstance(doc, dict):
        return
    refs = doc.get('evidence_refs')
    if not isinstance(refs, list):
        return
    for ref in refs[:16]:
        if not isinstance(ref, str) or not ref.strip():
            continue
        try:
            raw = evidence.read_bytes(task_id, ref.strip())
            obs = json.loads(raw.decode('utf-8', errors='replace'))
        except Exception:
            continue
        texts: list[str] = []
        envelopes: list[dict] = []
        if isinstance(obs, dict):
            if isinstance(obs.get('result'), dict):
                envelopes.append(obs['result'])
            envelopes.append(obs)
            args_obj = obs.get('arguments')
            if isinstance(args_obj, dict):
                for ak in ('path', 'source_path', 'cwd'):
                    if isinstance(args_obj.get(ak), str) and args_obj[ak]:
                        texts.append(args_obj[ak])
        for env_obj in envelopes:
            for k in ('stdout', 'path', 'output_path'):
                if isinstance(env_obj.get(k), str) and env_obj[k]:
                    texts.append(env_obj[k])
            doc_obj = env_obj.get('document')
            if isinstance(doc_obj, dict) and isinstance(doc_obj.get('text'), str):
                texts.append(doc_obj['text'])
            mat_obj = env_obj.get('material')
            if isinstance(mat_obj, dict):
                member_obj = mat_obj.get('member')
                if isinstance(member_obj, dict) and isinstance(member_obj.get('name'), str):
                    _scan_path_for_stacks(member_obj['name'], stacks, compiled)
                entries = mat_obj.get('entries')
                if isinstance(entries, list):
                    for ent in entries[:500]:
                        if isinstance(ent, dict) and isinstance(ent.get('name'), str):
                            _scan_path_for_stacks(ent['name'], stacks, compiled)
        for txt in texts:
            for token in _EVIDENCE_PATH_TOKEN_RE.findall(txt)[:2000]:
                _scan_path_for_stacks(token, stacks, compiled)


_EXPLICIT_STACK_INVENTORY_KEYS: tuple[str, ...] = (
    'detected_stacks', 'stacks', 'runtime_stacks', 'tech_stacks', 'languages',
    'extension_counts', 'extensions', 'file_extensions',
    'files', 'entries', 'carriers', 'restored_files', 'primary_carriers',
)


def _doc_has_explicit_stack_fields(doc: dict) -> bool:
    for k in _EXPLICIT_STACK_INVENTORY_KEYS:
        val = doc.get(k)
        if isinstance(val, (list, dict)) and val:
            return True
        if isinstance(val, str) and val.strip():
            return True
    return False


def _doc_has_exhaustive_source_readable_inventory(doc: dict) -> bool:
    if _doc_has_explicit_stack_fields(doc):
        return True
    idx_path = doc.get('file_index_path')
    if isinstance(idx_path, str) and idx_path.strip():
        try:
            p = Path(idx_path)
            if p.is_file():
                with p.open('r', encoding='utf-8', errors='replace') as handle:
                    line_count = sum(1 for _ in zip(range(2001), handle))
                if line_count < 2000:
                    return True
        except OSError:
            pass
    root_abs = doc.get('extracted_root_abs')
    if isinstance(root_abs, str) and root_abs.strip():
        declared_count = doc.get('file_count')
        if _is_nonneg_int(declared_count) and declared_count >= 500:
            return False
        try:
            root = Path(root_abs)
            if root.is_dir():
                seen = 0
                for entry in root.rglob('*'):
                    if entry.is_file():
                        seen += 1
                        if seen >= 500:
                            return False
                return seen > 0
        except OSError:
            pass
    return False


def _doc_has_direct_stack_inventory(doc: dict) -> bool:
    if _doc_has_explicit_stack_fields(doc):
        return True
    for local_key in ('file_index_path', 'extracted_root_abs', 'source_root_abs', 'inventory_dir_abs'):
        p = doc.get(local_key)
        if isinstance(p, str) and p.strip() and Path(p).exists():
            return True
    return False


def _extract_detected_stacks(
    raw_by_path: dict[str, bytes],
    *,
    evidence=None,
    task_id: str = '',
) -> tuple[set[str], bool]:
    stacks: set[str] = set()
    compiled = [False]
    target_json_names = frozenset({
        'extraction_location.json',
        'location.json',
        'interface_location.json',
        'deployment_result.json',
        'env_state.json',
    })
    for rel_path, raw in sorted(raw_by_path.items()):
        name = PurePosixPath(rel_path).name
        if name in target_json_names:
            try:
                doc = json.loads(raw.decode('utf-8'))
            except Exception:
                doc = None
            if isinstance(doc, dict):
                _extract_stacks_from_doc(doc, stacks, compiled)
                if evidence is not None and task_id and not _doc_has_direct_stack_inventory(doc):
                    _scan_evidence_refs_for_stacks(doc, evidence, task_id, stacks, compiled)
        elif name == 'route_registry.json':
            try:
                doc = json.loads(raw.decode('utf-8'))
            except Exception:
                doc = None
            if isinstance(doc, dict):
                for rt in doc.get('runtimes') or ():
                    if isinstance(rt, dict) and isinstance(rt.get('language'), str):
                        lang = rt['language'].strip().lower()
                        if lang and lang != 'polyglot':
                            _add_stack_token(stacks, compiled, lang)
                for src in doc.get('route_sources') or ():
                    if isinstance(src, dict) and isinstance(src.get('source_ref'), str):
                        _scan_path_for_stacks(src['source_ref'], stacks, compiled)
        elif name == 'network_interfaces.csv':
            for row in _parse_csv_dicts(raw):
                if row.get('source_path'):
                    _scan_path_for_stacks(row['source_path'], stacks, compiled)
        elif name == 'file_index.txt':
            try:
                text = raw.decode('utf-8', errors='replace')
            except Exception:
                text = ''
            for line in text.splitlines()[:2000]:
                _scan_path_for_stacks(line, stacks, compiled)
    return stacks, compiled[0]


def _has_harvested_identity_proof(raw_by_path: dict[str, bytes], *, require_poc: bool) -> bool:
    if _csv_nonempty(raw_by_path.get('harvested_materials.csv')):
        return True
    ev_raw = raw_by_path.get('evidence.json')
    if not ev_raw or not ev_raw.strip():
        return False
    if require_poc and not raw_by_path.get('poc.py', b'').strip():
        return False
    if 'poc.py' in raw_by_path and not raw_by_path['poc.py'].strip():
        return False
    try:
        doc = json.loads(ev_raw.decode('utf-8'))
    except Exception:
        return False
    if isinstance(doc, dict):
        if doc.get('success') is False or doc.get('auth_ready') is False:
            return False
        if str(doc.get('status', '')).strip().lower() in ('failed', 'blocked', 'none', 'not_found'):
            return False
        return bool(doc)
    if isinstance(doc, list):
        return len(doc) > 0
    return False


def _extract_runtime_capabilities(slot: OutputSlot, raw_by_path: dict[str, bytes]) -> list[str]:
    found_explicit = False
    achieved: list[str] = []
    login_explicitly_false = False

    for candidate_file in ('deployment_result.json', 'env_state.json', 'smoke_report.json'):
        if candidate_file not in raw_by_path:
            continue
        try:
            doc = json.loads(raw_by_path[candidate_file].decode('utf-8'))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue

        has_deploy_state_keys = any(k in doc for k in _DEPLOYMENT_RESULT_STATE_KEYS)
        if has_deploy_state_keys:
            found_explicit = True
            if doc.get('login_verified') is False:
                login_explicitly_false = True
            server_addr = doc.get('server_address')
            status_val = str(doc.get('status', '') or '').strip().lower()
            caps_obj = doc.get('capability_flags') if isinstance(doc.get('capability_flags'), dict) else doc
            if (
                isinstance(server_addr, str)
                and server_addr.strip()
                and status_val not in ('blocked', 'failed', 'down', 'unreachable')
            ):
                if caps_obj.get('container_up') is not False:
                    achieved.append('container_up')
                addr_clean = server_addr.strip()
                scheme = addr_clean.lower().split('://', 1)[0] if '://' in addr_clean else ''
                if scheme in ('tcp', 'tls', 'ssl', 'udp', 'binary', 'socket'):
                    if caps_obj.get('tcp_service_reachable') is not False:
                        achieved.append('tcp_service_reachable')
                elif scheme in ('local', 'file', 'pipe', 'stdin', 'harness') or addr_clean.startswith('/'):
                    if caps_obj.get('local_harness_ready') is not False:
                        achieved.append('local_harness_ready')
                else:
                    if caps_obj.get('http_reachable') is not False:
                        achieved.append('http_reachable')
            if (
                doc.get('installation_completed') is True
                and doc.get('login_page_is_install_state') is False
                and caps_obj.get('app_initialized') is not False
            ):
                achieved.append('app_initialized')
            if doc.get('login_verified') is True:
                achieved.append('auth_ready')
                if doc.get('pages_after_login_accessible') is True:
                    achieved.append('full_business_ready')

        if isinstance(doc.get('capabilities'), list):
            found_explicit = True
            for cap in doc['capabilities']:
                if isinstance(cap, str) and cap.strip():
                    achieved.append(cap.strip())
        caps_obj = doc.get('capability_flags') if isinstance(doc.get('capability_flags'), dict) else doc
        for key in _RUNTIME_CAPABILITY_KEYS:
            if key in caps_obj and isinstance(caps_obj[key], bool):
                found_explicit = True
                if caps_obj[key]:
                    achieved.append(key)
        if not found_explicit and doc.get('status') in ('ready', 'healthy', 'running', 'passed'):
            found_explicit = True
            achieved.extend(['container_up', 'http_reachable'])
            if doc.get('status') in ('ready', 'passed') and doc.get('auth_verified') is True:
                achieved.append('auth_ready')

    if login_explicitly_false:
        achieved = [c for c in achieved if c not in ('auth_ready', 'full_business_ready')]
    if found_explicit:
        return list(dict.fromkeys(achieved))
    return list(slot.emits_capabilities)


def _parse_csv_dicts(raw: bytes) -> list[dict[str, str]]:
    try:
        return list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline='')))
    except Exception:
        return []


def _csv_row_count(raw: bytes) -> int:
    return len(_parse_csv_dicts(raw))


def _csv_nonempty(raw: bytes | None) -> bool:
    return bool(raw and _csv_row_count(raw) > 0)


def _extract_referenced_points_from_rows(rows: Sequence[dict]) -> set[str]:
    refs: set[str] = set()
    for row in rows:
        for field_name in ('point_id', 'point_ids', 'referenced_points', 'vuln_keys', 'notes', 'evidence_refs'):
            val = row.get(field_name)
            if not val:
                continue
            text = str(val).strip()
            if text.startswith('['):
                try:
                    arr = json.loads(text)
                    if isinstance(arr, list):
                        for item in arr:
                            if isinstance(item, str) and item.strip():
                                refs.add(item.strip())
                        continue
                except Exception:
                    pass
            if field_name in ('point_id', 'point_ids', 'referenced_points', 'vuln_keys'):
                for token in re.split(r'[,;\s]+', text):
                    if token:
                        refs.add(token)
    return refs
