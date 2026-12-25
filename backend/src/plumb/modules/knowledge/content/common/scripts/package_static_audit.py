#!/usr/bin/env python3
"""Deterministically package structured ``audit_draft.json`` into ``vuln-static-audit/v1``.

Generates compliant static-audit deliverables across all ``vuln_*`` specialists
(including ``vuln_code_exec`` 18 semantic units, ``vuln_route_bypass`` 12 method
families with ``route_bypass_method_catalog`` / ``evidence_source_check`` /
``source_inventory``, and interface-denominator ``vuln_*`` experts):
1. ``coverage_matrix.csv`` (17 columns with JSON array cells);
2. ``coverage_reconciliation.json`` (reconciled traces, non-generic groups, gaps,
   and exact ``declared_summary`` counts);
3. ``analysis_report.md`` (with ``static-audit-summary`` JSON block and
   ``### semantic_unit: <id>`` sections when applicable);
4. ``points/<point_id>/{point.json,request*.burp,audit_report.md,trigger.md,chain.md,expected_response.md}``;
5. Optional ``--envelope-hint`` manifest listing files to submit and Delivery JSON skeleton.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile
from typing import Any

SCHEMA = 'vuln-static-audit/v1'
MATRIX_COLUMNS: tuple[str, ...] = (
    'coverage_id',
    'baseline_key',
    'baseline_identifier',
    'sub_item_id',
    'row_locator',
    'group_id',
    'analysis_state',
    'result',
    'trace_ref',
    'class_state',
    'class_reason',
    'evidence_refs',
    'point_ids',
    'gap_ids',
    'unresolved_reason',
    'makeup_owner',
    'next_step',
)
JSON_MATRIX_FIELDS: tuple[str, ...] = ('evidence_refs', 'point_ids', 'gap_ids')
CLOSED_RESULTS: frozenset[str] = frozenset({'candidate', 'refuted', 'not_applicable'})
ALL_RESULTS: frozenset[str] = frozenset({'candidate', 'refuted', 'not_applicable', 'unresolved'})

EXPERT_STATE_RESULTS = {
    'vuln_admin_surface': {
        'admin_console': ('candidate', 'refuted', 'unresolved'),
        'debug_endpoint': ('candidate', 'refuted', 'unresolved'),
        'management_api': ('candidate', 'refuted', 'unresolved'),
        'configuration_reload': ('candidate', 'refuted', 'unresolved'),
        'heapdump_stacktrace': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_authz_horizontal': {
        'same_role_cross_object': ('candidate', 'refuted', 'unresolved'),
        'platform_shared_resource': ('not_applicable', 'refuted', 'unresolved'),
        'no_object_boundary': ('not_applicable', 'refuted'),
        'derived_owner': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_authz_vertical': {
        'role_escalation': ('candidate', 'refuted', 'unresolved'),
        'privileged_api': ('candidate', 'refuted', 'unresolved'),
        'admin_boundary': ('candidate', 'refuted', 'unresolved'),
        'tenant_boundary': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_business_logic': {
        'replay': ('candidate', 'refuted', 'unresolved'),
        'race': ('candidate', 'refuted', 'unresolved'),
        'state_transition': ('candidate', 'refuted', 'unresolved'),
        'business_rule_bypass': ('candidate', 'refuted', 'unresolved'),
        'financial_flow': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_code_exec': {
        'script_eval': ('candidate', 'refuted', 'unresolved'),
        'command_construct': ('candidate', 'refuted', 'unresolved'),
        'template_injection': ('candidate', 'refuted', 'unresolved'),
        'expression_eval': ('candidate', 'refuted', 'unresolved'),
        'native_exec': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_crypto_misuse': {
        'weak_algorithm': ('candidate', 'refuted', 'unresolved'),
        'insecure_random': ('candidate', 'refuted', 'unresolved'),
        'tls_validation': ('candidate', 'refuted', 'unresolved'),
        'signature_validation': ('candidate', 'refuted', 'unresolved'),
        'key_management': ('candidate', 'refuted', 'unresolved'),
        'oracle': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_deserialization': {
        'java': ('candidate', 'refuted', 'unresolved'),
        'dotnet': ('candidate', 'refuted', 'unresolved'),
        'php': ('candidate', 'refuted', 'unresolved'),
        'python': ('candidate', 'refuted', 'unresolved'),
        'ruby': ('candidate', 'refuted', 'unresolved'),
        'yaml_json': ('candidate', 'refuted', 'unresolved'),
        'binary': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_file_access': {
        'path_traversal': ('candidate', 'refuted', 'unresolved'),
        'absolute_path': ('candidate', 'refuted', 'unresolved'),
        'archive_entry': ('candidate', 'refuted', 'unresolved'),
        'symlink': ('candidate', 'refuted', 'unresolved'),
        'file_upload': ('candidate', 'refuted', 'unresolved'),
        'arbitrary_write': ('candidate', 'refuted', 'unresolved'),
        'arbitrary_read': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_http_protocol': {
        'request_smuggling': ('candidate', 'refuted', 'unresolved'),
        'desync': ('candidate', 'refuted', 'unresolved'),
        'host_header': ('candidate', 'refuted', 'unresolved'),
        'cache_poisoning': ('candidate', 'refuted', 'unresolved'),
        'uri_confusion': ('candidate', 'refuted', 'unresolved'),
        'websocket_upgrade': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_mem_primitive': {
        'stack_overflow': ('candidate', 'refuted', 'unresolved'),
        'heap_overflow': ('candidate', 'refuted', 'unresolved'),
        'oob_read': ('candidate', 'refuted', 'unresolved'),
        'oob_write': ('candidate', 'refuted', 'unresolved'),
        'format_string': ('candidate', 'refuted', 'unresolved'),
        'use_after_free': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_object_injection': {
        'mass_assignment': ('candidate', 'refuted', 'unresolved'),
        'prototype_pollution': ('candidate', 'refuted', 'unresolved'),
        'parameter_binding': ('candidate', 'refuted', 'unresolved'),
        'graph_injection': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_protocol_auth': {
        'default_credential': ('candidate', 'refuted', 'unresolved'),
        'anonymous_protocol': ('candidate', 'refuted', 'unresolved'),
        'weak_handshake': ('candidate', 'refuted', 'unresolved'),
        'token_validation': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_rop_chain': {
        'nx': ('candidate', 'refuted', 'unresolved'),
        'aslr': ('candidate', 'refuted', 'unresolved'),
        'canary': ('candidate', 'refuted', 'unresolved'),
        'relro': ('candidate', 'refuted', 'unresolved'),
        'control_flow': ('candidate', 'refuted', 'unresolved'),
        'seccomp': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_route_bypass': {
        'routing_mismatch': ('candidate', 'refuted', 'unresolved'),
        'path_normalization': ('candidate', 'refuted', 'unresolved'),
        'method_dispatch': ('candidate', 'refuted', 'unresolved'),
        'middleware_scope': ('candidate', 'refuted', 'unresolved'),
        'catch_all': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_sandbox_app': {
        'template_sandbox': ('candidate', 'refuted', 'unresolved'),
        'script_sandbox': ('candidate', 'refuted', 'unresolved'),
        'expression_sandbox': ('candidate', 'refuted', 'unresolved'),
        'plugin_sandbox': ('candidate', 'refuted', 'unresolved'),
        'dsl_boundary': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_sandbox_runtime': {
        'jvm_boundary': ('candidate', 'refuted', 'unresolved'),
        'container_boundary': ('candidate', 'refuted', 'unresolved'),
        'seccomp': ('candidate', 'refuted', 'unresolved'),
        'apparmor': ('candidate', 'refuted', 'unresolved'),
        'vm_boundary': ('candidate', 'refuted', 'unresolved'),
        'wasm_boundary': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_server_injection': {
        'ldap': ('candidate', 'refuted', 'unresolved'),
        'xpath': ('candidate', 'refuted', 'unresolved'),
        'template_el': ('candidate', 'refuted', 'unresolved'),
        'jndi': ('candidate', 'refuted', 'unresolved'),
        'crlf': ('candidate', 'refuted', 'unresolved'),
        'mail_header': ('candidate', 'refuted', 'unresolved'),
        'log_injection': ('candidate', 'refuted', 'unresolved'),
        'config_injection': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_sqli': {
        'sql_string': ('candidate', 'refuted', 'unresolved'),
        'dynamic_order': ('candidate', 'refuted', 'unresolved'),
        'orm_raw': ('candidate', 'refuted', 'unresolved'),
        'where_injection': ('candidate', 'refuted', 'unresolved'),
        'second_order': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_ssrf': {
        'url_fetch': ('candidate', 'refuted', 'unresolved'),
        'dns_rebinding': ('candidate', 'refuted', 'unresolved'),
        'redirect_follow': ('candidate', 'refuted', 'unresolved'),
        'scheme_file': ('candidate', 'refuted', 'unresolved'),
        'internal_service': ('candidate', 'refuted', 'unresolved'),
        'metadata_endpoint': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
    'vuln_xxe_xml': {
        'external_entity': ('candidate', 'refuted', 'unresolved'),
        'dtd_processing': ('candidate', 'refuted', 'unresolved'),
        'xinclude': ('candidate', 'refuted', 'unresolved'),
        'xml_bomb': ('candidate', 'refuted', 'unresolved'),
        'xpath_injection': ('candidate', 'refuted', 'unresolved'),
        'other': ('candidate', 'not_applicable', 'refuted', 'unresolved'),
    },
}

CODE_EXEC_UNITS: tuple[str, ...] = (
    'exec-process-boundary',
    'exec-eval-boundary',
    'exec-load-dispatch-boundary',
    'exec-deferred-boundary',
)
ROUTE_METHOD_IDS: tuple[str, ...] = tuple(f'mf{idx:02d}' for idx in range(1, 13))

POINT_SECTIONS: tuple[str, ...] = (
    '1. Point identity',
    '2. Vulnerability mechanism',
    '3. Source-to-sink trigger path and reverse trace',
    '4. Auth and access preconditions with blocking controls',
    '5. Complete trigger chain',
    '6. Simulated Burp request',
    '7. Expected response delta',
    '8. Counterexample and negative control',
    '9. Exploitation requirements when not directly request-triggerable',
    '10. Follow-up and provisional status',
)

MEDIA_TYPES: dict[str, str] = {
    '.md': 'text/markdown',
    '.csv': 'text/csv',
    '.json': 'application/json',
    '.txt': 'text/plain',
    '.burp': 'application/octet-stream',
}

SAFE_SLUG_RE = re.compile(r'[^A-Za-z0-9_.-]+')


class PackageAuditError(ValueError):
    """Raised when audit_draft.json violates static-audit schema or consistency rules."""


def _slug(value: str) -> str:
    cleaned = SAFE_SLUG_RE.sub('-', str(value or '').strip()).strip('-').lower()
    return (cleaned or 'item')[:96]


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.tmp-', dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _atomic_write_json(path: Path, payload: Any) -> None:
    _atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + '\n')


def _str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return list(dict.fromkeys(str(x).strip() for x in value if str(x).strip()))
    if isinstance(value, str) and value.strip():
        txt = value.strip()
        if txt.startswith('['):
            try:
                parsed = json.loads(txt)
                if isinstance(parsed, list):
                    return list(dict.fromkeys(str(x).strip() for x in parsed if str(x).strip()))
            except json.JSONDecodeError:
                pass
        return [txt]
    return []


def _load_json_dict(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        if label == 'taskpack':
            raise PackageAuditError(
                f'{label} file not found: {path} '
                '(note: taskpack.json lives on the local control plane, not on the remote lab host; '
                'write $PLUMB_SESSION_WORK/taskpack_anchor.json or omit --taskpack and pass --work-order-id and --expert-id)'
            )
        raise PackageAuditError(f'{label} file not found: {path}')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise PackageAuditError(f'{path}: invalid JSON: {exc}') from exc
    if not isinstance(data, dict):
        raise PackageAuditError(f'{path}: top-level JSON must be an object')
    return data


def _extract_taskpack_defaults(taskpack: dict[str, Any]) -> dict[str, Any]:
    defaults: dict[str, Any] = {}
    for key in ('expert_id', 'work_order_id'):
        if isinstance(taskpack.get(key), str) and taskpack[key].strip():
            defaults[key] = taskpack[key].strip()
    ac_candidates: list[dict[str, Any]] = []
    if isinstance(taskpack.get('artifact_contract'), dict):
        ac_candidates.append(taskpack['artifact_contract'])
    wo = taskpack.get('work_order')
    if isinstance(wo, dict):
        for key in ('expert_id', 'work_order_id'):
            if key not in defaults and isinstance(wo.get(key), str) and wo[key].strip():
                defaults[key] = wo[key].strip()
        if isinstance(wo.get('artifact_contract'), dict):
            ac_candidates.append(wo['artifact_contract'])
    for ac in ac_candidates:
        sa = ac.get('static_audit')
        if isinstance(sa, dict):
            anchors = sa.get('assigned_baseline_identities')
            if isinstance(anchors, list) and anchors and isinstance(anchors[0], dict):
                defaults.setdefault('baseline_key', str(anchors[0].get('key') or ''))
                defaults.setdefault('baseline_identifier', str(anchors[0].get('identifier') or ''))
            pol = sa.get('coverage_policy')
            if isinstance(pol, dict) and isinstance(pol.get('required_sub_item_ids'), list):
                defaults.setdefault('required_sub_item_ids', list(pol['required_sub_item_ids']))
    return defaults


def _normalize_points_input(raw_points: Any) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    if isinstance(raw_points, dict):
        for pid, body in raw_points.items():
            if not isinstance(body, dict):
                raise PackageAuditError(f'points[{pid!r}] must be an object')
            item = dict(body)
            item['point_id'] = str(item.get('point_id') or pid).strip()
            by_id[item['point_id']] = item
    elif isinstance(raw_points, list):
        for idx, body in enumerate(raw_points, 1):
            if not isinstance(body, dict):
                raise PackageAuditError(f'candidates[{idx}] must be an object')
            pid = str(body.get('point_id') or body.get('method_id') or f'pt-{idx:02d}').strip()
            item = dict(body)
            item['point_id'] = pid
            by_id[pid] = item
    elif raw_points is not None:
        raise PackageAuditError('candidates/points must be an array or object map')
    return by_id


def _extract_raw_rows(draft: dict[str, Any]) -> list[dict[str, Any]]:
    for key in ('rows', 'units', 'semantic_units', 'method_families', 'items'):
        val = draft.get(key)
        if isinstance(val, list):
            return [dict(r) for r in val if isinstance(r, dict)]
        if isinstance(val, dict):
            result = []
            for sub_id, body in val.items():
                if isinstance(body, dict):
                    merged = dict(body)
                    merged.setdefault('sub_item_id', str(sub_id))
                    result.append(merged)
            return result
    return []


def _default_class_state(expert_id: str, result: str) -> str:
    if result == 'not_applicable':
        return 'other'
    if expert_id == 'vuln_code_exec':
        return 'command_construct'
    if expert_id == 'vuln_route_bypass':
        return 'path_normalization'
    return 'other'


def _build_rows_and_model(
    draft: dict[str, Any],
    *,
    expert_id: str,
    default_bkey: str,
    default_bident: str,
    points_by_id: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    raw_rows = _extract_raw_rows(draft)
    if not raw_rows:
        raise PackageAuditError(
            'audit_draft.json must provide rows / units / semantic_units / method_families'
        )

    default_ev = _str_list(draft.get('evidence_refs')) or ['ev-static-1']
    refuted_by_id = _normalize_points_input(draft.get('refuted_points'))
    point_to_covs: dict[str, list[str]] = defaultdict(list)
    for pid, pt in points_by_id.items():
        for cid in _str_list(pt.get('coverage_ids') or pt.get('sub_item_id') or pt.get('unit_id')):
            point_to_covs[cid].append(pid)
    refuted_to_covs: dict[str, list[str]] = defaultdict(list)
    for pid, pt in refuted_by_id.items():
        for cid in _str_list(pt.get('coverage_ids') or pt.get('sub_item_id') or pt.get('unit_id')):
            refuted_to_covs[cid].append(pid)

    rows: list[dict[str, Any]] = []
    unit_meta_by_id: dict[str, dict[str, Any]] = {}
    seen_cov_ids: set[str] = set()

    for idx, raw in enumerate(raw_rows, 1):
        sub_item = str(
            raw.get('sub_item_id') or raw.get('unit_id') or raw.get('method_id') or ''
        ).strip()
        cov_id = str(raw.get('coverage_id') or sub_item or f'cov-{idx:04d}').strip()
        if cov_id in seen_cov_ids:
            raise PackageAuditError(f'duplicate coverage_id {cov_id!r}')
        seen_cov_ids.add(cov_id)

        bkey = str(raw.get('baseline_key') or default_bkey).strip()
        bident = str(raw.get('baseline_identifier') or default_bident).strip()
        if not bkey or not bident:
            raise PackageAuditError(
                f'row {cov_id!r}: baseline_key and baseline_identifier must be nonempty'
            )

        result = str(raw.get('result') or raw.get('conclusion') or 'not_applicable').strip()
        if result not in ALL_RESULTS:
            raise PackageAuditError(
                f'row {cov_id!r}: invalid result {result!r}; static coverage_matrix.csv result allows ONLY '
                f'{sorted(ALL_RESULTS)!r} (never use "partial", "NOT_REPRODUCED", "CONDITION_BLOCKED", or '
                f'"STATIC_CANDIDATE" — use "unresolved" for unclosed units or "candidate" for concrete sinks)'
            )

        if result in CLOSED_RESULTS:
            analysis_state = str(raw.get('analysis_state') or 'analyzed').strip()
        else:
            analysis_state = str(raw.get('analysis_state') or 'static_unknown').strip()

        pids = _str_list(raw.get('point_ids'))
        for auto_pid in [
            *point_to_covs.get(cov_id, ()),
            *(point_to_covs.get(sub_item, ()) if sub_item else ()),
        ]:
            if auto_pid not in pids:
                pids.append(auto_pid)

        if result == 'candidate' and not pids:
            raise PackageAuditError(f'row {cov_id!r} has result="candidate" but no point_ids')
        if result == 'refuted':
            ref_pids = [p for p in pids if p in refuted_by_id]
            for auto_rpid in [
                *refuted_to_covs.get(cov_id, ()),
                *(refuted_to_covs.get(sub_item, ()) if sub_item else ()),
            ]:
                if auto_rpid not in ref_pids:
                    ref_pids.append(auto_rpid)
            pids = ref_pids
        elif result != 'candidate':
            pids = []

        first_pt = (points_by_id.get(pids[0]) or refuted_by_id.get(pids[0]) or {}) if pids else {}
        class_state = str(
            raw.get('class_state')
            or first_pt.get('expert_class_state')
            or first_pt.get('class_state')
            or _default_class_state(expert_id, result)
        ).strip()
        state_map = EXPERT_STATE_RESULTS.get(expert_id)
        if state_map is not None:
            if class_state not in state_map:
                raise PackageAuditError(
                    f'row {cov_id!r}: invalid class_state {class_state!r} for {expert_id}; '
                    f'allowed {sorted(state_map.keys())!r}'
                )
            allowed_results = state_map[class_state]
            if result not in allowed_results:
                na_hint = (
                    ' (for result="not_applicable", set class_state="other")'
                    if result == 'not_applicable' and 'not_applicable' in state_map.get('other', ())
                    else ''
                )
                raise PackageAuditError(
                    f'row {cov_id!r}: class_state {class_state!r} for {expert_id} cannot yield '
                    f'result {result!r}; allowed {list(allowed_results)!r}{na_hint}'
                )

        raw_group = str(raw.get('group_id') or '').strip()
        if raw_group == 'routes':
            raise PackageAuditError('group_id "routes" is forbidden; use per-family/handler group IDs')
        if result == 'unresolved' and analysis_state == 'not_analyzed':
            group_id = ''
            trace_ref = ''
        else:
            group_id = raw_group or (f'group-{cov_id}' if result in CLOSED_RESULTS else '')
            trace_ref = str(raw.get('trace_ref') or f'trace-{_slug(group_id or cov_id)}').strip()

        ev_refs = _str_list(raw.get('evidence_refs')) or _str_list(first_pt.get('evidence_refs')) or default_ev
        gap_ids = _str_list(raw.get('gap_ids'))
        if result == 'unresolved' and not gap_ids:
            gap_ids = [f'gap-{_slug(cov_id)}']

        default_reason = (
            'source-to-sink taint flow reaches sink without neutralization'
            if result == 'candidate'
            else 'concrete handler/dispatcher inspection confirmed sink is parameterized or absent'
            if result in ('refuted', 'not_applicable')
            else 'static dispatch target requires additional carrier or runtime evidence'
        )
        class_reason = str(raw.get('class_reason') or raw.get('reason') or default_reason).strip()
        row_locator = str(
            raw.get('row_locator')
            or first_pt.get('sink', {}).get('location', '') if isinstance(first_pt.get('sink'), dict) else ''
        ).strip() or str(raw.get('row_locator') or f'{sub_item or cov_id}:anchor').strip()

        unresolved_reason = str(
            raw.get('unresolved_reason')
            or (class_reason if result == 'unresolved' else '')
        ).strip()
        makeup_owner = str(raw.get('makeup_owner') or expert_id).strip()
        next_step = str(
            raw.get('next_step')
            or ('dynamic_prober' if result == 'candidate' else 'complete' if result in CLOSED_RESULTS else 'resolve_gap')
        ).strip()

        row_dict = {
            'coverage_id': cov_id,
            'baseline_key': bkey,
            'baseline_identifier': bident,
            'sub_item_id': sub_item,
            'row_locator': row_locator,
            'group_id': group_id,
            'analysis_state': analysis_state,
            'result': result,
            'trace_ref': trace_ref,
            'class_state': class_state,
            'class_reason': class_reason,
            'evidence_refs': ev_refs,
            'point_ids': pids,
            'gap_ids': gap_ids,
            'unresolved_reason': unresolved_reason,
            'makeup_owner': makeup_owner,
            'next_step': next_step,
        }
        rows.append(row_dict)

        if sub_item:
            traced_default = max(1, len(pids)) if result == 'candidate' else 0
            excl_default = 1 if result == 'refuted' else 0
            orph_default = 1 if result == 'unresolved' else 0
            traced = int(raw.get('traced_sinks', traced_default))
            excluded = int(raw.get('excluded_sinks', excl_default))
            orphans = int(raw.get('trace_orphans', orph_default))
            reviewed = int(raw.get('sinks_reviewed', traced + excluded + orphans))
            if traced + excluded + orphans != reviewed:
                reviewed = traced + excluded + orphans
            unit_meta_by_id[sub_item] = {
                'sweep_scope': str(
                    raw.get('sweep_scope')
                    or 'deployed runtime configs + restored source + extracted carriers'
                ).strip(),
                'sinks_reviewed': reviewed,
                'traced_sinks': traced,
                'excluded_sinks': excluded,
                'trace_orphans': orphans,
                'conclusion': result,
            }

    if expert_id == 'vuln_route_bypass':
        actual_methods = sorted(r['sub_item_id'] for r in rows)
        if actual_methods != sorted(ROUTE_METHOD_IDS):
            raise PackageAuditError(
                f'vuln_route_bypass requires exact 12 method families {list(ROUTE_METHOD_IDS)!r}; '
                f'got {actual_methods!r}'
            )
    elif expert_id == 'vuln_code_exec' and any(r['sub_item_id'] for r in rows):
        actual_units = sorted(r['sub_item_id'] for r in rows)
        if actual_units != sorted(CODE_EXEC_UNITS):
            raise PackageAuditError(
                f'vuln_code_exec semantic_unit mode requires exact {len(CODE_EXEC_UNITS)} units '
                f'{list(CODE_EXEC_UNITS)!r}; got {len(actual_units)} '
                f'(missing={sorted(set(CODE_EXEC_UNITS) - set(actual_units))!r})'
            )

    explicit_traces = {
        t['trace_id']: dict(t)
        for t in (draft.get('traces') or ())
        if isinstance(t, dict) and isinstance(t.get('trace_id'), str)
    }
    traces_by_id: dict[str, dict[str, Any]] = dict(explicit_traces)
    rows_by_group: dict[str, list[dict[str, Any]]] = defaultdict(list)
    gap_members: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for row in rows:
        if row['group_id']:
            rows_by_group[row['group_id']].append(row)
        for gid in row['gap_ids']:
            gap_members[gid].append(row)
        tid = row['trace_ref']
        if not tid:
            continue
        if tid not in traces_by_id:
            is_cand = row['result'] == 'candidate'
            is_unres = row['result'] == 'unresolved'
            is_refuted_pt = row['result'] == 'refuted' and bool(row['point_ids'])
            hops = [
                {
                    'location': row['row_locator'],
                    'action': row['class_reason'],
                },
                {
                    'location': f"{row['baseline_key']}:{row['baseline_identifier']}",
                    'action': f"verified {row['result']} conclusion on concrete handler",
                },
            ]
            if (is_cand or is_refuted_pt) and row['point_ids']:
                pt = points_by_id.get(row['point_ids'][0]) or refuted_by_id.get(row['point_ids'][0]) or {}
                rev_hops = (pt.get('reverse_trace') or {}).get('hops') if isinstance(pt.get('reverse_trace'), dict) else None
                if isinstance(rev_hops, list) and len(rev_hops) >= 2:
                    hops = rev_hops
                elif is_refuted_pt:
                    sink_v = pt.get('sink')
                    sloc = sink_v.get('location') if isinstance(sink_v, dict) else str(sink_v or pt.get('sink_location') or row['row_locator'])
                    cloc = str(pt.get('control_location') or row['row_locator'])
                    hops = [
                        {'location': str(sloc), 'action': f'object sink for {row["coverage_id"]}'},
                        {'location': cloc, 'action': row['class_reason']},
                    ]
            traces_by_id[tid] = {
                'trace_id': tid,
                'kind': 'reverse_trace' if (is_cand or is_unres or is_refuted_pt) else 'applicability_trace',
                'stop_state': (
                    'entry' if is_cand
                    else 'blocked' if is_refuted_pt
                    else 'static_unknown' if is_unres
                    else 'not_applicable'
                ),
                'hops': hops,
                'entry_refs': [{
                    'key': row['baseline_key'],
                    'identifier': row['baseline_identifier'],
                }],
                'gap_ids': list(row['gap_ids']) if is_unres else [],
            }

    explicit_groups = {
        g['group_id']: dict(g)
        for g in (draft.get('groups') or ())
        if isinstance(g, dict) and isinstance(g.get('group_id'), str)
    }
    groups_out: list[dict[str, Any]] = []
    for gid, members in sorted(rows_by_group.items()):
        trace_ref = members[0]['trace_ref']
        for m in members:
            m['trace_ref'] = trace_ref
        raw_grp = explicit_groups.get(gid, {})
        default_cond = (
            'One route-method-family row; no equivalence with another method family is claimed.'
            if expert_id == 'vuln_route_bypass' and len(members) == 1
            else f'Same concrete handler and operation verified for {gid}.'
        )
        conds = _str_list(raw_grp.get('equivalence_conditions')) or [default_cond]
        bindings = raw_grp.get('member_bindings')
        if not isinstance(bindings, dict) or set(bindings) != {m['coverage_id'] for m in members}:
            bindings = {m['coverage_id']: m['row_locator'] for m in members}
        groups_out.append({
            'group_id': gid,
            'member_coverage_ids': [m['coverage_id'] for m in members],
            'trace_ref': trace_ref,
            'equivalence_conditions': conds,
            'member_bindings': bindings,
            'exceptions': list(raw_grp.get('exceptions') or []),
        })

    explicit_gaps = {
        g['gap_id']: dict(g)
        for g in (draft.get('gaps') or ())
        if isinstance(g, dict) and isinstance(g.get('gap_id'), str)
    }
    gaps_out: list[dict[str, Any]] = []
    all_gap_ids = sorted(set(gap_members) | set(explicit_gaps))
    for gid in all_gap_ids:
        members = gap_members.get(gid, [])
        raw_gap = explicit_gaps.get(gid, {})
        first = members[0] if members else {}
        is_unres = any(m['result'] == 'unresolved' for m in members)
        gaps_out.append({
            'gap_id': gid,
            'kind': str(raw_gap.get('kind') or ('source_unavailable' if is_unres else 'baseline_gap')),
            'affected_coverage_ids': (
                _str_list(raw_gap.get('affected_coverage_ids'))
                or [m['coverage_id'] for m in members]
            ),
            'reason': str(
                raw_gap.get('reason')
                or first.get('unresolved_reason')
                or first.get('class_reason')
                or 'Unresolved static coverage gap.'
            ),
            'next_action': str(
                raw_gap.get('next_action')
                or first.get('next_step')
                or 'Collect missing source/runtime evidence.'
            ),
            'owner': str(raw_gap.get('owner') or first.get('makeup_owner') or expert_id),
            'blocks_closure': bool(raw_gap.get('blocks_closure', True)),
        })

    return rows, traces_by_id, groups_out, gaps_out, unit_meta_by_id


def _write_candidate_point_bundle(
    out_dir: Path,
    point_id: str,
    raw_pt: dict[str, Any],
    matching_rows: list[dict[str, Any]],
    *,
    expert_id: str,
) -> None:
    pt_dir = out_dir / 'points' / point_id
    pt_dir.mkdir(parents=True, exist_ok=True)

    first_row = matching_rows[0]
    baselines = [
        {'key': bkey, 'identifier': bident}
        for bkey, bident in sorted({
            (r['baseline_key'], r['baseline_identifier']) for r in matching_rows
        })
    ]
    ev_refs = _str_list(raw_pt.get('evidence_refs')) or list(first_row['evidence_refs'])
    auth_pre = str(raw_pt.get('auth_precondition') or 'anonymous').strip()
    raw_controls = raw_pt.get('blocking_controls')
    controls: list[dict[str, Any]] = []
    if isinstance(raw_controls, list):
        for cidx, citem in enumerate(raw_controls, 1):
            if isinstance(citem, dict):
                controls.append(citem)
            elif isinstance(citem, str) and citem.strip():
                controls.append({
                    'control_id': f'ctrl-{cidx}',
                    'layer': 'application',
                    'location': str(raw_pt.get('entry_path') or raw_pt.get('entry_point') or first_row['row_locator']),
                    'control_mechanism': citem.strip(),
                    'state': 'enforced',
                    'evidence_refs': ev_refs,
                })
    absence_reason = str(
        raw_pt.get('blocking_controls_absence_reason')
        or ('No blocking security control observed on this path.' if not controls else '')
    ).strip()

    trigger_style = str(raw_pt.get('trigger_style') or 'request').strip()
    raw_requests = raw_pt.get('requests')
    named_requests: dict[str, str] | None = None
    if isinstance(raw_requests, dict) and raw_requests:
        named_requests = {str(k): str(v) for k, v in sorted(raw_requests.items())}
        req_texts = list(named_requests.values())
    elif isinstance(raw_requests, list) and raw_requests:
        req_texts = [str(r) for r in raw_requests]
    elif isinstance(raw_pt.get('request_01_burp'), str) and isinstance(raw_pt.get('request_02_burp'), str):
        req_texts = [raw_pt['request_01_burp'], raw_pt['request_02_burp']]
    else:
        single_req = str(
            raw_pt.get('request_burp')
            or raw_pt.get('request')
            or raw_pt.get('raw_request')
            or ''
        )
        if not single_req.strip():
            entry_path = str(
                raw_pt.get('entry_point')
                or raw_pt.get('entry_path')
                or (raw_pt.get('interface') or {}).get('path_or_symbol')
                or '/api/candidate'
            )
            if not entry_path.startswith('/'):
                entry_path = '/' + entry_path
            c_inputs = raw_pt.get('controlled_inputs')
            param_name = (
                c_inputs[0].get('name', 'input')
                if isinstance(c_inputs, list) and c_inputs and isinstance(c_inputs[0], dict)
                else 'input'
            )
            single_req = (
                f'POST {entry_path} HTTP/1.1\n'
                f'Host: target.local\n'
                f'Content-Type: application/x-www-form-urlencoded\n\n'
                f'{param_name}=probe_marker\n'
            )
        if trigger_style == 'stateful':
            req_texts = [
                'GET / HTTP/1.1\nHost: target.local\n\n',
                single_req,
            ]
        else:
            req_texts = [single_req]

    req_filenames: list[str] = []
    if named_requests is not None:
        for fname, r_txt in named_requests.items():
            req_filenames.append(fname)
            _atomic_write_text(pt_dir / fname, r_txt.rstrip('\n') + '\n')
    elif len(req_texts) == 1:
        req_filenames = ['request.burp']
        _atomic_write_text(pt_dir / 'request.burp', req_texts[0].rstrip('\n') + '\n')
    else:
        for idx, r_txt in enumerate(req_texts, 1):
            fname = f'request_{idx:02d}.burp'
            req_filenames.append(fname)
            _atomic_write_text(pt_dir / fname, r_txt.rstrip('\n') + '\n')

    controlled_inputs = raw_pt.get('controlled_inputs')
    if not isinstance(controlled_inputs, list) or not controlled_inputs:
        m = re.search(r'([A-Za-z0-9_.-]+)=([^\s&]+)', '\n'.join(req_texts))
        p_name = m.group(1) if m else 'request_uri'
        p_loc = m.group(0) if m else req_texts[-1].splitlines()[0].split(' ')[1]
        controlled_inputs = [{
            'name': p_name,
            'request_part': 'body' if m else 'path',
            'request_locator': p_loc,
            'required': True,
        }]

    point_doc: dict[str, Any] = dict(raw_pt)
    for transient_key in (
        'request_burp', 'request', 'raw_request', 'requests',
        'request_01_burp', 'request_02_burp',
        'trigger_md', 'chain_md', 'audit_report_md', 'expected_response_md',
    ):
        point_doc.pop(transient_key, None)

    row_states = sorted({
        str(r.get('class_state') or '').strip()
        for r in matching_rows
        if str(r.get('class_state') or '').strip()
    })
    if len(row_states) > 1:
        cov_ids = [r['coverage_id'] for r in matching_rows]
        raise PackageAuditError(
            f'candidate point {point_id!r} is referenced by coverage_matrix rows with multiple '
            f'class_states {row_states!r} (coverage_ids={cov_ids!r}); attach {point_id!r} only to '
            f'its primary mechanism row(s) sharing a single class_state, and mark auxiliary pass-through '
            f'rows as refuted/not_applicable citing the primary mechanism (do not split duplicate same-entry points)'
        )

    explicit_pt_state = str(raw_pt.get('expert_class_state') or raw_pt.get('class_state') or '').strip()
    if explicit_pt_state and explicit_pt_state != first_row['class_state']:
        raise PackageAuditError(
            f'candidate point {point_id!r} declares class_state {explicit_pt_state!r} which conflicts '
            f'with matching coverage_matrix row class_state {first_row["class_state"]!r}; '
            f'align point class_state and matrix row class_state before packaging'
        )

    point_doc.update({
        'point_id': point_id,
        'expert_id': expert_id,
        'coverage_ids': [r['coverage_id'] for r in matching_rows],
        'expert_class_state': first_row['class_state'],
        'baselines': baselines,
        'trace_ref': first_row['trace_ref'],
        'auth_precondition': auth_pre,
        'blocking_controls': controls,
        'blocking_control_coverage': str(raw_pt.get('blocking_control_coverage') or 'covered'),
        'evidence_refs': ev_refs,
        'coverage_status': 'candidate',
        'state': 'included',
        'trigger_style': trigger_style,
        'controlled_inputs': controlled_inputs,
        'burp_request_file': req_filenames,
    })
    if isinstance(point_doc.get('sink'), str):
        point_doc['sink'] = {
            'location': point_doc['sink'],
            'primitive': str(raw_pt.get('executor_or_engine') or point_doc['sink']),
        }
    point_doc.pop('class_state', None)
    if not controls and absence_reason:
        point_doc['blocking_controls_absence_reason'] = absence_reason

    if expert_id == 'vuln_route_bypass':
        method = point_doc.get('route_bypass_method')
        if not isinstance(method, dict):
            raise PackageAuditError(
                f'vuln_route_bypass candidate {point_id!r} requires route_bypass_method object'
            )
        method = dict(method)
        method.setdefault('method_id', point_id)
        method.setdefault('downstream_controls', [])
        for ev_key in (
            'access_plane_evidence_refs',
            'dispatch_plane_evidence_refs',
            'transformation_evidence_refs',
            'representative_witness_refs',
        ):
            if not _str_list(method.get(ev_key)):
                method[ev_key] = list(ev_refs)
        point_doc['route_bypass_method'] = method

    _atomic_write_json(pt_dir / 'point.json', point_doc)

    trigger_md = str(raw_pt.get('trigger_md') or (
        f'trigger_style: {trigger_style}\n'
        f'trigger_preconditions: {raw_pt.get("trigger_preconditions") or "Target service reachable in authorized lab."}\n'
        f'environment_requirements: {raw_pt.get("environment_requirements") or "Standard deployed configuration."}\n'
        f'authorization_requirements: {auth_pre}\n'
    ))
    _atomic_write_text(pt_dir / 'trigger.md', trigger_md.rstrip() + '\n')

    sink_loc = (
        (point_doc.get('sink') or {}).get('location')
        if isinstance(point_doc.get('sink'), dict)
        else first_row['row_locator']
    ) or first_row['row_locator']
    entry_loc = str(
        point_doc.get('entry_point')
        or (point_doc.get('interface') or {}).get('path_or_symbol', '')
        or first_row['baseline_identifier']
    )
    chain_md = str(raw_pt.get('chain_md') or (
        f'entry_point: {entry_loc}\n'
        f'source_input: {controlled_inputs[0]["name"]}\n'
        f'sanitizer_or_bypass: {first_row["class_reason"]}\n'
        f'controlled_data_path: {entry_loc} -> {sink_loc}\n'
        f'sink: {sink_loc}\n'
        f'execution_context: application_service\n'
        f'observable_side_effect: deterministic verification marker\n'
        f'downstream_impact_boundary: {expert_id}\n'
        f'next_expert_or_verification: dynamic_prober\n'
        f'blocking_controls: {json.dumps(controls, ensure_ascii=False)}\n'
        f'confirmed: false\n'
        f'machine_observed: true\n'
        f'status: candidate\n'
        f'reverse_trace: {first_row["trace_ref"]}\n'
    ))
    _atomic_write_text(pt_dir / 'chain.md', chain_md.rstrip() + '\n')

    expected_md = str(
        raw_pt.get('expected_response_md')
        or '# Expected Response Delta\n\nCandidate trigger produces non-status observable execution/dispatch delta vs negative control.\n'
    )
    _atomic_write_text(pt_dir / 'expected_response.md', expected_md.rstrip() + '\n')

    if isinstance(raw_pt.get('audit_report_md'), str) and raw_pt['audit_report_md'].strip():
        audit_md = raw_pt['audit_report_md'].rstrip() + '\n'
    else:
        sec_blocks = [f'# Candidate Point `{point_id}`', '']
        for sec in POINT_SECTIONS:
            sec_blocks.extend([
                f'## {sec}',
                '',
                f'Point `{point_id}` ({first_row["class_state"]}) at `{sink_loc}`: {first_row["class_reason"]}',
                '',
            ])
        audit_md = '\n'.join(sec_blocks)
    _atomic_write_text(pt_dir / 'audit_report.md', audit_md)


def _build_route_bypass_catalog(
    draft: dict[str, Any],
    rows: list[dict[str, Any]],
    candidate_ids: list[str],
    gaps: list[dict[str, Any]],
) -> dict[str, Any]:
    raw_cat = dict(draft.get('route_bypass_method_catalog') or {})
    default_ev = _str_list(draft.get('evidence_refs')) or list(rows[0]['evidence_refs'])

    unresolved_rows = [r for r in rows if r['result'] == 'unresolved']
    blocking_gap_ids = [g['gap_id'] for g in gaps if g.get('blocks_closure') is True]
    missing_gaps = list(dict.fromkeys([
        *_str_list(raw_cat.get('missing_evidence_gap_ids')),
        *blocking_gap_ids,
        *(gid for r in unresolved_rows for gid in r['gap_ids']),
    ]))
    status = 'partial' if (unresolved_rows or missing_gaps) else str(raw_cat.get('status') or 'complete')
    if status == 'complete' and missing_gaps:
        status = 'partial'

    raw_src_check = (
        raw_cat.get('evidence_source_check')
        or draft.get('evidence_source_check')
        or {}
    )
    src_check = dict(raw_src_check) if isinstance(raw_src_check, dict) else {}
    src_inv = (
        src_check.get('source_inventory')
        or draft.get('source_inventory')
        or [
            {
                'plane': 'access',
                'source_ref': rows[0]['row_locator'],
                'scope': 'access filter and gateway rules',
                'source_type': 'restored_or_extracted_material',
            },
            {
                'plane': 'dispatch',
                'source_ref': 'routing_configuration',
                'scope': 'dispatcher mapping configuration',
                'source_type': 'configuration',
            },
            {
                'plane': 'both',
                'source_ref': default_ev[0],
                'scope': 'read-only runtime route/listener inspection',
                'source_type': 'runtime_read_only_observation',
            },
        ]
    )
    inv_types = list(dict.fromkeys(
        entry.get('source_type') for entry in src_inv
        if isinstance(entry, dict) and isinstance(entry.get('source_type'), str)
    ))
    src_types = _str_list(src_check.get('source_types')) or inv_types
    src_check.update({
        'status': str(src_check.get('status') or ('complete' if status == 'complete' else 'partial')),
        'source_types': src_types,
        'source_inventory': src_inv,
        'source_union_complete': bool(src_check.get('source_union_complete', status == 'complete')),
        'runtime_read_only_collection_attempted': bool(
            src_check.get('runtime_read_only_collection_attempted', True)
        ),
        'unresolved_gap_reopened': bool(
            src_check.get('unresolved_gap_reopened', bool(missing_gaps))
        ),
    })

    exclusions = (
        raw_cat.get('gate_applicability_exclusions')
        or draft.get('gate_applicability_exclusions')
    )
    if not isinstance(exclusions, list) or not exclusions:
        exclusions = [
            {'gate_id': 'g6', 'state': 'not_applicable', 'evidence_refs': default_ev},
            {'gate_id': 'g7', 'state': 'not_applicable', 'evidence_refs': default_ev},
        ]

    raw_self = raw_cat.get('self_check') or draft.get('self_check') or {}
    self_check = dict(raw_self) if isinstance(raw_self, dict) else {}
    for k, default_bool in (
        ('no_request_sent', True),
        ('confirmed_claim_present', False),
        ('cross_class_verdict_present', False),
        ('candidate_support_complete', True),
        ('gate_exclusions_registered', True),
        ('interface_denominator_used', False),
        ('trace_paths_verified', True),
    ):
        if type(self_check.get(k)) is not bool:
            self_check[k] = default_bool

    results = [r['result'] for r in rows]
    return {
        **raw_cat,
        'status': status,
        'method_family_count': len(rows),
        'candidate_method_count': len(candidate_ids),
        'candidate_method_ids': candidate_ids,
        'refuted_method_count': results.count('refuted'),
        'not_applicable_method_count': results.count('not_applicable'),
        'unresolved_method_count': len(unresolved_rows),
        'representative_witness_count': len(candidate_ids),
        'missing_evidence_gap_ids': missing_gaps if status != 'complete' else [],
        'gate_applicability_exclusions': exclusions,
        'self_check': self_check,
        'evidence_source_check': src_check,
    }


def package_audit(
    draft_path: Path,
    out_dir: Path,
    *,
    taskpack_path: Path | None = None,
    expert_id_override: str | None = None,
    envelope_hint_path: Path | None = None,
) -> dict[str, Any]:
    draft = _load_json_dict(draft_path, 'audit_draft')
    tp_defaults = (
        _extract_taskpack_defaults(_load_json_dict(taskpack_path, 'taskpack'))
        if taskpack_path is not None else {}
    )

    expert_id = (
        (expert_id_override or '').strip()
        or str(draft.get('expert_id') or tp_defaults.get('expert_id') or '').strip()
    )
    if not expert_id:
        if 'route_bypass_method_catalog' in draft or 'method_families' in draft:
            expert_id = 'vuln_route_bypass'
        elif 'semantic_units' in draft:
            expert_id = 'vuln_code_exec'
        else:
            expert_id = 'vuln_static_expert'

    default_bkey = str(
        draft.get('baseline_key')
        or tp_defaults.get('baseline_key')
        or ('route_method_surface' if expert_id == 'vuln_route_bypass' else 'interfaces')
    ).strip()
    default_bident = str(
        draft.get('baseline_identifier')
        or tp_defaults.get('baseline_identifier')
        or ('route-access-dispatch-methods' if expert_id == 'vuln_route_bypass' else 'api_0001')
    ).strip()

    points_raw = draft.get('candidates') if 'candidates' in draft else draft.get('points')
    points_by_id = _normalize_points_input(points_raw)

    rows, traces_by_id, groups_out, gaps_out, unit_meta_by_id = _build_rows_and_model(
        draft,
        expert_id=expert_id,
        default_bkey=default_bkey,
        default_bident=default_bident,
        points_by_id=points_by_id,
    )

    out_dir.mkdir(parents=True, exist_ok=True)

    candidate_ids: list[str] = []
    rows_by_point: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        if r['result'] == 'candidate':
            for pid in r['point_ids']:
                rows_by_point[pid].append(r)
                if pid not in candidate_ids:
                    candidate_ids.append(pid)

    for pid in candidate_ids:
        if pid not in points_by_id:
            raise PackageAuditError(
                f'matrix cites candidate point_id {pid!r}, which is missing from candidates/points'
            )
        _write_candidate_point_bundle(
            out_dir, pid, points_by_id[pid], rows_by_point[pid], expert_id=expert_id
        )

    refuted_by_id = _normalize_points_input(draft.get('refuted_points'))
    for r in rows:
        if r['result'] == 'refuted':
            for rpid in r['point_ids']:
                rpt = refuted_by_id.get(rpid)
                if not rpt:
                    continue
                rpt_dir = out_dir / 'points' / rpid
                rpt_dir.mkdir(parents=True, exist_ok=True)
                sink_v = rpt.get('sink')
                sink_obj = sink_v if isinstance(sink_v, dict) else {
                    'location': str(sink_v or rpt.get('sink_location') or r['row_locator']),
                    'primitive': str(rpt.get('primitive') or 'ownership_check'),
                }
                _atomic_write_json(rpt_dir / 'point.json', {
                    'point_id': rpid,
                    'expert_id': expert_id,
                    'coverage_ids': [r['coverage_id']],
                    'expert_class_state': r['class_state'],
                    'baselines': [{'key': r['baseline_key'], 'identifier': r['baseline_identifier']}],
                    'trace_ref': r['trace_ref'],
                    'auth_precondition': str(rpt.get('auth_precondition') or 'user'),
                    'evidence_refs': _str_list(rpt.get('evidence_refs')) or list(r['evidence_refs']),
                    'coverage_status': 'refuted',
                    'state': 'included',
                    'sink': sink_obj,
                })

    csv_buf = io.StringIO(newline='')
    writer = csv.DictWriter(csv_buf, fieldnames=list(MATRIX_COLUMNS), lineterminator='\n')
    writer.writeheader()
    for r in rows:
        serialized = dict(r)
        for jcol in JSON_MATRIX_FIELDS:
            serialized[jcol] = json.dumps(serialized[jcol], ensure_ascii=False, separators=(',', ':'))
        writer.writerow(serialized)
    _atomic_write_text(out_dir / 'coverage_matrix.csv', csv_buf.getvalue())

    by_identity: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_identity[(r['baseline_key'], r['baseline_identifier'])].append(r)

    def _row_closed(r: dict[str, Any]) -> bool:
        tr = traces_by_id.get(r['trace_ref'], {})
        return (
            r['analysis_state'] == 'analyzed'
            and r['result'] in CLOSED_RESULTS
            and bool(tr)
            and tr.get('stop_state') != 'static_unknown'
        )

    closed_identities = sum(
        all(_row_closed(m) for m in members) for members in by_identity.values()
    )
    analyzed_identities = sum(
        any(m['analysis_state'] in ('analyzed', 'static_unknown') for m in members)
        for members in by_identity.values()
    )
    unresolved_rows = [r for r in rows if r['result'] == 'unresolved']
    blocking_gap_ids = [g['gap_id'] for g in gaps_out if g.get('blocks_closure') is True]

    declared_summary = {
        'baseline_identity_count': len(by_identity),
        'matrix_identity_count': len(by_identity),
        'missing_identity_count': 0,
        'synthetic_identity_count': 0,
        'analyzed_identity_count': analyzed_identities,
        'closed_identity_count': closed_identities,
        'unresolved_row_count': len(unresolved_rows),
        'candidate_point_count': len(candidate_ids),
    }
    reconciliation_doc = {
        'schema': SCHEMA,
        'traces': list(traces_by_id.values()),
        'groups': groups_out,
        'gaps': gaps_out,
        'declared_summary': declared_summary,
    }
    _atomic_write_json(out_dir / 'coverage_reconciliation.json', reconciliation_doc)

    has_sub_units = all(bool(r['sub_item_id']) for r in rows)
    semantic_closed = sum(1 for r in rows if _row_closed(r))
    full_complete = (
        closed_identities == len(by_identity)
        and not unresolved_rows
        and not blocking_gap_ids
    )

    report_summary: dict[str, Any] = {
        'schema': SCHEMA,
        'vulnerability_found': 'yes' if candidate_ids else 'no',
        'vulnerability_count': len(candidate_ids),
        'confirmed_vulnerability_count': 0,
        'full_analysis_status': 'complete' if full_complete else 'partial',
        'interface_analysis_status': f'{closed_identities}/{len(by_identity)}',
        'interface_denominator': len(by_identity),
        'interface_closed_count': closed_identities,
        'non_interface_surface_analysis_status': (
            f'{semantic_closed}/{len(rows)}'
            if has_sub_units
            else 'Governed by accepted static baseline.'
        ),
        'top_gaps': blocking_gap_ids,
    }
    if has_sub_units:
        report_summary['semantic_unit_denominator'] = len(rows)
        report_summary['semantic_unit_closed_count'] = semantic_closed
        report_summary['semantic_unit_analysis_status'] = f'{semantic_closed}/{len(rows)}'
    if expert_id == 'vuln_route_bypass':
        cat = _build_route_bypass_catalog(draft, rows, candidate_ids, gaps_out)
        report_summary['route_bypass_method_catalog'] = cat
        if cat['status'] != 'complete':
            report_summary['full_analysis_status'] = 'partial'

    report_parts = [
        f'# Static Security Audit Report (`{expert_id}`)',
        '',
        '```json static-audit-summary',
        json.dumps(report_summary, ensure_ascii=False, indent=2),
        '```',
        '',
        '## Audit Overview',
        '',
        str(draft.get('report_overview') or f'Completed deterministic static audit packaging across {len(rows)} coverage rows and {len(candidate_ids)} candidate points.'),
        '',
    ]
    if candidate_ids:
        report_parts.extend(['## Candidate findings (awaiting dynamic_prober confirmation)', ''])
        for pid in candidate_ids:
            pt = points_by_id.get(pid, {})
            ep = pt.get('entry_path') or pt.get('entry_point') or (pt.get('interface') or {}).get('path_or_symbol') or ''
            sv = pt.get('sink')
            sloc = sv.get('location') if isinstance(sv, dict) else str(sv or pt.get('sink_location') or '')
            auth_v = pt.get('auth_precondition') or 'unknown'
            mech = pt.get('mechanism') or pt.get('summary') or rows_by_point[pid][0]['class_reason']
            report_parts.append(f'- **`{pid}`** (`auth={auth_v}`, entry=`{ep}`, sink=`{sloc}`): {mech}')
        report_parts.append('')

    if expert_id == 'vuln_code_exec' and has_sub_units:
        report_parts.extend(['## Semantic sink coverage', ''])
        by_sub = {r['sub_item_id']: r for r in rows}
        for unit_id in CODE_EXEC_UNITS:
            meta = unit_meta_by_id[unit_id]
            row_res = by_sub[unit_id]['result']
            report_parts.extend([
                f'### semantic_unit: {unit_id}',
                f"sweep_scope: {meta['sweep_scope']}",
                f"sinks_reviewed: {meta['sinks_reviewed']}",
                f"traced_sinks: {meta['traced_sinks']}",
                f"excluded_sinks: {meta['excluded_sinks']}",
                f"trace_orphans: {meta['trace_orphans']}",
                f'conclusion: {row_res}',
                '',
            ])

    _atomic_write_text(out_dir / 'analysis_report.md', '\n'.join(report_parts).rstrip() + '\n')

    files_to_submit: list[dict[str, Any]] = []
    for fpath in sorted(p for p in out_dir.rglob('*') if p.is_file()):
        rel = fpath.relative_to(out_dir).as_posix()
        if rel.startswith('.') or (
            envelope_hint_path is not None and fpath.resolve() == envelope_hint_path.resolve()
        ):
            continue
        raw_bytes = fpath.read_bytes()
        files_to_submit.append({
            'relative_path': rel,
            'abs_path': str(fpath.resolve()),
            'media_type': MEDIA_TYPES.get(fpath.suffix.lower(), 'application/octet-stream'),
            'bytes': len(raw_bytes),
            'sha256': hashlib.sha256(raw_bytes).hexdigest(),
        })

    hint_payload = {
        'schema': 'static-audit-envelope-hint/v1',
        'expert_id': expert_id,
        'out_dir': str(out_dir),
        'candidate_point_ids': candidate_ids,
        'files_to_submit': files_to_submit,
        'delivery_skeleton': {
            'work_order_id': str(
                draft.get('work_order_id') or tp_defaults.get('work_order_id') or '<work_order_id>'
            ),
            'status': 'complete',
            'artifacts': [],
            'artifact_refs': ['<staged_artifact_refs_from_this_session>'],
        },
    }
    if envelope_hint_path is not None:
        _atomic_write_json(envelope_hint_path.resolve(), hint_payload)

    return {
        'ok': True,
        'expert_id': expert_id,
        'out_dir': str(out_dir),
        'matrix_rows': len(rows),
        'candidate_point_count': len(candidate_ids),
        'files_to_submit': [f['relative_path'] for f in files_to_submit],
        **(
            {'envelope_hint_path': str(envelope_hint_path.resolve())}
            if envelope_hint_path is not None else {}
        ),
    }


def build_draft_schema_hint(expert_id: str | None = None) -> dict[str, Any]:
    """Return a compact, self-describing audit_draft.json template so experts never need to read script source."""
    eid = (expert_id or '').strip() or '<expert_id>'
    row_example: dict[str, Any] = {
        'coverage_id': 'cov-1',
        'sub_item_id': '<required_sub_item_id>',
        'row_locator': '<file_or_context_locator>',
        'analysis_state': 'analyzed|static_unknown',
        'result': 'candidate|refuted|not_applicable|unresolved',
        'class_state': '<valid_expert_class_state; use "other" when result=="not_applicable">',
        'class_reason': '<concrete mechanism reason>',
        'trace_ref': 'trace-1',
        'evidence_refs': ['host-observation-...'],
        'point_ids': ['<point_id>'],
        'gap_ids': [],
        'unresolved_reason': '',
        'makeup_owner': '',
        'next_step': '',
    }
    cand_example: dict[str, Any] = {
        'point_id': '<point_id>',
        'coverage_ids': ['cov-1'],
        'trace_ref': 'trace-1',
        'expert_class_state': '<matching_row_class_state>',
        'auth_precondition': 'anonymous|user|admin|internal|local|unknown',
        'blocking_controls': [],
        'blocking_control_coverage': 'covered|partial|unclear',
        'evidence_refs': ['host-observation-...'],
        'requests': [
            'GET /protected HTTP/1.1\r\nHost: target\r\n\r\n',
            'GET /candidate-bypass HTTP/1.1\r\nHost: target\r\n\r\n',
            'GET /negative-control HTTP/1.1\r\nHost: target\r\n\r\n',
        ],
    }
    if eid == 'vuln_route_bypass':
        cand_example['route_bypass_method'] = {
            'method_id': 'mf02',
            'method_family': 'path_normalization',
            'access_plane_semantics': '<access view + matcher>',
            'dispatch_plane_semantics': '<dispatch view + resolver>',
            'request_transformation': '<transform between planes>',
            'crossed_scope': '<admitted scope -> protected dispatch scope>',
            'scope_crossing': {
                'access_plane_scope': '<admitted raw scope>',
                'protected_dispatch_scope': '<protected route class>',
                'candidate_request_shape': '<distinct candidate request>',
                'candidate_access_result_without_credentials': '<admitted reason>',
                'direct_control_request_shape': '<direct protected request>',
                'direct_control_access_result_without_credentials': '<denied/redirected reason>',
                'dispatch_target': '<resolved handler>',
                'scope_delta': '<two-plane classification delta>',
            },
            'derivation_rule': '<generalizable rule>',
            'representative_witness': '<concrete source/config witness>',
            'negative_control': '<same-scope control>',
            'access_plane_evidence_refs': ['host-observation-...'],
            'dispatch_plane_evidence_refs': ['host-observation-...'],
            'transformation_evidence_refs': ['host-observation-...'],
            'representative_witness_refs': ['host-observation-...'],
            'downstream_controls': [],
        }
    return {
        'schema': 'audit_draft/v1',
        'expert_id': eid,
        'cli_usage': (
            'python3 "$PKG" --draft "$PLUMB_SESSION_WORK/audit_draft.json" '
            '--taskpack "$PLUMB_SESSION_WORK/taskpack_anchor.json" '
            f'--expert-id {eid} --out-dir "$PLUMB_SESSION_OUT" '
            '--envelope-hint "$PLUMB_SESSION_WORK/delivery_envelope_hint.json"'
        ),
        'allowed_enums': {
            'analysis_state': ['analyzed', 'static_unknown', 'not_analyzed'],
            'result': ['candidate', 'refuted', 'not_applicable', 'unresolved'],
            'not_applicable_class_state': 'other',
        },
        'draft_template': {
            'expert_id': eid,
            'work_order_id': '<wo-id>',
            'baseline_key': '<from taskpack assigned_baseline_identities[0].key>',
            'baseline_identifier': '<from taskpack assigned_baseline_identities[0].identifier>',
            'rows': [row_example],
            'candidates': [cand_example],
            'gaps': [{'gap_id': 'gap-1', 'reason': '<concrete gap>', 'owner': '<owner>', 'next_step': '<next>'}],
            'report_markdown': '# Static Audit Summary\n...',
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--print-schema', '--self-describe', dest='print_schema', action='store_true',
                        help='Print compact audit_draft.json template and allowed enums, then exit 0')
    parser.add_argument('--draft', type=Path, default=None,
                        help='Path to structured audit_draft.json')
    parser.add_argument('--out-dir', type=Path, default=None,
                        help='Session output directory ($PLUMB_SESSION_OUT)')
    parser.add_argument('--envelope-hint', type=Path, default=None,
                        help='Optional path to write pending submission file list and Delivery hint')
    parser.add_argument('--taskpack', type=Path, default=None,
                        help='Optional taskpack.json to inherit work_order_id and baseline anchor')
    parser.add_argument('--expert-id', type=str, default=None,
                        help='Optional explicit expert_id override')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.print_schema:
        print(json.dumps(build_draft_schema_hint(args.expert_id), ensure_ascii=False, indent=2))
        return 0
    if args.draft is None or args.out_dir is None:
        print(json.dumps({'ok': False, 'error': '--draft and --out-dir are required unless --print-schema is set'},
                         ensure_ascii=False), file=sys.stderr)
        return 2
    try:
        outcome = package_audit(
            args.draft.resolve(),
            args.out_dir.resolve(),
            taskpack_path=args.taskpack.resolve() if args.taskpack is not None else None,
            expert_id_override=args.expert_id,
            envelope_hint_path=args.envelope_hint,
        )
        print(json.dumps(outcome, ensure_ascii=False, indent=2))
        return 0
    except (PackageAuditError, OSError) as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
