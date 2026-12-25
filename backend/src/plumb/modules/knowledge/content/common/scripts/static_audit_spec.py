"""Single Source of Truth (SSOT) for the 20-expert ``vuln-static-audit/v1`` state & matrix spec.

Shared by ``package_static_audit.py`` and validated against all 20
``experts/vuln_*/scripts/static_audit_check.py`` standalone AST literals so zero drift can occur.
"""

from __future__ import annotations

import ast
from pathlib import Path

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
_STD_ACTIVE: tuple[str, ...] = ('candidate', 'refuted', 'unresolved')
_STD_OTHER: tuple[str, ...] = ('candidate', 'not_applicable', 'refuted', 'unresolved')

EXPERT_STATE_RESULTS: dict[str, dict[str, tuple[str, ...]]] = {
    'vuln_admin_surface': {
        'admin_console': _STD_ACTIVE, 'debug_endpoint': _STD_ACTIVE,
        'management_api': _STD_ACTIVE, 'configuration_reload': _STD_ACTIVE,
        'heapdump_stacktrace': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_authz_horizontal': {
        'same_role_cross_object': _STD_ACTIVE,
        'platform_shared_resource': ('not_applicable', 'refuted', 'unresolved'),
        'no_object_boundary': ('not_applicable', 'refuted'),
        'derived_owner': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_authz_vertical': {
        'role_escalation': _STD_ACTIVE, 'privileged_api': _STD_ACTIVE,
        'admin_boundary': _STD_ACTIVE, 'tenant_boundary': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_business_logic': {
        'replay': _STD_ACTIVE, 'race': _STD_ACTIVE, 'state_transition': _STD_ACTIVE,
        'business_rule_bypass': _STD_ACTIVE, 'financial_flow': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_code_exec': {
        'script_eval': _STD_ACTIVE, 'command_construct': _STD_ACTIVE,
        'template_injection': _STD_ACTIVE, 'expression_eval': _STD_ACTIVE,
        'native_exec': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_crypto_misuse': {
        'weak_algorithm': _STD_ACTIVE, 'insecure_random': _STD_ACTIVE,
        'tls_validation': _STD_ACTIVE, 'signature_validation': _STD_ACTIVE,
        'key_management': _STD_ACTIVE, 'oracle': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_deserialization': {
        'java': _STD_ACTIVE, 'dotnet': _STD_ACTIVE, 'php': _STD_ACTIVE,
        'python': _STD_ACTIVE, 'ruby': _STD_ACTIVE, 'yaml_json': _STD_ACTIVE,
        'binary': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_file_access': {
        'path_traversal': _STD_ACTIVE, 'absolute_path': _STD_ACTIVE,
        'archive_entry': _STD_ACTIVE, 'symlink': _STD_ACTIVE,
        'file_upload': _STD_ACTIVE, 'arbitrary_write': _STD_ACTIVE,
        'arbitrary_read': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_http_protocol': {
        'request_smuggling': _STD_ACTIVE, 'desync': _STD_ACTIVE,
        'host_header': _STD_ACTIVE, 'cache_poisoning': _STD_ACTIVE,
        'uri_confusion': _STD_ACTIVE, 'websocket_upgrade': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_mem_primitive': {
        'stack_overflow': _STD_ACTIVE, 'heap_overflow': _STD_ACTIVE,
        'oob_read': _STD_ACTIVE, 'oob_write': _STD_ACTIVE,
        'format_string': _STD_ACTIVE, 'use_after_free': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_object_injection': {
        'mass_assignment': _STD_ACTIVE, 'prototype_pollution': _STD_ACTIVE,
        'parameter_binding': _STD_ACTIVE, 'graph_injection': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_protocol_auth': {
        'default_credential': _STD_ACTIVE, 'anonymous_protocol': _STD_ACTIVE,
        'weak_handshake': _STD_ACTIVE, 'token_validation': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_rop_chain': {
        'nx': _STD_ACTIVE, 'aslr': _STD_ACTIVE, 'canary': _STD_ACTIVE,
        'relro': _STD_ACTIVE, 'control_flow': _STD_ACTIVE, 'seccomp': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_route_bypass': {
        'routing_mismatch': _STD_ACTIVE, 'path_normalization': _STD_ACTIVE,
        'method_dispatch': _STD_ACTIVE, 'middleware_scope': _STD_ACTIVE,
        'catch_all': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_sandbox_app': {
        'template_sandbox': _STD_ACTIVE, 'script_sandbox': _STD_ACTIVE,
        'expression_sandbox': _STD_ACTIVE, 'plugin_sandbox': _STD_ACTIVE,
        'dsl_boundary': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_sandbox_runtime': {
        'jvm_boundary': _STD_ACTIVE, 'container_boundary': _STD_ACTIVE,
        'seccomp': _STD_ACTIVE, 'apparmor': _STD_ACTIVE,
        'vm_boundary': _STD_ACTIVE, 'wasm_boundary': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_server_injection': {
        'ldap': _STD_ACTIVE, 'xpath': _STD_ACTIVE, 'template_el': _STD_ACTIVE,
        'jndi': _STD_ACTIVE, 'crlf': _STD_ACTIVE, 'mail_header': _STD_ACTIVE,
        'log_injection': _STD_ACTIVE, 'config_injection': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_sqli': {
        'sql_string': _STD_ACTIVE, 'dynamic_order': _STD_ACTIVE,
        'orm_raw': _STD_ACTIVE, 'where_injection': _STD_ACTIVE,
        'second_order': _STD_ACTIVE, 'other': _STD_OTHER,
    },
    'vuln_ssrf': {
        'url_fetch': _STD_ACTIVE, 'dns_rebinding': _STD_ACTIVE,
        'redirect_follow': _STD_ACTIVE, 'scheme_file': _STD_ACTIVE,
        'internal_service': _STD_ACTIVE, 'metadata_endpoint': _STD_ACTIVE,
        'other': _STD_OTHER,
    },
    'vuln_xxe_xml': {
        'external_entity': _STD_ACTIVE, 'dtd_processing': _STD_ACTIVE,
        'xinclude': _STD_ACTIVE, 'xml_bomb': _STD_ACTIVE,
        'xpath_injection': _STD_ACTIVE, 'other': _STD_OTHER,
    },
}


def _extract_top_level_literal(tree: ast.Module, name: str):
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    return ast.literal_eval(node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            if isinstance(node.target, ast.Name) and node.target.id == name:
                return ast.literal_eval(node.value)
    return None


def validate_state_results_isomorphism(
    kb_root: str | Path | None = None,
    *,
    content_root: str | Path | None = None,
) -> list[str]:
    """Verify 100% bidirectional AST isomorphism across ``static_audit_spec.py``,
    standalone ``common/scripts/package_static_audit.py``, and all 20 ``static_audit_check.py`` scripts."""
    chosen_root = kb_root if kb_root is not None else content_root
    root = Path(chosen_root) if chosen_root is not None else Path(__file__).resolve().parents[2]
    problems: list[str] = []

    packager_path = root / 'common' / 'scripts' / 'package_static_audit.py'
    if not packager_path.is_file():
        problems.append(f'Missing standalone packager script: {packager_path}')
    else:
        pkg_tree = ast.parse(packager_path.read_text(encoding='utf-8'), filename=str(packager_path))
        for node in ast.walk(pkg_tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module == 'static_audit_spec' or node.module.startswith('plumb'):
                    problems.append(
                        f'package_static_audit.py:{node.lineno} imports non-standalone module {node.module!r}'
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == 'static_audit_spec' or alias.name.startswith('plumb'):
                        problems.append(
                            f'package_static_audit.py:{node.lineno} imports non-standalone module {alias.name!r}'
                        )
        try:
            raw_pkg_map = _extract_top_level_literal(pkg_tree, 'EXPERT_STATE_RESULTS')
        except (ValueError, SyntaxError) as exc:
            raw_pkg_map = None
            problems.append(f'package_static_audit.py: EXPERT_STATE_RESULTS is not a pure AST literal: {exc}')
        if raw_pkg_map is None:
            if not any('EXPERT_STATE_RESULTS' in p for p in problems):
                problems.append('package_static_audit.py: missing literal EXPERT_STATE_RESULTS assignment')
        elif not isinstance(raw_pkg_map, dict):
            problems.append('package_static_audit.py: EXPERT_STATE_RESULTS must be a dict literal')
        else:
            normalized_pkg = {
                str(eid): {str(k): tuple(v) for k, v in state_map.items()}
                for eid, state_map in raw_pkg_map.items()
                if isinstance(state_map, dict)
            }
            missing_in_pkg = sorted(set(EXPERT_STATE_RESULTS) - set(normalized_pkg))
            extra_in_pkg = sorted(set(normalized_pkg) - set(EXPERT_STATE_RESULTS))
            if missing_in_pkg:
                problems.append(
                    f'package_static_audit.py: missing experts from EXPERT_STATE_RESULTS: {missing_in_pkg}'
                )
            if extra_in_pkg:
                problems.append(
                    f'package_static_audit.py: unexpected experts in EXPERT_STATE_RESULTS: {extra_in_pkg}'
                )
            for eid, expected_map in sorted(EXPERT_STATE_RESULTS.items()):
                if eid in normalized_pkg and normalized_pkg[eid] != expected_map:
                    problems.append(f'package_static_audit.py:{eid}: EXPERT_STATE_RESULTS mismatch vs SSOT')

    checker_paths = sorted((root / 'experts').glob('vuln_*/scripts/static_audit_check.py'))
    if len(checker_paths) != len(EXPERT_STATE_RESULTS):
        problems.append(f'Expected {len(EXPERT_STATE_RESULTS)} static_audit_check.py files, found {len(checker_paths)}')
    seen_experts: set[str] = set()
    for cpath in checker_paths:
        eid = cpath.parent.parent.name
        seen_experts.add(eid)
        if eid not in EXPERT_STATE_RESULTS:
            problems.append(f'{eid}: missing from static_audit_spec.EXPERT_STATE_RESULTS')
            continue
        tree = ast.parse(cpath.read_text(encoding='utf-8'), filename=str(cpath))
        try:
            checker_map = _extract_top_level_literal(tree, 'STATE_RESULTS')
        except (ValueError, SyntaxError) as exc:
            problems.append(f'{eid}: STATE_RESULTS is not a pure AST literal: {exc}')
            continue
        if checker_map is None:
            problems.append(f'{eid}: missing literal STATE_RESULTS assignment')
            continue
        normalized = {k: tuple(v) for k, v in checker_map.items()}
        if normalized != EXPERT_STATE_RESULTS[eid]:
            problems.append(f'{eid}: STATE_RESULTS mismatch vs SSOT')
    missing = set(EXPERT_STATE_RESULTS) - seen_experts
    if missing:
        problems.append(f'Missing checker scripts for experts: {sorted(missing)}')
    return problems
