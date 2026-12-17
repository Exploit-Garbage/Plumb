"""Compact Lead role and dossier projection (<15 KiB total prompt with all 68 experts)."""

import json
from pathlib import Path

from plumb.contracts.io_registry import EXPERT_IO_REGISTRY
from plumb.contracts.session_resources import knowledge_documents


def role_lines(report, roster, *, store=None, task_id=None):
    """Project compact Spine-First typed-port readiness without dumping 68 AGENTS.md files."""
    if store is not None and task_id is not None:
        from plumb.kernel.port_bus import build_planner_view

        view = build_planner_view(store, task_id, mount_report=report)
        roster_set = set(roster) if roster else None

        spine_next = [
            eid for eid in view.get('spine_next', ())
            if roster_set is None or eid in roster_set
        ]
        recommended_rce = [
            eid for eid in view.get('recommended_rce_specialists', ())
            if roster_set is None or eid in roster_set
        ]
        raw_enrichment = view.get('on_demand_enrichment') or {}
        on_demand_enrichment = {
            'policy': raw_enrichment.get('policy', 'gap_only'),
            'experts': [
                eid for eid in raw_enrichment.get('experts', ())
                if roster_set is None or eid in roster_set
            ],
        }
        raw_ready = view.get('ready_experts') or ()
        if isinstance(raw_ready, dict):
            ready_experts = [eid for eid in raw_ready if roster_set is None or eid in roster_set]
        else:
            ready_experts = [eid for eid in raw_ready if roster_set is None or eid in roster_set]
        waiting_by_need = {}
        degraded_experts = []
        waiting_experts = []
        for item in view.get('experts', ()):
            eid = item['id']
            if roster_set is not None and eid not in roster_set:
                continue
            if item.get('ok') or item.get('done'):
                continue
            if item.get('degraded'):
                degraded_experts.append({
                    'id': eid,
                    'reason': item.get('reason', 'degraded'),
                })
                continue
            if item.get('waiting'):
                waiting_experts.append({
                    'id': eid,
                    'waits': list(item.get('waits') or ()),
                })
                continue
            needs = []
            for req in item.get('need', ()):
                parts = req.split(':', 1)
                needs.append(parts[1] if len(parts) == 2 else req)
            need_key = '+'.join(dict.fromkeys(needs)) or 'unknown'
            waiting_by_need.setdefault(need_key, []).append(eid)

        ready_role_hints = {}
        if waiting_experts:
            for eid in ready_experts:
                contract = EXPERT_IO_REGISTRY.get(eid)
                if contract is not None and (contract.plane != 'research_dag' or eid in ('deployment_engineer', 'env_doctor')):
                    ready_role_hints[eid] = contract.summary[:60]

        compact_view = {
            'schema': view.get('schema', 'port_planner_view/v1'),
            'surface_cursor': view.get('surface_cursor', {}),
            'spine_next': spine_next,
            'recommended_rce_specialists': recommended_rce,
            'on_demand_enrichment': on_demand_enrichment,
            'completed_singleton_ports': view.get('completed_singleton_ports', {}),
            'completed_audits': view.get('completed_audits', {}),
            **({'publication': view['publication']} if view.get('publication') else {}),
            'coverage_gaps': view.get('coverage_gaps', []),
            'ready_ports': view.get('ready_ports', {}),
            'vuln_ledger': view.get('vuln_ledger', {}),
            'verified_vuln_board': view.get('verified_vuln_board', []),
            'verification_queue': view.get('verification_queue', []),
            'condition_blocked_board': view.get('condition_blocked_board', []),
            'stale_packets': view.get('stale_packets', []),
            'ready_experts': ready_experts,
            **({'ready_role_hints': ready_role_hints} if ready_role_hints else {}),
            **({'degraded_experts': degraded_experts} if degraded_experts else {}),
            **({'waiting_experts': waiting_experts} if waiting_experts else {}),
            'waiting_by_missing_ports': waiting_by_need,
        }
        line = 'port_planner_view: ' + json.dumps(compact_view, ensure_ascii=False, separators=(',', ':'))
        if len(line.encode('utf-8')) >= 12288:
            compact_view['verification_queue'] = compact_view['verification_queue'][:4]
            compact_view['verified_vuln_board'] = compact_view['verified_vuln_board'][:12]
            compact_view['condition_blocked_board'] = compact_view['condition_blocked_board'][:4]
            compact_view['coverage_gaps'] = compact_view['coverage_gaps'][:5]
            if 'waiting_experts' in compact_view:
                compact_view['waiting_experts'] = compact_view['waiting_experts'][:6]
            line = 'port_planner_view: ' + json.dumps(compact_view, ensure_ascii=False, separators=(',', ':'))
        if len(line.encode('utf-8')) >= 12288:
            compact_view['waiting_by_missing_ports'] = {
                k: v[:6] for k, v in list(compact_view['waiting_by_missing_ports'].items())[:8]
            }
            compact_view['verified_vuln_board'] = compact_view['verified_vuln_board'][:6]
            compact_view['condition_blocked_board'] = compact_view['condition_blocked_board'][:2]
            compact_view['coverage_gaps'] = compact_view['coverage_gaps'][:3]
            compact_view['verification_queue'] = []
            line = 'port_planner_view: ' + json.dumps(compact_view, ensure_ascii=False, separators=(',', ':'))
        return (line,)

    compact_roles = []
    for identifier in roster:
        contract = EXPERT_IO_REGISTRY.get(identifier)
        if contract is not None:
            compact_roles.append({
                'id': identifier,
                'tier': contract.tier,
                'summary': contract.summary[:80],
                'in': [s.port_type.value for s in contract.inputs if s.requirement == 'required'],
                'out': [o.port_type.value for o in contract.outputs],
            })
        else:
            compact_roles.append({'id': identifier})
    return (
        'expert_roles_compact: ' + json.dumps(compact_roles, ensure_ascii=False, separators=(',', ':')),
    )


def required_knowledge(directory, must_read):
    """Supply conductor's compact AGENTS.md dossier plus an index of mounted reference docs."""
    directory = Path(directory)
    agents_md = (directory / 'AGENTS.md').read_text(encoding='utf-8') if (directory / 'AGENTS.md').is_file() else ''
    docs_index = [row['doc_id'] for row in knowledge_documents(directory) if row['doc_id'] in set(must_read)]
    return (
        '\nConductor dossier (AGENTS.md):\n'
        + agents_md
        + '\nMounted reference doc_ids: '
        + json.dumps(docs_index, ensure_ascii=False)
        + '\n'
    )
