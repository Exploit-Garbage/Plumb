"""Citable host process facts, separate from the research originals they describe."""

from plumb.kernel.goal_review import is_goal_review
from plumb.kernel.publication_status import publication_status
from plumb.kernel.report_closure import report_state, review_facts


def process_facts(store, task_id):
    report = report_state(store, task_id)
    works = [row.record for row in store.list_work_orders(task_id)
             if not is_goal_review(row.record)]
    work_ids = {work.work_order_id for work in works}
    sources = [_source(store, work) for work in works
               if not work.exit_review_for and work.status == 'completed'
               and (work.expert_id != 'report_writer'
                    or work.work_order_id == report.get('work_order_id'))]
    return {'schema': 'goal-process-facts/v1', 'simulation': True,
            'meaning': 'Recorded process and submitted claims only; not independent research proof. '
                       'A successful read records its selection, not complete semantic coverage. '
                       'Recorded cleanup covers registered resources only, not untracked remote applications.',
            'report': report, 'report_reviews': review_facts(store, task_id, report),
            'publication': publication_status(store, task_id),
            'sources': sources, 'unresolved_waits': _unresolved_waits(store, task_id, works),
            'reads': source_reads(store, task_id, work_ids),
            'cleanup': _cleanup(store, task_id, work_ids)}


def _unresolved_waits(store, task_id, works):
    """Transparently expose unresolved waiting/blocked branches for read-only Goal arbitration."""
    from plumb.kernel.runtime_prerequisites import pending_gap_requests
    from plumb.kernel.work_replacement import replacements

    replaced = replacements(store, task_id)
    gaps = pending_gap_requests(store, task_id)
    rows = []
    for work in works:
        if (work.exit_review_for or work.work_order_id in replaced
                or work.research_stage == 'host:limited_report'
                or work.status not in ('waiting', 'blocked')):
            continue
        gap_req = gaps.get(work.work_order_id) or {}
        rows.append({
            'work_order_id': work.work_order_id,
            'expert_id': work.expert_id,
            'status': work.status,
            'waiting_for': work.waiting_for,
            'wait_reason': work.wait_reason,
            'acceptance': list(work.acceptance),
            'gap_ids': [g.get('gap_id') for g in (gap_req.get('gaps') or ())
                        if isinstance(g, dict) and g.get('gap_id')],
        })
    return rows


def _source(store, work):
    deliveries = store.list_deliveries_for_work_order(work.work_order_id)
    accepted = next((row for row in reversed(deliveries) if row['disposition'] == 'accepted'), {})
    static = work.artifact_contract.get('static_audit', {})
    return {'work_order_id': work.work_order_id, 'expert_id': work.expert_id,
            'delivery_id': accepted.get('delivery_id'), 'source_delivery_id': accepted.get('source_delivery_id'),
            'acceptance': list(work.acceptance), 'checks': accepted.get('checks', []),
            'artifacts': accepted.get('artifacts', []),
            'coverage_contract': {key: static[key] for key in (
                'schema', 'coverage_policy', 'materials_binding', 'assigned_baseline_identities',
                'provenance_anchor_role', 'materials_baselines') if key in static}}


def source_reads(store, task_id, work_ids):
    rows = []
    for _, call, _ in store._repo.list_collection('host_tool_calls', task_id=task_id):
        if call.get('work_order_id') not in work_ids or call.get('status') != 'finished':
            continue
        if call.get('name') not in ('plumb_session_read', 'plumb_observations', 'plumb_lab_read'):
            continue
        result = call.get('result') or {}
        arguments = call.get('arguments') or {}
        rows.append({'work_order_id': call['work_order_id'], 'session_id': call.get('session_id'),
            'call_id': call.get('call_id'), 'tool': call['name'], 'status': result.get('status'),
            'receipt_ref': result.get('host_observation_id'),
            'selection': {key: arguments[key] for key in ('path', 'evidence_id', 'pointer', 'query', 'offset', 'limit')
                          if key in arguments},
            'projection': {key: result[key] for key in ('code', 'truncated', 'output_complete', 'next_offset',
                           'content_omitted', 'source_evidence_id', 'reused_from_call_id', 'previous_host_observation_id')
                           if key in result}})
    return rows


def _cleanup(store, task_id, work_ids):
    sessions = {row['session_id'] for _, row, _ in store._repo.list_collection('sessions', task_id=task_id)
                if row['work_order_id'] in work_ids}
    return {name: [{key: row.get(key) for key in ('session_id', 'status', 'cleanup_confirmed')}
                   for _, row, _ in store._repo.list_collection(name, task_id=task_id)
                   if row.get('session_id') in sessions]
            for name in ('lab_operations', 'application_resources')}
