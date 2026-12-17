"""Expose collected output only after its current expert work has passed acceptance."""


def expert_deliveries(store, task_id, *, expert_ids=()):
    latest = {} if expert_ids else store.latest_deliveries_for_task(task_id)
    rows = []
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if expert_ids and work.expert_id not in expert_ids:
            continue
        if expert_ids:
            history = store.list_deliveries_for_work_order(work.work_order_id)
            delivery = history[-1] if history else None
        else:
            delivery = latest.get(work.work_order_id)
        if delivery is None or work.exit_review_for:
            continue
        accepted = (work.status == 'completed' and delivery['disposition'] == 'accepted'
                    and delivery.get('attempt') == work.attempts)
        report_scope = None
        if work.expert_id == 'report_writer':
            if work.research_stage == 'host:limited_report':
                report_scope = 'limited_report'
            elif work.research_stage == 'host:closure_report':
                report_scope = 'closure_report'
            else:
                report_scope = 'research_report'
        rows.append({'work_order_id': work.work_order_id, 'expert_id': work.expert_id,
                     'delivery_id': delivery.get('delivery_id', ''),
                     'session_id': delivery['session_id'], 'attempt': delivery.get('attempt', 0),
                     'current_attempt': delivery.get('attempt') == work.attempts,
                     'disposition': delivery['disposition'], 'status': work.status,
                     'reason': delivery['reason'], 'accepted': accepted,
                     **({'report_scope': report_scope} if report_scope else {}),
                     'checks': delivery.get('checks', []),
                     'review_coverage': delivery.get('review_coverage', []),
                     'archived_artifact_count': len(delivery.get('artifacts', [])),
                     'artifacts': delivery.get('artifacts', []) if accepted else []})
    return rows


def published_artifact(store, task_id, evidence_id):
    for delivery in expert_deliveries(store, task_id):
        for artifact in delivery['artifacts']:
            if artifact['artifact_ref'] == evidence_id:
                return artifact['relative_path']
    return None
