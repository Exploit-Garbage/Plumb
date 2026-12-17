"""Publication diagnostics projected from existing source records and events."""

from plumb.kernel.product_findings import _accepted_deliveries


PUBLICATION_EVENTS = (
    'zero_day_exported', 'zero_day_retracted',
    'zero_day_export_failed', 'zero_day_export_blocked',
)
_AUTHORS = ('chain_analyst', 'poc_author', 'report_writer')
_SOURCE_EXPERTS = (*_AUTHORS, 'review_attack_validator', 'review_falsifier')
_PRODUCT_EVENTS = ('artifact_import', 'source_bound', 'product_research_registered', 'dag_task_registered')
NON_DEFECT_UNPUBLISHED_REASONS = frozenset({
    'not an unauthenticated RCE PoC',
    'not a stable 3-of-3 PoC artifact',
    'accepted chain is not unauthenticated',
    'accepted chain is not complete',
    'accepted chain references a withdrawn or refuted vulnerability',
    'accepted upstream packet is stale due to withdrawn vulnerability',
})
_REPORT_LAYER_REASON_TOKENS = (
    'final report',
    'report mapping',
    'report_path',
    'report.json',
    'final-report',
)


def is_blind_replay_pending_diagnostic(row) -> bool:
    if not isinstance(row, dict):
        return False
    code = str(row.get('code') or '').strip().lower()
    reason = str(row.get('reason') or '').strip()
    return (
        code in ('awaiting_review', 'pending_blind_replay')
        or reason == 'awaiting_review_attack_validator_blind_replay'
    )


def is_blocking_packaging_diagnostic(row) -> bool:
    """True when a diagnostic reflects a packaging/contract defect on an eligible unauth_rce PoC."""
    if not isinstance(row, dict):
        return False
    if is_blind_replay_pending_diagnostic(row):
        return False
    code = str(row.get('code') or '').strip().lower()
    if code == 'publication_sources_changed':
        return False
    reason = str(row.get('reason') or '').strip()
    if not reason or reason in NON_DEFECT_UNPUBLISHED_REASONS:
        return False
    low = reason.lower()
    if any(token in low for token in (
        'no_on_target',
        'withdrawn',
        'refuted',
        'retracted',
        'not_reproduced',
        'marked stale',
        'false_positive',
    )):
        return False
    return True


def blocking_packaging_diagnostics(rows) -> list[dict]:
    return [dict(row) for row in (rows or ()) if is_blocking_packaging_diagnostic(row)]


def blind_replay_pending_diagnostics(rows) -> list[dict]:
    return [dict(row) for row in (rows or ()) if is_blind_replay_pending_diagnostic(row)]


def is_report_layer_packaging_diagnostic(row) -> bool:
    if not is_blocking_packaging_diagnostic(row):
        return False
    low = str(row.get('reason') or '').lower()
    return any(token in low for token in _REPORT_LAYER_REASON_TOKENS)


def _source_deliveries(store, task_id):
    from plumb.kernel.zero_day_exporter import _AcceptedOrderViewStore

    view = _AcceptedOrderViewStore(store)
    sources = {expert: [entry.delivery['delivery_id'] for entry in
                        _accepted_deliveries(view, task_id, expert)] for expert in _AUTHORS}
    orders = [stored.record for stored in store.list_work_orders(task_id)]
    replaced = {order.replacement_of for order in orders if order.replacement_of}
    sources.update({'review_attack_validator': [], 'review_falsifier': []})
    for order in orders:
        if (order.expert_id not in ('review_attack_validator', 'review_falsifier')
                or order.work_order_id in replaced
                or order.status in ('cancelled', 'blocked', 'failed')):
            continue
        accepted = [row for row in store.list_deliveries_for_work_order(order.work_order_id)
                    if row['disposition'] == 'accepted' and row['attempt'] == order.attempts]
        if accepted:
            sources[order.expert_id].append(accepted[-1]['delivery_id'])
    return {expert: sorted(deliveries) for expert, deliveries in sources.items()}


def publication_source_basis(store, task_id):
    limited_wos = {
        stored.record.work_order_id for stored in store.list_work_orders(task_id)
        if getattr(stored.record, 'research_stage', '') == 'host:limited_report'
    }
    packets = [
        {'packet_id': record_id, 'delivery_id': body['delivery_id'], 'status': body['status']}
        for record_id, body, _revision in store._repo.list_collection('port_packets', task_id=task_id)
        if body['producer_expert_id'] in _SOURCE_EXPERTS
        and body['status'] != 'superseded'
        and body.get('work_order_id') not in limited_wos
    ]
    # Export annotations and heartbeat revisions are not new research evidence.
    verdicts = [
        {'vuln_key': record_id, 'delivery_id': body.get('last_delivery_id', ''),
         'withdrawn_by': body.get('withdrawn_by', ''),
         'negative_state': body['state'] if body['state'] in ('WITHDRAWN', 'REFUTED', 'NOT_REPRODUCED') else ''}
        for record_id, body, _revision in store._repo.list_collection('vuln_ledger', task_id=task_id)
    ]
    product_inputs = [record_id for record_id, _body, _revision in
                      store._repo.list_collection('events', task_id=task_id, kinds=_PRODUCT_EVENTS)]
    return {'deliveries': _source_deliveries(store, task_id),
            'packets': sorted(packets, key=lambda item: item['packet_id']),
            'verdicts': sorted(verdicts, key=lambda item: item['vuln_key']),
            'product_inputs': sorted(product_inputs)}


def has_publication_sources(basis):
    return all(basis['deliveries'][expert] for expert in _AUTHORS)


def latest_publication_result(events, basis):
    return next((event for event in reversed(events) if event.get('source_basis') == basis), None)


def publication_status(store, task_id, *, events=None, include_basis: bool = True):
    pub_events = list(events) if events is not None else store.list_events(task_id, kinds=PUBLICATION_EVENTS)
    if not pub_events and not include_basis:
        return {'status': 'not_evaluated',
                'reason': 'Current sources have not received a publication result.',
                'diagnostics': []}
    basis = publication_source_basis(store, task_id)
    event = latest_publication_result(pub_events, basis)
    if event is None:
        return {'status': 'outdated' if pub_events else 'not_evaluated',
                'reason': 'Current sources have not received a publication result.',
                **({'source_basis': basis} if include_basis else {}),
                'diagnostics': []}
    status = event.get('publication_status') or {
        'zero_day_exported': 'published', 'zero_day_retracted': 'blocked',
        'zero_day_export_failed': 'failed', 'zero_day_export_blocked': 'blocked',
    }[event['kind']]
    return {'status': status, 'reason': event.get('reason', ''),
            **({'source_basis': basis} if include_basis else {}),
            'diagnostics': event.get('diagnostics', []),
            'finding_count': event.get('finding_count'),
            'exported_count': event.get('publication_exported_count', event.get('exported_count'))}


def append_publication_event(store, ids, body):
    event_id = ids.mint('evt') if ids is not None else f'evt-{store.event_sequence() + 1}'
    store.append_event(event_id, body)


def record_publication_diagnostic(store, ids, task_id, basis, *, status, reason, diagnostics, work=None):
    body = {'kind': 'zero_day_export_failed' if status == 'failed' else 'zero_day_export_blocked',
            'task_id': task_id, 'work_order_id': work.work_order_id if work else '',
            'expert_id': work.expert_id if work else '', 'publication_status': status,
            'source_basis': basis, 'reason': reason, 'diagnostics': diagnostics, 'simulation': True}
    with store.transaction() as transaction:
        prior = latest_publication_result(transaction.list_events(task_id, kinds=PUBLICATION_EVENTS), basis)
        fields = ('publication_status', 'reason', 'diagnostics')
        if prior is not None and all(prior.get(key) == body[key] for key in fields):
            return
        append_publication_event(transaction, ids, body)


def export_diagnostics(result):
    diagnostics = []
    for field in ('unpublished_rows', 'skipped_findings', 'pending_blind_replay'):
        for row in result.get(field, ()):
            if row not in diagnostics:
                diagnostics.append(dict(row))
    return diagnostics
