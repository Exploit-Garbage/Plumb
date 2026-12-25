"""Immutable delivery and review records, without reconstructing past work status."""

from collections import defaultdict


_REVIEW_EVENTS = {'expert_exit_review_requested', 'expert_exit_review_settled',
                  'expert_exit_review_correction_requested', 'expert_exit_review_runtime_blocked'}
_DELIVERY_FIELDS = ('delivery_id', 'session_id', 'work_order_id', 'attempt', 'disposition', 'reason',
                    'output', 'raw_output', 'corrected_output', 'correction_provenance',
                    'acceptance_items', 'logical_delivery_id', 'delivery_round', 'format_revision',
                    'format_invalid', 'protocol_rejected', 'stop_reason', 'checks', 'artifacts',
                    'audit_complete', 'deferred', 'paused', 'interrupted', 'source_delivery_id',
                    'review_delivery_id', 'review_work_order_id', 'review_coverage')


def task_work_history(store, task_id, works, sessions, records, *, owners=None):
    owners = {row['session_id']: row.get('agent_id') for row in sessions} if owners is None else owners
    deliveries = {row['delivery_id']: _delivery(row, owners) for row in records}
    result = defaultdict(lambda: {'delivery_history': [], 'history_events': []})
    for row in sorted(deliveries.values(), key=lambda item: (item.get('attempt', 0), sequence(item['delivery_id']))):
        result[row['work_order_id']]['delivery_history'].append(row)
    events = store._repo.list_collection('events', task_id=task_id, kinds=_REVIEW_EVENTS)
    for identifier, event, _ in events:
        if event.get('kind') not in _REVIEW_EVENTS:
            continue
        review = works.get(event.get('review_work_order_id'))
        source = event.get('source_delivery_id') or (review.exit_review_delivery if review else '')
        record = {**event, 'record_id': identifier, 'source_delivery_id': source}
        reviewed = deliveries.get(event.get('review_delivery_id'))
        if reviewed:
            record['review_delivery'] = reviewed
        result[event['work_order_id']]['history_events'].append(record)
    return result


def _delivery(row, owners):
    return {**{key: row[key] for key in _DELIVERY_FIELDS if key in row},
            'agent_id': owners.get(row['session_id'])}


def sequence(identifier):
    prefix, _, suffix = identifier.rpartition('-')
    return prefix, int(suffix) if suffix.isdigit() else 0, identifier
