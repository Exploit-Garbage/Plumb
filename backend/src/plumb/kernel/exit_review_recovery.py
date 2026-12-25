"""Queue a fresh independent audit without rewriting the disputed verdict or author work."""

from dataclasses import replace

from plumb.kernel import statuses
from plumb.kernel.delivery_identity import submitted_output
from plumb.kernel.gates import REVIEW_REQUIRED
from plumb.kernel.store import Stored
from plumb.kernel.audit_acceptance import source_acceptance


def request_review_correction(store, ids, task_id, review_id, reason):
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Review correction requires the concrete reason for reassessment.')
    with store.transaction() as transaction:
        events = transaction.list_events(
            task_id,
            kinds=('expert_exit_review_correction_requested', 'expert_exit_review_settled'),
        )
        previous = next((row for row in events
                         if row.get('kind') == 'expert_exit_review_correction_requested'
                         and row['supersedes_review_work_order_id'] == review_id), None)
        if previous:
            return _receipt(transaction, previous, created=False)
        review, source, delivery = _correction_subject(transaction, task_id, review_id, events)
        _require_idle_source(transaction, source.record, events)
        snapshot = _review_snapshot(transaction, review)
        correction = replace(review, work_order_id=ids.mint('wo'), attempts=0,
                             acceptance=source_acceptance(transaction, review),
                             status=statuses.PENDING, waiting_for='', wait_reason='',
                             wait_generation=None, profile_source_session_id=snapshot,
                             replacement_of=review_id, replacement_reason=reason.strip())
        transaction.create_work_order(correction)
        message = '已请求独立纠正复核；原拒绝保留为历史，本次复核尚未作出结论。'
        updated = replace(source.record, status=statuses.WAITING, waiting_for='exit_gate_review',
                          wait_reason=message, wait_generation=None)
        transaction.save_work_order(Stored(updated, source.revision))
        event = {'kind': 'expert_exit_review_correction_requested', 'task_id': task_id,
                 'work_order_id': source.record.work_order_id, 'attempt': delivery['attempt'],
                 'source_delivery_id': delivery['delivery_id'],
                 'supersedes_review_work_order_id': review_id,
                 'review_work_order_id': correction.work_order_id,
                 'recovery_authority': 'operator', 'automatic_allowance_reset': False,
                 'reason': reason.strip(), 'simulation': True}
        transaction.append_event(ids.mint('evt'), event)
        transaction.append_decision(ids.mint('op'), {
            **event, 'by': 'operator', 'disposition': 'exit_review_correction_requested'})
        return _receipt(transaction, event, created=True)


def _correction_subject(store, task_id, review_id, events):
    task = store.load_task(task_id).record
    stopped = any(row.get('by') == 'operator' and row.get('disposition') == 'stopped'
                  for row in store.list_decisions(task_id))
    if stopped or task.status not in (statuses.RUNNING, statuses.BLOCKED, statuses.PAUSED):
        raise ValueError('Review correction requires a running, blocked or paused authorized task.')
    stored = store.load_work_order(review_id)
    if not stored or stored.record.task_id != task_id or not stored.record.exit_review_for:
        raise ValueError('Review correction must identify an independent exit review in this Task.')
    review = stored.record
    settled = next((row for row in events if row.get('kind') == 'expert_exit_review_settled'
                    and row['review_work_order_id'] == review_id), None)
    if not settled or settled['accepted']:
        raise ValueError('Only a settled unsuccessful review can be reassessed.')
    source = store.load_work_order(review.exit_review_for)
    if source.record.attempts != review.exit_review_attempt:
        raise ValueError('A review of an older author attempt cannot replace the current attempt.')
    delivery = next(row for row in store.list_deliveries_for_work_order(source.record.work_order_id)
                    if row['delivery_id'] == review.exit_review_delivery)
    if (delivery['disposition'] != REVIEW_REQUIRED or delivery.get('source_delivery_id')
            or delivery['attempt'] != source.record.attempts):
        raise ValueError('Correction requires the original mechanically accepted submission for this attempt.')
    session = store.load_session(delivery['session_id'])
    submitted_output(delivery, contract_version=session.record.delivery_contract_version if session else 1)
    return review, source, delivery


def _require_idle_source(store, source, events):
    if source.status not in (statuses.PENDING, statuses.BLOCKED, statuses.PAUSED, statuses.WAITING):
        raise ValueError('Author work must be idle and unaccepted before review correction.')
    works = [row.record for row in store.list_work_orders(source.task_id)]
    if any(work.replacement_of == source.work_order_id for work in works):
        raise ValueError('This author work already has a replacement; reassess that successor instead.')
    review_ids = {work.work_order_id for work in works if work.exit_review_for == source.work_order_id}
    settled = {row['review_work_order_id'] for row in events
               if row.get('kind') == 'expert_exit_review_settled'}
    if review_ids - settled:
        raise ValueError('An existing independent review must settle before correction is queued.')
    affected = review_ids | {source.work_order_id}
    if any(row.record.work_order_id in affected for row in store.list_inflight_sessions()):
        raise ValueError('Author and reviewer execution must finish cleanup before reassessment.')


def _review_snapshot(store, review):
    sessions = [body for _, body, _ in store._repo.list_collection('sessions',
                work_order_id=review.work_order_id) if not body.get('repair_of_session_id')]
    snapshot = (max(sessions, key=lambda row: int(row['session_id'].rsplit('-', 1)[-1]))['session_id']
                if sessions else review.profile_source_session_id)
    task = store.load_task(review.task_id).record
    directory = store.sessions_root / task.product_id / review.task_id / snapshot
    if not snapshot or not (directory / 'AGENTS.md').is_file():
        raise ValueError('The original reviewer expert snapshot is unavailable for reassessment.')
    return snapshot


def _receipt(store, event, *, created):
    review = store.load_work_order(event['review_work_order_id']).record
    return {'task_id': event['task_id'], 'work_order_id': event['work_order_id'],
            'source_delivery_id': event['source_delivery_id'],
            'supersedes_review_work_order_id': event['supersedes_review_work_order_id'],
            'review_work_order_id': review.work_order_id, 'review_status': review.status,
            'task_status': store.load_task(event['task_id']).record.status, 'created': created,
            'reason': event['reason'], 'simulation': True}
