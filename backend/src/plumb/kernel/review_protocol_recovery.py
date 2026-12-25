"""Bound independent-review protocol successors to the unchanged author submission."""

from dataclasses import replace

from plumb.kernel import statuses
from plumb.kernel.audit_acceptance import source_acceptance
from plumb.kernel.dialogue_admission import input_wait_reason
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.research_admission import research_wait_refusal
from plumb.kernel.retry_receipts import recovery_blocker
from plumb.kernel.store import Stored
from plumb.persistence.session_runtime import SessionRuntime
from plumb.persistence.supervision import interim_messages

MAX_PROTOCOL_SUCCESSORS = 2


def protocol_recovery_usage(store, review):
    """Queue reservations survive restarts and replacement names; operator action is separate."""
    operator_reviews = {
        event['review_work_order_id']
        for event in store.list_events(review.task_id, kinds=('expert_exit_review_correction_requested',))
        if event.get('kind') == 'expert_exit_review_correction_requested'
    }
    return sum(bool(work.replacement_of) and work.work_order_id not in operator_reviews
               for work in _same_submission_reviews(store, review))


def protocol_replacement_problem(store, review):
    if not review.exit_review_for:
        return ''
    if protocol_recovery_usage(store, review) >= MAX_PROTOCOL_SUCCESSORS:
        return ('Independent review protocol recovery has exhausted its two successor reservations '
                'for this original author submission. Changing work IDs or replacement_reason '
                'does not renew them; an explicit operator reassessment remains available.')
    return ''


def protocol_recovery_admission(store, evidence, work):
    if not work.exit_review_for:
        return ''
    operator_review = any(
        event.get('kind') == 'expert_exit_review_correction_requested'
        and event['review_work_order_id'] == work.work_order_id
        for event in store.list_events(work.task_id, kinds=('expert_exit_review_correction_requested',))
    )
    if not work.replacement_of and not operator_review:
        return ''
    from plumb.kernel.exit_review import _source_current

    source = store.load_work_order(work.exit_review_for).record
    if not _source_current(source, work) or not _original_current(store, source, work):
        return 'Independent review recovery no longer owns the current original author submission.'
    previous = [review for review in _same_submission_reviews(store, work)
                if review.work_order_id != work.work_order_id]
    if evidence is None or not _cleanup_confirmed(store, work, previous, evidence):
        return 'Independent review recovery is waiting for confirmed cleanup of its source and prior reviews.'
    return ''


def _same_submission_reviews(store, review):
    return [row.record for row in store.list_work_orders(review.task_id)
            if (row.record.exit_review_for, row.record.exit_review_attempt, row.record.exit_review_delivery)
            == (review.exit_review_for, review.exit_review_attempt, review.exit_review_delivery)]


def recover_interim_reviews(store, ids, task_id, evidence):
    """Recheck deferred review recovery on normal rounds, without resuming a blocked task."""
    if evidence is None or execution_block_reason(store, task_id) or input_wait_reason(store, task_id):
        return
    events = store.list_events(task_id, kinds=('expert_exit_review_settled',))
    failed = {event['review_work_order_id'] for event in events
              if event.get('kind') == 'expert_exit_review_settled'
              and event.get('failure_kind') == 'review_protocol'}
    for stored in store.list_work_orders(task_id):
        review = stored.record
        if review.work_order_id not in failed or review.status != statuses.BLOCKED:
            continue
        deliveries = store.list_deliveries_for_work_order(review.work_order_id)
        delivery = deliveries[-1] if deliveries else None
        if delivery is None:
            continue
        if _confirmed_interim(store, review, delivery):
            _recover_review(store, ids, review, delivery, events, evidence,
                'Authenticated interim report ended without a substantive review delivery.')
        elif _confirmed_malformed_final(store, review, delivery, evidence):
            _recover_review(store, ids, review, delivery, events, evidence,
                'Structured review reply could not be preserved as JSON fields and values; '
                'a new independent review must judge the unchanged author submission.')


def _confirmed_malformed_final(store, review, delivery, evidence):
    """Whether the reviewer submitted only an unrecoverable malformed JSON final.

    A syntax-only correction can reuse the original semantic content only when its
    scalar fields can be preserved.  When format recovery rejects that original as
    ``protocol_content_unrecoverable``, no structured audit verdict exists.  This is
    a bounded retry of the independent review, never retry or replacement of the
    immutable author delivery.
    """
    from plumb.kernel.format_recovery import format_state

    if (delivery.get('attempt') != review.attempts or delivery.get('disposition') != statuses.BLOCKED
            or delivery.get('format_invalid') is not True or delivery.get('protocol_rejected')
            or delivery.get('output') is not None or delivery.get('raw_output') is not None
            or delivery.get('interrupted') or delivery.get('paused') or delivery.get('stop_reason')):
        return False
    session = store.load_session(delivery['session_id'])
    if (session is None or session.record.work_order_id != review.work_order_id
            or session.record.status == statuses.SESSION_RUNNING):
        return False
    state = format_state(store, session.record)
    if (state is None or state.get('source_session_id') != session.record.session_id
            or state.get('last_invalid_session_id') != session.record.session_id
            or state.get('state') != 'content_rejected'
            or not any(row.get('code') == 'json_syntax' and row.get('path') == '$'
                       for row in state.get('diagnostics') or ())
            or not (state.get('reason') or '').startswith('protocol_content_unrecoverable:')):
        return False
    try:
        raw_final = evidence.read_bytes(review.task_id, session.record.session_id + '-final')
    except (OSError, ValueError, TypeError, KeyError):
        return False
    return bool(raw_final.strip())


def _confirmed_interim(store, review, delivery):
    diagnostic = delivery.get('finalization_diagnostics') or {}
    if (diagnostic.get('code') != 'interim_only' or diagnostic.get('acknowledged') is not True
            or delivery.get('attempt') != review.attempts
            or delivery.get('output') is not None or delivery.get('interrupted') or delivery.get('paused')
            or delivery.get('stop_reason')):
        return False
    session = store.load_session(delivery['session_id'])
    if (session is None or session.record.work_order_id != review.work_order_id
            or (session.record.thread_id, session.record.turn_id)
            != (diagnostic.get('thread_id'), diagnostic.get('turn_id'))):
        return False
    rows = interim_messages(store, review.task_id, session.record.session_id,
                            session.record.thread_id, session.record.turn_id)
    terminal = next((row for row in rows if row['item_id'] == diagnostic.get('terminal_item_id')), None)
    if (not terminal or terminal['delivery_status'] != 'acknowledged' or not terminal['report_id']
            or terminal not in diagnostic.get('interim_items', ())):
        return False
    report = store._repo.load('supervision_reports', terminal['report_id'])
    return bool(report and all(report[0].get(key) == value for key, value in {
        'task_id': review.task_id, 'session_id': session.record.session_id,
        'work_order_id': review.work_order_id, 'thread_id': session.record.thread_id,
        'turn_id': session.record.turn_id, 'item_id': terminal['item_id'],
        'request_id': terminal['request_id'], 'source': terminal['source']}.items()))


def _recover_review(store, ids, review, delivery, events, evidence, replacement_reason):
    from plumb.kernel.exit_review import _source_current
    from plumb.kernel.exit_review_recovery import _review_snapshot

    source = store.load_work_order(review.exit_review_for)
    if not _source_current(source.record, review):
        return
    reviews = _same_submission_reviews(store, review)
    if any(work.replacement_of == review.work_order_id for work in reviews):
        return
    settled = {event['review_work_order_id'] for event in events
               if event.get('kind') == 'expert_exit_review_settled'}
    if any(work.work_order_id not in settled for work in reviews):
        return
    if problem := protocol_replacement_problem(store, review):
        _block_recovery(store, ids, review, 'allowance_exhausted', problem)
        return
    if not _original_current(store, source.record, review) or not _cleanup_confirmed(store, review, reviews, evidence):
        return
    try:
        snapshot = _review_snapshot(store, review)
    except ValueError as error:
        _block_recovery(store, ids, review, 'profile_unavailable', str(error))
        return
    successor = replace(review, work_order_id=ids.mint('wo'), attempts=0,
        acceptance=source_acceptance(store, review), status=statuses.PENDING,
        waiting_for='', wait_reason='', wait_generation=None,
        replacement_of=review.work_order_id,
        replacement_reason=replacement_reason,
        profile_source_session_id=snapshot)
    if research_wait_refusal(store, successor):
        return
    store.create_work_order(successor)
    bind_review_successor(store, ids, successor, authority='kernel', failed_delivery=delivery['delivery_id'])


def _original_current(store, source, review):
    if any(row.record.replacement_of == source.work_order_id for row in store.list_work_orders(source.task_id)):
        return False
    original = next((row for row in store.list_deliveries_for_work_order(source.work_order_id)
                     if row['delivery_id'] == review.exit_review_delivery), None)
    return bool(original and original['disposition'] == 'review_required'
                and not original.get('source_delivery_id') and original['attempt'] == source.attempts)


def _block_recovery(store, ids, review, code, reason):
    events = store.list_events(
        review.task_id,
        kinds=('expert_exit_review_protocol_recovery_blocked',),
    )
    if any(event.get('kind') == 'expert_exit_review_protocol_recovery_blocked'
           and event['review_work_order_id'] == review.work_order_id and event['code'] == code
           and event['reason'] == reason for event in events):
        return
    source = store.load_work_order(review.exit_review_for)
    message = '独立审核协议恢复未排队：' + reason + ' 作者原交付尚无独立验收结论。'
    store.save_work_order(Stored(replace(source.record, wait_reason=message), source.revision))
    store.append_event(ids.mint('evt'), {'kind': 'expert_exit_review_protocol_recovery_blocked',
        'task_id': review.task_id, 'work_order_id': review.exit_review_for,
        'review_work_order_id': review.work_order_id, 'source_delivery_id': review.exit_review_delivery,
        'code': code, 'reason': reason, 'simulation': True})


def _cleanup_confirmed(store, review, reviews, evidence):
    work_ids = {work.work_order_id for work in reviews} | {review.exit_review_for}
    sessions = [body for _, body, _ in store._repo.list_collection('sessions', task_id=review.task_id)
                if body['work_order_id'] in work_ids]
    if any(row['status'] == statuses.SESSION_RUNNING for row in sessions):
        return False
    session_ids = {row['session_id'] for row in sessions}
    if any(not SessionRuntime(evidence, review.task_id, identifier).cleanup_receipt()['cleanup_confirmed']
           for identifier in session_ids):
        return False
    for collection in ('application_resources', 'lab_operations'):
        if any(row.get('session_id') in session_ids and not row.get('cleanup_confirmed')
               for _, row, _ in store._repo.list_collection(collection, task_id=review.task_id)):
            return False
    return not any(recovery_blocker(store, review.task_id, work_id, session_ids) for work_id in work_ids)


def bind_review_successor(store, ids, successor, *, authority='lead', failed_delivery=None):
    """The immutable successor row itself reserves one protocol correction opportunity."""
    if not successor.exit_review_for:
        return
    source = store.load_work_order(successor.exit_review_for)
    from plumb.kernel.exit_review import _source_current

    if _source_current(source.record, successor):
        store.save_work_order(Stored(replace(source.record, status=statuses.WAITING,
            waiting_for='exit_gate_review', wait_generation=None,
            wait_reason=f'等待独立审核 {successor.work_order_id}；前审协议失败保留，作者原交付尚无验收结论。'),
            source.revision))
    store.append_event(ids.mint('evt'), {'kind': 'expert_exit_review_protocol_recovery_requested',
        'task_id': successor.task_id, 'work_order_id': successor.exit_review_for,
        'attempt': successor.exit_review_attempt, 'source_delivery_id': successor.exit_review_delivery,
        'supersedes_review_work_order_id': successor.replacement_of,
        'review_work_order_id': successor.work_order_id, 'failed_delivery_id': failed_delivery,
        'authority': authority, 'reserved_successors': protocol_recovery_usage(store, successor),
        'max_successors': MAX_PROTOCOL_SUCCESSORS, 'simulation': True})
