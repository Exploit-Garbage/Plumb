"""Explicit takeover fences dispatch and resumes only after owned execution has stopped."""

import json

from plumb.contracts.executor import SessionResult, UsageRecord
from plumb.kernel import statuses
from plumb.kernel.agents import attempt_failures, finish_agent
from plumb.kernel.clock import SystemClock
from plumb.kernel.execution import settle_session_usage
from plumb.kernel.store import Stored
from plumb.kernel.runtime_recovery import recover_startup_failures
from plumb.kernel.runtime_failures import confirm_recovery_cleanup
from plumb.kernel.work_replacement import replacements
from plumb.persistence.session_runtime import SessionRuntime
from plumb.persistence.source_runtime import RuntimeBusy
from plumb.service.scheduler import task_dispatch_lock


def recover_task(*, store, evidence, ids, task_id, resume=False, cleanup_callback=None,
                 metering=True, max_attempts=3, experiment_runner=None, clock=None, reconcile_callback=None):
    task = store.load_task(task_id)
    if task is None:
        raise ValueError('Task does not exist.')
    if resume and _operator_stopped(store, task_id):
        raise ValueError('An explicitly stopped task cannot reuse its remaining authorization.')
    sessions = [s.record for s in store.list_inflight_sessions() if s.record.task_id == task_id]
    _fence(store, ids, task_id)
    try:
        with task_dispatch_lock(store, task_id):
            cleanup = cleanup_callback(task_id) if cleanup_callback else {'cleanup_confirmed': True}
            now = (clock or SystemClock()).now()
            receipts = [_recover_session(store, evidence, s, cleanup, metering, max_attempts, now)
                        for s in sessions]
            return _finish(store, evidence, ids, task_id, resume, receipts, cleanup, max_attempts, now,
                           reconcile_callback=reconcile_callback)
    except RuntimeBusy as error:
        return _audit(store, evidence, ids, task_id, {
            'recovered': False, 'resumed': False, 'status': store.load_task(task_id).record.status,
            'reason': str(error), 'cleanup_confirmed': False,
        })


def _fence(store, ids, task_id):
    with store.transaction() as transaction:
        task = transaction.load_task(task_id)
        if task.record.status not in statuses.TERMINAL:
            state = (statuses.PAUSING if task.record.status in (statuses.PAUSING, statuses.PAUSED)
                     else statuses.CANCELLING)
            transaction.save_task(Stored(task.record.with_status(state), task.revision))
        transaction.append_decision(ids.mint('op'), {
            'by': 'operator', 'task_id': task_id, 'disposition': 'takeover_requested',
            'status_before': task.record.status,
            'reason': 'Fence original execution before checking resource ownership.',
        })


def _recover_session(store, evidence, session, cleanup, metering, max_attempts, now):
    runtime = SessionRuntime(evidence, session.task_id, session.session_id)
    try:
        with runtime.lock():
            current = store.load_session(session.session_id)
            if current.record.status != statuses.SESSION_RUNNING:
                return {'session_id': session.session_id, 'cleanup_confirmed': True, 'reason': 'Settled.'}
            expiry = current.record.lease_expires_at
            receipt = (cleanup if session.role == 'deployment' else
                       runtime.cleanup_receipt(legacy_expired=expiry is not None and expiry < now))
            if cleanup.get('lab') and not cleanup['cleanup_confirmed']:
                receipt = {**receipt, 'cleanup_confirmed': False, 'lab': cleanup['lab']}
            if receipt.get('cleanup_confirmed'):
                accounting = _settle(store, runtime, current, metering, max_attempts, now)
                receipt = {**receipt, 'accounting': accounting}
            return {'session_id': session.session_id, **receipt}
    except RuntimeBusy as error:
        return {'session_id': session.session_id, 'cleanup_confirmed': False, 'reason': str(error)}


def _settle(store, runtime, session, metering, max_attempts, now):
    result = runtime.read('result')
    lifecycle = runtime.lifecycle_receipt()
    unstarted = (result is None
                 and session.record.role != 'deployment'
                 and lifecycle.get('terminal_state') == 'not_started'
                 and lifecycle.get('process_started') is False
                 and lifecycle.get('cleanup_confirmed') is True)
    usage = _recovered_usage(result, unstarted, session.record.role)
    elapsed = result['elapsed_s'] if result else (0.0 if unstarted else None)
    with store.transaction() as transaction:
        current = transaction.load_session(session.record.session_id)
        if current.record.status != statuses.SESSION_RUNNING:
            return
        settled = SessionResult(current.record.task_id, None, usage, stop_reason='interrupted')
        charged, _reason = settle_session_usage(
            transaction, current.record.session_id, current.record.task_id,
            settled, elapsed, metering=metering, unstarted=unstarted,
        )
        _release_interrupted(transaction, current, max_attempts)
        confirm_recovery_cleanup(transaction, current.record)
        from plumb.kernel.format_recovery import rearm_format_after_cleanup

        rearm_format_after_cleanup(transaction, current.record, cleanup_confirmed=True,
                                   evidence=runtime.evidence)
        transaction.append_decision(f'recovered-{current.record.session_id}', {
            'by': 'kernel', 'task_id': current.record.task_id, 'session_id': current.record.session_id,
            'disposition': 'interrupted', 'unobserved_wall_clock_s': None if result is None else 0,
            'reason': 'Cleanup confirmed; result was not accepted; prior charges are preserved.',
        })
    return {'new_charge': charged, 'unstarted': unstarted,
            'actual_elapsed_s': result['elapsed_s'] if result else (0.0 if unstarted else None),
            'wall_debit_s': elapsed,
            'policy': ('Unobserved runtime remains unknown; observed usage is preserved.'
                       if elapsed is None else
                       'Only confirmed elapsed execution is counted.')}


def _release_interrupted(store, session, max_attempts):
    record = session.record
    store.save_session(Stored(record.with_status(statuses.SESSION_BLOCKED).released(), session.revision))
    paused = store.load_task(record.task_id).record.status == statuses.PAUSING
    work = store.load_work_order(record.work_order_id)
    if work is not None:
        store.append_event(f'pause-{record.session_id}', {
            'task_id': record.task_id, 'kind': 'session_paused' if paused else 'session_interrupted',
            'session_id': record.session_id,
            'work_order_id': record.work_order_id, 'attempt': work.record.attempts,
        })
    if work is not None:
        state = statuses.PENDING if attempt_failures(store, work.record) < max_attempts else statuses.BLOCKED
        store.save_work_order(Stored(work.record.with_status(statuses.PAUSED if paused else state), work.revision))
    finish_agent(store, record.session_id)


def _recovered_usage(result, unstarted, role):
    if result:
        return UsageRecord.from_dict(result['usage'])
    if unstarted or role in ('analysis', 'deployment'):
        return UsageRecord(input_tokens=0, cached_input_tokens=0, output_tokens=0,
                            cost_usd=0.0, complete=True)
    return UsageRecord()


def _finish(store, evidence, ids, task_id, resume, receipts, cleanup, max_attempts, now, *,
            reconcile_callback=None):
    with store.transaction() as transaction:
        held = any(s.record.task_id == task_id for s in transaction.list_inflight_sessions())
        resources = transaction._repo.list_collection('application_resources', task_id=task_id)
        held = held or any(row['task_id'] == task_id and not row.get('cleanup_confirmed', False)
                           for _id, row, _rev in resources)
        lab = transaction._repo.list_collection('lab_operations', task_id=task_id, cleanup_confirmed=False)
        held = held or any(row['task_id'] == task_id and not row['cleanup_confirmed'] for _, row, _ in lab)
        confirmed = not held and cleanup.get('cleanup_confirmed', False)
        task = transaction.load_task(task_id)
        state = _recovered_state(transaction, task_id, resume, confirmed)
        transaction.save_task(Stored(task.record.with_status(state), task.revision))
        if confirmed:
            _close_invocations(transaction, task_id)
            _confirm_released_failure_cleanups(transaction, task_id)
        if state == statuses.RUNNING:
            if reconcile_callback is not None:
                reconcile_callback(transaction, task_id)
            _requeue_cancelled(transaction, task_id, max_attempts)
            recover_startup_failures(
                transaction, evidence, task_id, now, explicit_resume=bool(resume), ids=ids,
            )
            from plumb.workflow.conductor.plan_correction import release_running_correction

            release_running_correction(transaction, task_id, only_dead_session=True)
            transaction.append_decision(ids.mint('op'), {
                'by': 'operator', 'task_id': task_id, 'disposition': 'approved',
                'reason': 'Explicit resume after confirmed cleanup; observed usage is preserved.',
            })
        if confirmed:
            from plumb.service.environment_hold_settlement import reconcile_holds

            reconcile_holds(transaction, ids, task_id)
    if confirmed:
        from plumb.persistence.agent_runtime_gc import prune_task_runtimes_on_settle

        prune_task_runtimes_on_settle(store, evidence, task_id)
    return _audit(store, evidence, ids, task_id, {
        'recovered': confirmed, 'resumed': state == statuses.RUNNING, 'status': state,
        'cleanup_confirmed': confirmed, 'attempts': receipts, 'resources': cleanup,
    })


def _requeue_cancelled(store, task_id, max_attempts):
    # A live worker can observe the takeover fence and settle before recovery gets its lock.
    # Its cancelled order still represents interrupted work; explicit stop was excluded above.
    from plumb.kernel.runtime_recovery import DEDUP_AUTO_VERIFY_REASON

    superseded = replacements(store, task_id)
    for work in store.list_work_orders(task_id):
        if work.record.status not in (statuses.CANCELLED, statuses.PAUSED):
            continue
        # A replacement or deduplication cancellation is a finished routing decision, not interrupted execution.
        if work.record.work_order_id in superseded or work.record.wait_reason == DEDUP_AUTO_VERIFY_REASON:
            continue
        state = (statuses.PENDING if attempt_failures(store, work.record) < max_attempts
                 else statuses.BLOCKED)
        if work.record.waiting_for and work.record.waiting_for not in ('startup_retry', 'provider_retry'):
            state = statuses.WAITING
        store.save_work_order(Stored(work.record.with_status(state), work.revision))


def _recovered_state(store, task_id, resume, confirmed):
    current = store.load_task(task_id).record.status
    if current in (statuses.COMPLETED, statuses.BUDGET_EXHAUSTED):
        return current
    if current == statuses.CANCELLED and not _takeover_interrupted(store, task_id):
        return current
    if not confirmed:
        return statuses.PAUSING if current in (statuses.PAUSING, statuses.PAUSED) else statuses.CANCELLING
    if _operator_stopped(store, task_id):
        return statuses.CANCELLED
    if current in (statuses.PAUSING, statuses.PAUSED) and not resume:
        return statuses.PAUSED
    return statuses.RUNNING if resume else statuses.BLOCKED


def _takeover_interrupted(store, task_id):
    # A takeover fence can settle as cancelled before its next explicit cleanup/resume call.
    # A request made only after cancellation cannot itself grant permission to resume it.
    for decision in reversed(store.list_decisions(task_id)):
        if decision.get('by') != 'operator':
            continue
        action = decision.get('disposition')
        if action in ('approved', 'rejected', 'stopped'):
            return False
        if action != 'takeover_requested':
            continue
        prior = decision.get('status_before')
        if prior != statuses.CANCELLED:
            return prior in (statuses.RUNNING, statuses.CANCELLING)
    return False


def _confirm_released_failure_cleanups(store, task_id):
    """Once full task cleanup is confirmed, mark already-released failed sessions so
    continue_failed_work and replacement_of are no longer blocked by stale cleanup state."""
    from plumb.kernel.records import Session

    for _identifier, body, _revision in store._repo.list_collection('sessions', task_id=task_id):
        if body.get('status') == statuses.SESSION_BLOCKED:
            confirm_recovery_cleanup(store, Session.from_dict(body))


def _close_invocations(store, task_id):
    for identifier, body, revision in store._repo.list_collection('dispatch_requests', task_id=task_id):
        if body['task_id'] == task_id and body['status'] in ('queued', 'running', 'cancelling', 'pausing'):
            store._repo.save('dispatch_requests', identifier, {**body, 'status': 'interrupted'}, revision)


def _operator_stopped(store, task_id):
    return any(d.get('by') == 'operator' and d.get('disposition') == 'stopped'
               for d in store.list_decisions(task_id))


def _audit(store, evidence, ids, task_id, body):
    identifier = ids.mint('recovery')
    result = {**body, 'task_id': task_id, 'simulation': True, 'evidence_id': identifier,
              'recorded_at': SystemClock().now()}
    evidence.put(task_id, identifier, json.dumps(result, ensure_ascii=False).encode(), kind='recovery')
    store.append_event(ids.mint('evt'), {'task_id': task_id, 'kind': 'recovery', **result})
    return result

