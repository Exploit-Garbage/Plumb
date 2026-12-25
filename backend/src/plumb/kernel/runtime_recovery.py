"""Explicit recovery can rearm a proven execution fault, never a rejected Delivery."""

from dataclasses import replace
import os

from plumb.executor.base import ExecutorError
from plumb.kernel import statuses
from plumb.kernel.runtime_failures import (
    MAX_TRANSPORT_ATTEMPTS, external_state_backfill_timeout, record_failure, rearm_retry,
    retry_state,
)
from plumb.kernel.store import Stored
from plumb.persistence.provider_cooldown import (
    COLLECTION as COOLDOWN_COLLECTION,
    clear_quota_circuit,
    quota_circuit_status,
)
from plumb.persistence.session_runtime import SessionRuntime
from plumb.contracts.provider_error import (
    provider_transport_failure,
    quota_exhausted_failure,
    rate_limit_failure,
)
from plumb.kernel.retry_receipts import recovery_blocker

DEDUP_AUTO_VERIFY_REASON = 'Deduplicated duplicate auto_verify work order on recovery'


def recover_startup_failures(store, evidence, task_id, now, *, explicit_resume: bool = False, ids=None):
    from plumb.kernel.work_replacement import (
        reconcile_settled_env_work,
        reconcile_settled_prober_micro_batches,
    )

    _reconcile_quota_circuits(store, task_id, now, explicit_resume=explicit_resume)
    reconcile_settled_prober_micro_batches(store, ids, task_id)
    reconcile_settled_env_work(store, ids, task_id)
    _deduplicate_auto_verify_work_orders(store, task_id)
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if work.status not in (statuses.BLOCKED, statuses.PENDING):
            continue
        state = retry_state(store, task_id, work)
        if state and not _retry_slot_available(state):
            continue
        if work.status == statuses.PENDING and (not state or state['retry_at'] is not None or state.get('resolved')):
            continue
        if any(row.get('attempt') == work.attempts
               for row in store.list_deliveries_for_work_order(work.work_order_id)):
            continue
        failure = _current_failure(store, evidence, work, now)
        if not failure or not _recoverable_failure(store, failure, work, now=now, explicit_resume=explicit_resume):
            continue
        rearm_work_failure(store, stored, failure, now)
    lead = retry_state(store, task_id)
    if lead and not lead.get('resolved') and _retry_slot_available(lead):
        if quota_exhausted_failure(lead) and _quota_blocked(store, lead, now, explicit_resume=explicit_resume):
            return
        if (_recoverable_failure(store, lead, None, now=now, explicit_resume=explicit_resume)
                or _recoverable_lead_failure(lead, explicit_resume=explicit_resume)):
            rearm_retry(store, task_id, None, now)


def _reconcile_quota_circuits(store, task_id, now, *, explicit_resume: bool = False):
    """Clear expired quota circuits (or any active circuit on explicit operator resume)."""
    if not hasattr(store, '_repo'):
        return
    for provider_id, body, _rev in store._repo.list_collection(COOLDOWN_COLLECTION):
        if not isinstance(body, dict):
            continue
        until = body.get('quota_exhausted_until')
        if not isinstance(until, (int, float)) or until <= 0:
            continue
        if explicit_resume or until <= now:
            clear_quota_circuit(store, provider_id)


def _auto_verify_group_key(work) -> tuple | None:
    if (getattr(work, 'expert_id', '') != 'dynamic_prober'
            or getattr(work, 'exit_review_for', '')
            or not str(getattr(work, 'research_stage', '') or '').endswith(':auto_verify')):
        return None
    bindings = getattr(work, 'port_bindings', None) or {}
    if not isinstance(bindings, dict):
        return None
    raw_keys = bindings.get('unverified_vuln_keys')
    if isinstance(raw_keys, (list, tuple)) and raw_keys:
        norm_keys = tuple(sorted(dict.fromkeys(str(k).strip() for k in raw_keys if str(k).strip())))
        if norm_keys:
            return ('keys', norm_keys)
    digest = str(bindings.get('batch_keys_digest') or '').strip()
    if not digest:
        indep = str(bindings.get('independent_reason') or '')
        if indep.startswith('auto_delta_batch:'):
            digest = indep.split(':', 1)[1].strip()
    if digest:
        return ('digest', digest)
    return None


def _deduplicate_auto_verify_work_orders(store, task_id):
    """Keep one canonical BLOCKED ``:auto_verify`` WO per batch key/digest; cancel redundant clones."""
    from plumb.kernel.work_replacement import replacements

    superseded = replacements(store, task_id)
    groups: dict[tuple, list] = {}
    active_keys: set[tuple] = set()
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if work.work_order_id in superseded:
            continue
        key = _auto_verify_group_key(work)
        if key is None:
            continue
        if work.status in (statuses.PENDING, statuses.RUNNING):
            active_keys.add(key)
        elif work.status == statuses.BLOCKED:
            groups.setdefault(key, []).append(stored)

    for key, blocked_rows in groups.items():
        if key in active_keys:
            duplicates = [row for row in blocked_rows if not row.record.attempts]
        else:
            duplicates = blocked_rows[1:]
        for dup in duplicates:
            cancelled = replace(
                dup.record,
                status=statuses.CANCELLED,
                waiting_for='',
                wait_reason=DEDUP_AUTO_VERIFY_REASON,
                wait_generation=None,
            )
            store.save_work_order(Stored(cancelled, dup.revision))


def _runtime_provider_id() -> str:
    return (os.environ.get('PLUMB_CODEX_PROVIDER') or '').strip() or 'default'


def _failure_provider_id(store, failure) -> str:
    pid = failure.get('provider_id')
    if pid:
        return str(pid)
    sid = failure.get('session_id')
    if sid and hasattr(store, 'load_session'):
        loaded = store.load_session(sid)
        if loaded is not None and getattr(loaded.record, 'provider_id', None):
            return str(loaded.record.provider_id)
    if hasattr(store, '_repo') and failure.get('task_id'):
        demand = store._repo.load('scheduling_demands', failure['task_id'])
        if demand and isinstance(demand[0], dict) and demand[0].get('provider_id'):
            return str(demand[0]['provider_id'])
    return _runtime_provider_id()


def _active_task_provider_id(store, task_id: str | None) -> str | None:
    if task_id and hasattr(store, '_repo'):
        demand = store._repo.load('scheduling_demands', task_id)
        if demand and isinstance(demand[0], dict) and demand[0].get('provider_id'):
            return str(demand[0]['provider_id'])
    env_pid = (os.environ.get('PLUMB_CODEX_PROVIDER') or '').strip()
    return env_pid or None


def _quota_blocked(store, failure, now, *, explicit_resume: bool = False) -> bool:
    if explicit_resume or now is None or not hasattr(store, '_repo'):
        return False
    active_pid = _active_task_provider_id(store, failure.get('task_id'))
    failure_pid = _failure_provider_id(store, failure)
    # If operator switched the task's active provider (via scheduling_demands or PLUMB_CODEX_PROVIDER), unblock immediately!
    if active_pid:
        effective_pid = active_pid if active_pid != failure_pid else failure_pid
        return quota_circuit_status(store, effective_pid, now) is not None
    runtime_pid = _runtime_provider_id()
    if quota_circuit_status(store, failure_pid, now) is not None:
        return True
    if runtime_pid != failure_pid and quota_circuit_status(store, runtime_pid, now) is not None:
        return True
    return False


def _retry_slot_available(state):
    """Whether this persisted failure chain can receive another explicit rearm."""
    return (not state.get('resolved')
            and state.get('active_session_id') is None
            and state.get('retry_at') is None)


def rearm_work_failure(store, stored, failure, now):
    """Reuse the original attempt after the caller has confirmed its recovery receipts."""
    work = stored.record
    rearm_retry(store, work.task_id, work, now, failure=failure)
    waiting = (
        'provider_retry'
        if (rate_limit_failure(failure) or provider_transport_failure(failure) or quota_exhausted_failure(failure))
        else 'startup_retry'
    )
    updated = replace(work, status=statuses.PENDING, waiting_for=waiting,
                      wait_reason=failure['reason'], wait_generation=None)
    store.save_work_order(Stored(updated, stored.revision))
    store.append_event(f"runtime-rearmed-{failure['session_id']}-{stored.revision}", {
        'kind': 'runtime_retry_rearmed', 'task_id': work.task_id, 'work_order_id': work.work_order_id,
        'session_id': failure['session_id'], 'attempt': work.attempts, 'simulation': True})


def _recoverable_failure(store, failure, work=None, *, now=None, explicit_resume: bool = False):
    chain = failure.get('recovery_sessions') or [failure['session_id']]
    if recovery_blocker(store, failure['task_id'], failure['work_order_id'], chain):
        return False
    if work is not None and _recoverable_material_index_gap(store, failure, work):
        return True
    if quota_exhausted_failure(failure):
        if _quota_blocked(store, failure, now, explicit_resume=explicit_resume):
            return False
        return failure.get('cleanup_confirmed') is True or failure.get('recovery_cleanup_confirmed') is True
    # Recovery already verified process/resource cleanup. A completed rate-limited turn
    # resumes its Agent and preserves completed tool receipts rather than replaying effects.
    if rate_limit_failure(failure):
        return failure.get('cleanup_confirmed') is True or failure.get('recovery_cleanup_confirmed') is True
    if failure.get('error_kind') == 'executor_config_invalid':
        if not explicit_resume:
            return False
        confirmed = failure.get('cleanup_confirmed') is True or failure.get('recovery_cleanup_confirmed') is True
        return confirmed and failure.get('turn_start_attempted') is False
    if provider_transport_failure(failure):
        return _recoverable_provider_transport(store, failure, work)
    return _recoverable_startup(failure)



def _recoverable_material_index_gap(store, failure, work):
    """Recover a no-turn kernel-context failure after the missing material is now published.

    Materials are prepared before an executor/model turn starts.  Once the previously missing
    runtime pointer is present and provenance-valid, replaying the same work attempt is safe and
    prevents an old presentation/input-blocker from dead-ending the end-to-end flow.
    """
    if failure.get('turn_start_attempted') not in (None, False):
        return False
    if 'Product materials index is incomplete' not in str(failure.get('reason', '')):
        return False
    from plumb.kernel.product_material_index import (
        product_material_index_provenance_problem, read_product_material_index,
        requires_runtime_environment, runtime_environment_problem,
    )
    if not requires_runtime_environment(work):
        return False
    task = store.load_task(work.task_id)
    if task is None:
        return False
    product_id = task.record.product_id
    try:
        document = read_product_material_index(store, product_id)
    except (OSError, ValueError):
        return False
    if document is None:
        return False
    if product_material_index_provenance_problem(document, store, product_id):
        return False
    return runtime_environment_problem(document) == ''

def _recoverable_provider_transport(store, failure, work=None):
    """Explicit resume may reopen a read-only reviewer after provider transport loss.

    Reviewer work does not mutate the target environment or shared materials.  Recovery still
    requires a current attempt, confirmed cleanup, no execution blocker, and an allowance.
    """
    cleanup = failure.get('cleanup_confirmed') is True or failure.get('recovery_cleanup_confirmed') is True
    if not cleanup:
        return False
    if work is None or not work.exit_review_for:
        return False
    if failure.get('attempt') != work.attempts:
        return False
    if not _review_transport_chain_is_current(store, failure, work):
        return False
    count = failure.get('transport_failures', 1)
    return 0 < count < failure.get('max_transport_attempts', MAX_TRANSPORT_ATTEMPTS)


def _review_transport_chain_is_current(store, failure, review):
    """Require the unchanged author submission and an idle, unique reviewer reservation."""
    if (failure.get('task_id') != review.task_id
            or failure.get('work_order_id') != review.work_order_id):
        return False
    cleanup = (failure.get('cleanup_confirmed') is True
               or failure.get('recovery_cleanup_confirmed') is True)
    if not cleanup:
        return False
    source_store = store.load_work_order(review.exit_review_for)
    if source_store is None:
        return False
    source = source_store.record
    if (source.task_id != review.task_id
            or source.attempts != review.exit_review_attempt
            or source.replacement_of != ''
            or source.status != statuses.WAITING
            or source.waiting_for != 'exit_gate_review'):
        return False
    author_delivery = next((row for row in store.list_deliveries_for_work_order(source.work_order_id)
                            if row['delivery_id'] == review.exit_review_delivery), None)
    if (author_delivery is None
            or author_delivery.get('disposition') != 'review_required'
            or author_delivery.get('source_delivery_id') is not None
            or author_delivery.get('attempt') != source.attempts):
        return False

    works = [row.record for row in store.list_work_orders(review.task_id)]
    if any(work.replacement_of in (source.work_order_id, review.work_order_id) for work in works):
        return False
    same_submission = [work for work in works
                       if (work.exit_review_for, work.exit_review_attempt, work.exit_review_delivery)
                       == (review.exit_review_for, review.exit_review_attempt,
                           review.exit_review_delivery)]
    if any(work.work_order_id != review.work_order_id for work in same_submission):
        return False
    work_ids = {source.work_order_id, review.work_order_id}
    sessions = [body for _, body, _ in store._repo.list_collection('sessions', task_id=review.task_id)
                if body.get('work_order_id') in work_ids]
    return not any(row.get('status') == statuses.SESSION_RUNNING for row in sessions)


def _recoverable_lead_failure(failure, *, explicit_resume: bool = False):
    """A failed Lead result is side-effect free and can be re-planned after takeover.

    Lead sessions cannot execute research tools. Once takeover has confirmed process/resource
    cleanup, a transport failure while collecting the plan result must not permanently block the
    whole product research loop. Deterministic configuration/startup errors are excluded from
    background auto-recovery, while an explicit operator ``/continue`` (``explicit_resume=True``)
    gets one probe attempt after the operator fixes the host configuration.
    """
    confirmed = (failure.get('cleanup_confirmed') is True
                 or failure.get('recovery_cleanup_confirmed') is True)
    if failure.get('work_order_id') is not None or failure.get('expert_id') != 'conductor' or not confirmed:
        return False
    if not explicit_resume:
        if failure.get('error_kind') == 'executor_config_invalid':
            return False
        if (failure.get('phase') in ('spawn', 'initialize', 'preparation', 'pre_start')
                and failure.get('turn_start_attempted') is False
                and failure.get('retryable_startup') is False):
            return False
    return True


def _recoverable_startup(failure):
    # Called only after recovery has verified every owned execution/resource has stopped.
    # A lost cleanup receipt can be repaired; an attempted model turn cannot be guessed safe.
    if failure['retryable_startup']:
        return True
    if failure.get('turn_start_attempted') is not False:
        return False
    cause = failure if failure.get('phase') == 'initialize' else failure.get('prior_error') or {}
    if cause.get('phase') == 'initialize' and cause.get('error_kind') == 'protocol_timeout':
        return True
    # Older stored failures predate the startup classification for this exact provider
    # initialization fault. Reclassify only after its recorded cleanup has been confirmed.
    confirmed = failure.get('cleanup_confirmed') is True or failure.get('recovery_cleanup_confirmed') is True
    return confirmed and external_state_backfill_timeout(failure, failure.get('reason', ''))


def _current_failure(store, evidence, work, now):
    state = retry_state(store, work.task_id, work)
    if state and state['attempt'] == work.attempts:
        # Older failure rows predate structured transport classification. Read-only historical
        # recovery must derive its semantics from persisted executor diagnostics, not from text.
        return _with_runtime_diagnostic(evidence, state)
    sessions = [row for _, row, _ in store._repo.list_collection('sessions')
                if row['work_order_id'] == work.work_order_id]
    if not sessions:
        return None
    # Session ids are minted monotonically. A previous attempt's timeout cannot resurrect a
    # later research failure, even if that later execution has no structured Delivery.
    latest = max(sessions, key=lambda row: int(row['session_id'].rsplit('-', 1)[-1]))
    session = store.load_session(latest['session_id']).record
    result = SessionRuntime(evidence, work.task_id, session.session_id).read('result')
    if not result or not result.get('cleanup_confirmed'):
        return None
    diagnostic = result.get('execution_error', {})
    limited = rate_limit_failure(diagnostic)
    if not limited and not _legacy_startup_failure(diagnostic):
        return None
    error = ExecutorError(diagnostic['message'], cleanup_confirmed=True,
                          diagnostics={**diagnostic, 'retryable_startup': not limited})
    return record_failure(store, session, error, now)


def _with_runtime_diagnostic(evidence, state):
    """Backfill structurally persisted provider errors for a pre-classification state."""
    if provider_transport_failure(state) or not hasattr(evidence, 'root') or not hasattr(evidence, 'exists'):
        return state
    try:
        runtime = SessionRuntime(evidence, state['task_id'], state['session_id'])
        diagnostics = ((runtime.read('result') or {}).get('execution_error') or {})
        provider_error = diagnostics.get('provider_error')
    except (OSError, ValueError, TypeError):
        return state
    if not provider_transport_failure({'provider_error': provider_error}):
        return state
    return {**state, 'provider_error': provider_error,
            'error_kind': 'provider_transport_failure',
            'phase': diagnostics.get('phase', state.get('phase')),
            'retryable_transport': True,
            'transport_failures': state.get('transport_failures', 1),
            'max_transport_attempts': state.get('max_transport_attempts', MAX_TRANSPORT_ATTEMPTS)}


def _legacy_startup_failure(diagnostic):
    return (diagnostic.get('phase') == 'initialize'
            and diagnostic.get('turn_start_attempted') is False
            and (diagnostic.get('retryable_startup') is True
                 or 'initialize did not acknowledge within protocol deadline'
                 in diagnostic.get('message', '')))
