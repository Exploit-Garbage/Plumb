"""A final impact decision covers only the inputs frozen for its research Lead."""

from plumb.kernel.effective_tags import runtime_environment_sensitive
from plumb.kernel.impact_basis import (
    DECISION,
    IMPACT_CANDIDATE_STATUSES,
    TURN,
    _ADMISSION_SCOPE,
    _action_refusal,
    _list_events,
    _research_supervision_inputs,
    action_guard,
    action_refusal,
    admission_read_scope,
    approved,
    contract_matches_frozen,
    current_inputs,
    hard_wait,
    hard_wait_strict,
    impact_allows,
    impact_basis_for,
    impact_inputs_for,
    is_kernel_auto_work,
    pending_inputs,
    record_claim_basis,
    turn_for,
    validity_basis,
    work_basis,
)
from plumb.kernel.research_contract import enabled


def freeze_turn(store, ids, session, *, now, interval_s):
    if not enabled(store, session.task_id) or session.repair_of_session_id:
        return None
    identifier = ids.mint('lead-turn')
    works = [row.record for row in store.list_work_orders(session.task_id)
             if row.record.status in IMPACT_CANDIDATE_STATUSES]
    event = {'id': identifier, 'kind': TURN, 'task_id': session.task_id,
             'session_id': session.session_id, 'lease_owner': session.lease_owner,
             'format_revision': session.format_revision, 'recorded_at': now,
             'supervision_interval_s': interval_s,
             'inputs': [list(item) for item in sorted(current_inputs(
                 store, session.task_id, now=now, interval_s=interval_s), key=repr)],
             'basis': validity_basis(store, session.task_id),
             'candidates': {work.work_order_id: work_basis(work) for work in works},
             'candidate_states': {work.work_order_id: work.status for work in works},
             'simulation': True}
    store.append_event(identifier, event)
    return event


def plan_observed_inputs(store, task_id, session_id, *, events=None):
    session = store.load_session(session_id).record
    turn = turn_for(store, task_id, session.repair_of_session_id or session_id, events=events)
    return turn['inputs'] if turn else []


def _static_work_unaffected_by_pending(work, inputs) -> bool:
    if not inputs:
        return True
    related_ids = {
        work.work_order_id,
        *(getattr(work, 'depends_on', ()) or ()),
    }
    if getattr(work, 'replacement_of', ''):
        related_ids.add(work.replacement_of)
    if getattr(work, 'exit_review_for', ''):
        related_ids.add(work.exit_review_for)
    for item in inputs:
        if not item:
            continue
        kind = item[0]
        if kind == 'environment':
            continue
        if kind == 'result':
            source_wo_id = item[1] if len(item) > 1 else ''
            if source_wo_id and source_wo_id not in related_ids:
                continue
        return False
    return True


def _active_admission_cache(store, task_id: str) -> dict | None:
    repo = getattr(store, '_repo', None)
    active_tx = getattr(repo, '_active_transaction', None)
    if callable(active_tx) and active_tx() is not None:
        return None
    scope = getattr(_ADMISSION_SCOPE, 'cache', None)
    if scope is None or scope.get('store') is not store or scope.get('task_id') != task_id:
        return None
    version_fn = getattr(repo, 'task_version', None)
    if callable(version_fn) and version_fn(task_id) != scope.get('version'):
        return None
    return scope


def dispatch_guard(store, work, *, now=None, contract=None):
    scoped = _active_admission_cache(store, work.task_id)
    if scoped is not None:
        if 'enabled' not in scoped:
            scoped['enabled'] = enabled(store, work.task_id)
        is_enabled = scoped['enabled']
    else:
        is_enabled = enabled(store, work.task_id)
    if not is_enabled:
        return True
    from plumb.kernel.limited_report import family_current, request_for_work

    if is_kernel_auto_work(work):
        if scoped is not None:
            if 'hard_wait_strict' not in scoped:
                scoped['hard_wait_strict'] = hard_wait_strict(store, work.task_id)
            return not scoped['hard_wait_strict']
        return not hard_wait_strict(store, work.task_id)

    if scoped is not None:
        if 'hard_wait' not in scoped:
            scoped['hard_wait'] = hard_wait(store, work.task_id)
        is_hard_wait = scoped['hard_wait']
    else:
        is_hard_wait = hard_wait(store, work.task_id)
    if is_hard_wait:
        return False

    if request_for_work(store, work):
        return family_current(store, work)
    from plumb.kernel.format_recovery import local_format_continuation_pending
    from plumb.kernel.wait_classification import classification_dispatch_allowed

    if classification_dispatch_allowed(store, work) or local_format_continuation_pending(store, work):
        return True
    from plumb.kernel.repair_admission import reform_wait_coverage
    from plumb.workflow.conductor.plan_correction import correction_pending
    from plumb.workflow.conductor.review_dispatch import review_before_plan

    if scoped is not None and now is None:
        if 'pending_inputs' not in scoped:
            scoped['pending_inputs'] = pending_inputs(store, work.task_id, now=scoped['pinned_now'])
        inputs = scoped['pending_inputs']
    else:
        inputs = pending_inputs(store, work.task_id, now=now)
    if review_before_plan(store, work.task_id, inputs, candidate=work):
        return True
    if _goal_review(store, work, inputs):
        return True
    if scoped is not None:
        if 'raw_basis' not in scoped:
            scoped['raw_basis'] = validity_basis(store, work.task_id)
        if 'lead_decisions' not in scoped:
            scoped['lead_decisions'] = list(reversed(store.list_decisions(work.task_id, author='lead')))
        if 'claim_events' not in scoped:
            scoped['claim_events'] = _list_events(store, work.task_id, kinds=('research_work_claimed',))
        allowed = impact_allows(
            store, work, inputs, contract=contract,
            raw_basis=scoped['raw_basis'],
            lead_decisions=scoped['lead_decisions'],
            claim_events=scoped['claim_events'],
        )
    else:
        allowed = impact_allows(store, work, inputs, contract=contract)
    if allowed:
        return True
    covered = reform_wait_coverage(store, work, inputs)
    if covered and inputs <= covered:
        return True
    if not runtime_environment_sensitive(work) and _static_work_unaffected_by_pending(work, inputs):
        return True
    if scoped is not None:
        if 'correction_pending' not in scoped:
            scoped['correction_pending'] = correction_pending(store, work.task_id)
        corr_pending = scoped['correction_pending']
    else:
        corr_pending = correction_pending(store, work.task_id)
    return not inputs and not corr_pending


def _goal_review(store, work, inputs):
    from plumb.workflow.conductor.goal import _planning_required, _requested_verification

    return (work.work_order_id == _requested_verification(store, work.task_id)
            and not _planning_required(store, work.task_id)
            and not any(item[0].startswith('supervision_') for item in inputs))
