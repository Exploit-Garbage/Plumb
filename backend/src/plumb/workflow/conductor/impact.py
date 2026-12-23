"""A final impact decision covers only the inputs frozen for its research Lead."""

from contextlib import contextmanager
import threading

from plumb.contracts.environment import environment_for
from plumb.kernel import statuses
from plumb.kernel.clock import SystemClock
from plumb.kernel.dialogue_admission import input_snapshot, input_wait_reason
from plumb.kernel.effective_tags import runtime_environment_sensitive
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.research_contract import enabled
from plumb.persistence.conversation_messages import pending_messages
from plumb.persistence.leader_inputs import list_leader_inputs
from plumb.persistence.supervision import report_inputs
from plumb.workflow.conductor.lead_context import operator_notes
from plumb.workflow.conductor.plan_results import latest_plan, result_inputs, work_results

TURN = 'research_lead_turn'
DECISION = 'research_plan_impact'
IMPACT_CANDIDATE_STATUSES = (statuses.PENDING, statuses.WAITING, statuses.RUNNING, statuses.COMPLETED)
_ADMISSION_SCOPE = threading.local()


@contextmanager
def admission_read_scope(store, task_id: str, *, now=None):
    """Cache task-level read-only admission invariants within a single projection pass."""
    active_tx = getattr(getattr(store, '_repo', None), '_active_transaction', None)
    if callable(active_tx) and active_tx() is not None:
        yield
        return
    prev = getattr(_ADMISSION_SCOPE, 'cache', None)
    if prev is not None and prev.get('store') is store and prev.get('task_id') == task_id:
        yield
        return
    _ADMISSION_SCOPE.cache = {
        'store': store,
        'task_id': task_id,
        'pinned_now': SystemClock().now() if now is None else now,
    }
    try:
        yield
    finally:
        _ADMISSION_SCOPE.cache = prev


def _list_events(store, task_id, *, kinds=None):
    try:
        return store.list_events(task_id, kinds=kinds)
    except TypeError:
        events = store.list_events(task_id)
        if kinds is None:
            return events
        allowed = set(kinds)
        return [row for row in events if row.get('kind') in allowed]


def current_inputs(store, task_id, *, now=None, interval_s=None, events=None):
    now = SystemClock().now() if now is None else now
    if interval_s is None:
        source_events = events if events is not None else _list_events(store, task_id, kinds=(TURN,))
        turn = next((row for row in reversed(source_events) if row.get('kind') == TURN), {})
        interval_s = turn.get('supervision_interval_s', 30.0)
    notes = {('note', index) for index in range(len(operator_notes(store, task_id)))}
    advice = {('lead', row['input_id']) for row in list_leader_inputs(store, task_id)
              if row['status'] == 'queued'}
    messages = {('message', row['message_id']) for row in pending_messages(store, task_id)}
    state = environment_for(store, task_id)
    environment = {('environment', state['generation'])} if state else set()
    return (frozenset(notes | advice | messages | environment)
            | result_inputs(work_results(store, task_id))
            | _research_supervision_inputs(store, task_id, now, interval_s))


def _research_supervision_inputs(store, task_id, now, interval_s):
    from plumb.kernel.limited_report import family_ids
    from plumb.persistence.supervision import REPORTS, REQUESTS

    excluded = family_ids(store, task_id)
    ignored = set()
    for collection, kind, identifier in ((REPORTS, 'supervision_report', 'report_id'),
                                         (REQUESTS, 'supervision_overdue', 'request_id')):
        ignored.update((kind, row[identifier]) for _, row, _ in
                       store._repo.list_collection(collection, task_id=task_id)
                       if row['work_order_id'] in excluded)
    return report_inputs(store, task_id, now, interval_s) - ignored


def turn_for(store, task_id, session_id, *, events=None):
    source_events = events if events is not None else _list_events(store, task_id, kinds=(TURN,))
    return next((row for row in reversed(source_events)
                 if row.get('kind') == TURN and row['session_id'] == session_id), None)


def validity_basis(store, task_id, *, events=None):
    task = store.load_task(task_id).record
    grant = store._repo.load('task_capabilities', task_id)
    state = environment_for(store, task_id)
    source_events = events if events is not None else _list_events(store, task_id, kinds=('recovery',))
    recovery_events = [row for row in source_events if row.get('kind') == 'recovery']
    return {'authorization': {'scope': task.scope, 'mode': task.mode,
                              'read_roots': list(task.read_roots)},
            'capabilities': grant[0] if grant else None,
            'dialogue': [list(row) for row in input_snapshot(store, task_id)],
            'environment_generation': state['generation'] if state else None,
            'recoveries': [row.get('id', index) for index, row in enumerate(recovery_events)]}


def impact_basis_for(work, basis):
    # The frozen Lead decision is about response to inputs, not an environment progress
    # snapshot. Static material work may proceed while unrelated read/progress operations
    # advance the runtime generation, while runtime-sensitive work keeps the stricter identity.
    if runtime_environment_sensitive(work):
        return basis
    return {key: value for key, value in basis.items() if key != 'environment_generation'}


def impact_inputs_for(work, inputs):
    # Inputs are persisted as JSON lists and may be passed in as tuples at call sites;
    # normalize both before subset comparisons.
    if runtime_environment_sensitive(work):
        return {tuple(row) for row in inputs if row}
    return {tuple(row) for row in inputs if row and row[0] != 'environment'}


def work_basis(work):
    # Scheduling status may advance while Lead thinks; the approved contract may not.
    ignored = {'status', 'priority', 'waiting_for', 'wait_reason', 'wait_generation'}
    data = {key: value for key, value in work.as_dict().items() if key not in ignored}
    if not data.get('effective_tags'):
        from plumb.kernel.effective_tags import effective_tags_for

        data['effective_tags'] = list(effective_tags_for(work))
    return data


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


def pending_inputs(store, task_id, *, now=None, events=None):
    plan = latest_plan(store, task_id)
    observed = frozenset(tuple(row) for row in (plan or {}).get('planning_inputs', ()))
    return current_inputs(store, task_id, now=now, events=events) - observed


def approved(store, task_id):
    controls = {'approved', 'pending_approval', 'paused', 'cancelled', 'stopped', 'rejected'}
    control = next((row for row in reversed(store.list_decisions(task_id, author='operator'))
                    if row.get('by') == 'operator' and row.get('disposition') in controls), None)
    return bool(control and control['disposition'] == 'approved')


def hard_wait(store, task_id):
    if execution_block_reason(store, task_id) or input_wait_reason(store, task_id):
        return True
    plan = latest_plan(store, task_id) or {}
    return (not approved(store, task_id) or bool(pending_messages(store, task_id))
            or len(operator_notes(store, task_id)) > plan.get('operator_note_count', 0)
            or any(row['status'] == 'queued' for row in list_leader_inputs(store, task_id)))


def contract_matches_frozen(store, task_id: str, work_order_id: str, current_basis: dict,
                            frozen_candidate: dict, *, events=None) -> bool:
    """Validate candidate contract immutability across concurrent claim-time host bindings.

    Accepts either an exact match or a contiguous chain of host-recorded
    ``research_work_claimed`` transitions (``approved_contract -> bound_contract``)
    starting at ``frozen_candidate`` and ending at ``current_basis`` on the latest claim.
    """
    if current_basis == frozen_candidate:
        return True
    source_events = (
        events if events is not None
        else _list_events(store, task_id, kinds=('research_work_claimed',))
    )
    claims = [
        row for row in source_events
        if row.get('kind') == 'research_work_claimed' and row.get('work_order_id') == work_order_id
    ]
    if not claims or claims[-1].get('bound_contract') != current_basis:
        return False
    expected = claims[-1].get('approved_contract')
    if expected == frozen_candidate:
        return True
    for prev_idx in range(len(claims) - 2, -1, -1):
        if claims[prev_idx].get('bound_contract') == expected:
            expected = claims[prev_idx].get('approved_contract')
            if expected == frozen_candidate:
                return True
    return False


def impact_allows(store, work, inputs, *, contract=None, events=None,
                  raw_basis=None, lead_decisions=None, claim_events=None):
    basis = impact_basis_for(
        work,
        raw_basis if raw_basis is not None else validity_basis(store, work.task_id, events=events),
    )
    current_contract = contract or work_basis(work)
    decisions = (
        lead_decisions
        if lead_decisions is not None
        else list(reversed(store.list_decisions(work.task_id, author='lead')))
    )
    for row in decisions:
        if row.get('kind') != DECISION or impact_basis_for(work, row['basis']) != basis:
            continue
        states = row.get('candidate_states', {})
        frozen_state = states.get(work.work_order_id, work.status)
        if frozen_state not in (statuses.PENDING, statuses.WAITING):
            continue
        classifications = {item['work_order_id']: item for item in row['classifications']}
        candidate = classifications.get(work.work_order_id)
        if not candidate:
            return False
        frozen_basis = (row.get('work_basis') or {}).get(work.work_order_id)
        if (candidate['disposition'] != 'unaffected'
                or frozen_basis is None
                or not contract_matches_frozen(
                    store, work.task_id, work.work_order_id,
                    current_contract, frozen_basis,
                    events=claim_events,
                )):
            return False
        return (impact_inputs_for(work, inputs)
                <= impact_inputs_for(work, row['inputs']))
    return False


def is_kernel_auto_work(work) -> bool:
    stage = str(getattr(work, 'research_stage', '') or '')
    return stage.endswith((':auto_verify', ':auto_extract'))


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


def dispatch_guard(store, work, *, now=None, contract=None):
    scope = getattr(_ADMISSION_SCOPE, 'cache', None)
    scoped = (
        scope
        if (scope is not None and scope.get('store') is store and scope.get('task_id') == work.task_id)
        else None
    )
    if scoped is not None:
        if 'enabled' not in scoped:
            scoped['enabled'] = enabled(store, work.task_id)
        is_enabled = scoped['enabled']
    else:
        is_enabled = enabled(store, work.task_id)
    if not is_enabled:
        return True
    if scoped is not None:
        if 'hard_wait' not in scoped:
            scoped['hard_wait'] = hard_wait(store, work.task_id)
        is_hard_wait = scoped['hard_wait']
    else:
        is_hard_wait = hard_wait(store, work.task_id)
    if is_hard_wait:
        return False
    from plumb.kernel.limited_report import family_current, request_for_work

    if request_for_work(store, work):
        return family_current(store, work)
    if is_kernel_auto_work(work):
        return True
    from plumb.kernel.format_recovery import local_format_continuation_pending
    from plumb.kernel.wait_classification import classification_dispatch_allowed

    if classification_dispatch_allowed(store, work) or local_format_continuation_pending(store, work):
        return True  # Narrow source-author repair/classification grants no target execution or passing verdict.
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
        # A rejected new plan does not revoke an independent admitted static contract.
        return True
    if scoped is not None:
        if 'correction_pending' not in scoped:
            scoped['correction_pending'] = correction_pending(store, work.task_id)
        corr_pending = scoped['correction_pending']
    else:
        corr_pending = correction_pending(store, work.task_id)
    return not inputs and not corr_pending


def record_claim_basis(store, ids, before_work, running_work, session):
    from plumb.kernel.report_closure import freeze_report_basis

    freeze_report_basis(store, ids, running_work, session)
    if not enabled(store, running_work.task_id):
        return
    from plumb.kernel.action_permit import claim_permit

    store.append_event(ids.mint('evt'), {
        'kind': 'research_work_claimed', 'task_id': running_work.task_id,
        'work_order_id': running_work.work_order_id, 'session_id': session.session_id,
        'lease_owner': session.lease_owner, 'approved_contract': work_basis(before_work),
        'bound_contract': work_basis(running_work),
        'action_permit': claim_permit(store, running_work), 'simulation': True})


def action_guard(store, work, session_id, *, now=None, events=None):
    return action_refusal(store, work, session_id, now=now, events=events) is None


def action_refusal(store, work, session_id, *, now=None, events=None):
    if not enabled(store, work.task_id):
        return None
    from plumb.kernel.action_permit import historical_claim_permit, permit_current, permit_references

    now = SystemClock().now() if now is None else now
    session = store.load_session(session_id).record
    source_events = (
        events if events is not None
        else _list_events(store, work.task_id, kinds=('research_work_claimed',))
    )
    claim = next((row for row in reversed(source_events)
                  if row.get('kind') == 'research_work_claimed' and row['session_id'] == session_id), None)
    if (claim is None or session.task_id != work.task_id or session.status != statuses.SESSION_RUNNING
            or session.work_order_id != work.work_order_id or work.status != statuses.RUNNING
            or not session.lease_owner or session.lease_owner != claim['lease_owner']
            or work_basis(work) != claim['bound_contract']):
        return _action_refusal('claim_identity_changed', '当前会话不再拥有原冻结工单合同。', owner='session_owner')
    if session.lease_expires_at is None or session.lease_expires_at <= now:
        return _action_refusal('claim_lease_expired', '当前会话租约已过期；不能继续执行。', owner='session_owner')
    if execution_block_reason(store, work.task_id) or not approved(store, work.task_id):
        return _action_refusal('task_control_pending', '任务控制已暂停或停止；不能继续执行。', owner='operator')
    # Older claims have no marker. Preserve their exact special authority rather than
    # allowing an expired repair/recheck to fall through as an ordinary action.
    permit = claim.get('action_permit') or historical_claim_permit(store, work, claim)
    if not permit_current(store, work, permit):
        return _action_refusal('special_permit_changed', '原调查或复验许可已失效；等待 Lead 核对。')
    return None


def _action_refusal(code, reason, *, owner='host_coordinator', retryable=False, condition_refs=None):
    return {'code': code, 'owner': owner, 'reason': reason, 'retryable': retryable,
            'condition_refs': condition_refs or {}}


def _goal_review(store, work, inputs):
    from plumb.workflow.conductor.goal import _requested_verification, _planning_required

    return (work.work_order_id == _requested_verification(store, work.task_id)
            and not _planning_required(store, work.task_id)
            and not any(item[0].startswith('supervision_') for item in inputs))
