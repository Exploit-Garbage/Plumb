"""A precise host wait is released by a current Lead decision and a resolved cause."""

from dataclasses import replace
import json

from plumb.contracts.delivery import INCOMPLETE_EXIT_GATE_VERDICTS
from plumb.kernel.host_refusals import (
    SUPPORTED, authority_basis, condition_resolved, contract_basis, refusal_for,
)

RECORDED = 'host_control_wait_requested'
RESOLVED = 'host_control_wait_resolved'


def wait_outcome(store, evidence, work, session_id, delivery, outcome):
    from plumb.kernel.external_input import requests_allowed
    from plumb.kernel.gates import BLOCKED, PARTIAL, GateOutcome
    from plumb.kernel.research_contract import enabled

    if not delivery.host_control_waits:
        return outcome
    session = store.load_session(session_id) if session_id else None
    if (not session or session.record.delivery_contract_version < 3
            or not enabled(store, work.task_id) or not requests_allowed(work)):
        return GateOutcome(BLOCKED, 'This original work contract does not allow host-control waits.')
    if (delivery.status not in ('partial', 'blocked') or outcome.disposition != PARTIAL
            or delivery.material_dependencies):
        return GateOutcome(BLOCKED, 'Host-control waits require incomplete original checks, not a handoff.')
    coverage = {row.criterion_id: row.verdict for row in delivery.goal_coverage}
    reported = {row['item_id']: row['verdict'] for row in delivery.exit_gate_coverage}
    checks = {row['item_id']: row['verdict'] for row in outcome.checks
              if not reported or reported.get(row['item_id']) in INCOMPLETE_EXIT_GATE_VERDICTS}
    if set(coverage) != set(work.acceptance):
        return GateOutcome(BLOCKED, 'Host-control waits must assess every original criterion.')
    seen = set()
    for wait in delivery.host_control_waits:
        if problem := _wait_problem(store, evidence, work, session.record, wait, coverage, checks, seen):
            return GateOutcome(BLOCKED, problem, outcome.checks)
    return replace(outcome, reason=outcome.reason + '\n等待宿主协调条件解除与 Lead 明确复排。',
                   host_control_waits=delivery.host_control_waits)


def _wait_problem(store, evidence, work, session, wait, coverage, checks, seen):
    from plumb.kernel.observation_lineage import observation_source

    identifier = wait['refusal_id']
    if identifier in seen:
        return 'A host refusal may occur only once in host_control_waits.'
    seen.add(identifier)
    if not wait['criterion_ids'] and not wait['exit_gate_item_ids']:
        return 'Host-control waits must identify affected original checks.'
    if any(coverage.get(item) not in ('unmet', 'unresolved') for item in wait['criterion_ids']):
        return 'Host-control criterion IDs must identify unmet/unresolved original checks.'
    declared = {row['id'] for row in (work.expert_exit_gate or {}).get('items', ())}
    if any(item not in declared or checks.get(item) not in INCOMPLETE_EXIT_GATE_VERDICTS
           for item in wait['exit_gate_item_ids']):
        return 'Host-control exit IDs must identify unmet/unresolved original exit checks.'
    row = refusal_for(store, work.task_id, identifier)
    if not row or not evidence.exists(work.task_id, identifier):
        return 'Host-control waits require an original host refusal receipt from this Task.'
    source = observation_source(store, work, session.session_id)
    if (row['work_order_id'] != work.work_order_id or row['session_id'] != source
            or row['contract'] != contract_basis(work)
            or row['authority'] != authority_basis(store, work.task_id)):
        return 'Host refusal belongs to a different source attempt, contract or authorization.'
    if source == session.session_id and row['attempt'] != work.attempts:
        return 'Host refusal belongs to an earlier substantive attempt.'
    if (row.get('source_permit', {}).get('kind') not in ('ordinary', 'delegated_repair')
            or row['remote_call_started'] is not False or row['owner'] != 'host_coordinator'
            or not row['retryable'] or row['code'] not in SUPPORTED or not row['condition_refs']):
        return 'This refusal does not identify a supported retryable host-coordinator condition.'
    return ''


def pending_host_waits(store, task_id):
    pending = {}
    for event in store.list_events(task_id, kinds=(RECORDED, RESOLVED)):
        work_id = event['work_order_id']
        if event['kind'] == RECORDED:
            pending[work_id] = event
        elif pending.get(work_id, {}).get('request_id') == event['request_id']:
            pending.pop(work_id)
    return pending


def record_wait(store, ids, work, session_id, delivery_id, outcome):
    from plumb.kernel.impact_basis import work_basis

    store.append_event(ids.mint('evt'), {
        'kind': RECORDED, 'task_id': work.task_id, 'work_order_id': work.work_order_id,
        'session_id': session_id, 'attempt': work.attempts, 'request_id': delivery_id,
        'requests': list(outcome.host_control_waits), 'contract': work_basis(work),
        'authority': authority_basis(store, work.task_id), 'reason': outcome.reason,
        'simulation': True})


def resolve_wait(store, ids, work_id, *, decision_id, session_id):
    from plumb.kernel.delivery_waits import refresh_wait_state

    stored = store.load_work_order(work_id)
    if stored is None:
        return False
    work = stored.record
    request = pending_host_waits(store, work.task_id).get(work_id)
    if (request is None or not _current_decision(store, work, decision_id, session_id)
            or not _release_allowed(store, work, request)):
        return False
    store.append_event(ids.mint('evt'), {
        'kind': RESOLVED, 'task_id': work.task_id, 'work_order_id': work_id,
        'request_id': request['request_id'], 'attempt': work.attempts,
        'decision_id': decision_id, 'session_id': session_id,
        'resolver': 'lead_decision',
        'reason': 'Current Lead retained the original work; all referenced host conditions resolved.',
        'simulation': True})
    refresh_wait_state(store, work_id)
    return True


def reconcile_host_waits(store, ids, task_id):
    """Level-triggered host-coordinator reconciliation for resolved host_control waits."""
    from plumb.kernel.delivery_waits import refresh_wait_state
    from plumb.kernel.execution import execution_block_reason

    if execution_block_reason(store, task_id):
        return ()
    pending = pending_host_waits(store, task_id)
    if not pending:
        return ()
    inflight_work_ids = {item.record.work_order_id for item in store.list_inflight_sessions()}
    resolved = []
    for work_id, request in pending.items():
        if work_id in inflight_work_ids:
            continue
        stored = store.load_work_order(work_id)
        if stored is None:
            continue
        work = stored.record
        if work.status != 'waiting' or work.waiting_for != 'host_control':
            continue
        if not _release_allowed(store, work, request, inflight_work_ids=inflight_work_ids):
            continue
        store.append_event(ids.mint('evt'), {
            'kind': RESOLVED, 'task_id': work.task_id, 'work_order_id': work_id,
            'request_id': request['request_id'], 'attempt': work.attempts,
            'decision_id': '', 'session_id': '',
            'resolver': 'host_coordinator_auto',
            'reason': 'All referenced host-coordinator wait conditions resolved; work returned to pending.',
            'simulation': True})
        refresh_wait_state(store, work_id)
        resolved.append(work_id)
    return tuple(resolved)


def _current_decision(store, work, decision_id, session_id):
    from plumb.kernel.impact_basis import (
        DECISION,
        impact_basis_for,
        latest_plan,
        validity_basis,
        work_basis,
    )

    plan = latest_plan(store, work.task_id)
    if (plan and plan['lead_session_id'] == session_id and decision_id == session_id
            and work.work_order_id in plan.get('reused_work_order_ids', ())):
        return True

    basis = impact_basis_for(work, validity_basis(store, work.task_id))
    decision = next((row for row in reversed(store.list_decisions(work.task_id, author='lead'))
                     if row.get('kind') == DECISION), None)
    return bool(decision and decision['id'] == decision_id and decision['session_id'] == session_id
                and impact_basis_for(work, decision['basis']) == basis
                and decision['work_basis'].get(work.work_order_id) == work_basis(work)
                and any(row['work_order_id'] == work.work_order_id and row['disposition'] == 'unaffected'
                        for row in decision['classifications']))


def _release_allowed(store, work, request, *, inflight_work_ids=None):
    from plumb.kernel.execution import execution_block_reason
    from plumb.kernel.impact_basis import work_basis

    if (work.status != 'waiting' or execution_block_reason(store, work.task_id)
            or work_basis(work) != request['contract']
            or authority_basis(store, work.task_id) != request['authority']):
        return False
    if inflight_work_ids is None:
        if any(item.record.work_order_id == work.work_order_id for item in store.list_inflight_sessions()):
            return False
    elif work.work_order_id in inflight_work_ids:
        return False
    if not request.get('requests'):
        return False
    for wait in request['requests']:
        refusal = refusal_for(store, work.task_id, wait['refusal_id'])
        if (refusal is None or refusal.get('owner') != 'host_coordinator'
                or not refusal.get('retryable') or refusal.get('code') not in SUPPORTED):
            return False
        if not _next_claim_permitted(store, work, refusal):
            return False
        if not condition_resolved(store, refusal):
            return False
    # Next-claim dispatch admission (dispatch_guard / research_wait_refusal / impact)
    # continues to gate actual execution once the work order returns to pending.
    return True


def _next_claim_permitted(store, work, refusal):
    from plumb.kernel.action_permit import permit_current

    permit = refusal.get('source_permit', {})
    if permit.get('kind') not in ('ordinary', 'delegated_repair'):
        return False  # A consumed one-shot recheck cannot become an ordinary retry.
    return permit_current(store, replace(work, status='running', attempts=work.attempts + 1), permit)


def resolve_plan_waits(store, ids, task_id, session_id, reused, *, review_only=False):
    if review_only:
        return
    for work_id in reused:
        resolve_wait(store, ids, work_id, decision_id=session_id, session_id=session_id)
    reconcile_host_waits(store, ids, task_id)


MAX_HOST_REFUSAL_HISTORY_BRIEF = 5


def _compact_refusal_summary(event: dict) -> dict:
    return {
        key: (str(event[key])[:160] if key == 'reason' else event[key])
        for key in ('refusal_id', 'code', 'work_order_id', 'session_id', 'tool', 'owner', 'retryable', 'reason')
        if key in event and event[key] not in (None, '')
    }


def host_wait_brief(store, task_id):
    from plumb.kernel.host_refusals import RECORDED as REFUSED, current_refusals

    history = store.list_events(task_id, kinds=(REFUSED,))
    recent = [_compact_refusal_summary(row) for row in history[-MAX_HOST_REFUSAL_HISTORY_BRIEF:]]
    history_brief = {
        'total': len(history),
        'showing_recent': len(recent),
        'recent': recent,
    }
    return (
        'current_host_refusals: ' + json.dumps(current_refusals(store, task_id), ensure_ascii=False),
        'host_refusal_history: ' + json.dumps(history_brief, ensure_ascii=False),
        'host_control_waits: ' + json.dumps(list(pending_host_waits(store, task_id).values()), ensure_ascii=False),
        'host_control_policy: A host refusal is a nonexecuted internal event, not target evidence '
        'or missing user approval. Only typed host_control_waits can use this release path. '
        'Explicitly reuse the unchanged waiting work in a current plan, or classify it unaffected '
        'in current impact, after its precise cause resolves. Other external/runtime waits remain '
        'independent conditions. History is diagnostic only; ended attempts are not current blockers. '
        'Never infer clearance from prose or replay the refused call.',
    )
