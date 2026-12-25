"""Model-free kernel basis, plan-result, and material-baseline predicates."""

from contextlib import contextmanager
import threading

from plumb.contracts.environment import environment_for
from plumb.kernel import statuses
from plumb.kernel.clock import SystemClock
from plumb.kernel.dialogue_admission import input_snapshot, input_wait_reason
from plumb.kernel.effective_tags import runtime_environment_sensitive
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.research_contract import enabled
from plumb.kernel.store import list_task_events as _list_events
from plumb.persistence.conversation_messages import pending_messages
from plumb.persistence.leader_inputs import list_leader_inputs
from plumb.persistence.supervision import report_inputs

TURN = 'research_lead_turn'
DECISION = 'research_plan_impact'
IMPACT_CANDIDATE_STATUSES = (statuses.PENDING, statuses.WAITING, statuses.RUNNING, statuses.COMPLETED)
_ADMISSION_SCOPE = threading.local()


@contextmanager
def admission_read_scope(store, task_id: str, *, now=None):
    """Cache task-level read-only admission invariants within a single projection pass.

    Strictly masks any outer thread-local cache whenever an active transaction is present so
    intra-transaction reads through the original ``store`` never hit pre-transaction cache.
    """
    repo = getattr(store, '_repo', None)
    active_tx = getattr(repo, '_active_transaction', None)
    prev = getattr(_ADMISSION_SCOPE, 'cache', None)
    if callable(active_tx) and active_tx() is not None:
        _ADMISSION_SCOPE.cache = None
        try:
            yield
        finally:
            _ADMISSION_SCOPE.cache = prev
        return
    version_fn = getattr(repo, 'task_version', None)
    pinned_ver = version_fn(task_id) if callable(version_fn) else None
    if (
        prev is not None
        and prev.get('store') is store
        and prev.get('task_id') == task_id
        and prev.get('version') == pinned_ver
    ):
        yield
        return
    _ADMISSION_SCOPE.cache = {
        'store': store,
        'repo': repo,
        'task_id': task_id,
        'version': pinned_ver,
        'pinned_now': SystemClock().now() if now is None else now,
    }
    try:
        yield
    finally:
        _ADMISSION_SCOPE.cache = prev


def operator_notes(store, task_id):
    return [row['note'] for row in store.list_decisions(task_id, author='operator')
            if row.get('by') == 'operator' and row.get('note') and row.get('audience') != 'lead']


def _packet_delivery_ids(store, task_id) -> set[str]:
    if store is None or not hasattr(store, '_repo'):
        return set()
    from plumb.kernel.port_bus import list_packets

    return {
        pkt.delivery_id for pkt in list_packets(store, task_id)
        if pkt.delivery_id
    }


def work_results(store, task_id):
    from plumb.kernel.limited_report import family_ids

    deliveries = store.latest_deliveries_for_task(task_id)
    packet_deliveries = _packet_delivery_ids(store, task_id)
    excluded = family_ids(store, task_id)
    results = {}
    for row in store.list_work_orders(task_id):
        work = row.record
        if work.work_order_id in excluded:
            continue
        delivery = deliveries.get(work.work_order_id) or {}
        delivery_id = delivery.get('delivery_id')
        transient_cancelled = (
            work.status not in statuses.TERMINAL
            and work.status != statuses.WAITING
            and bool(delivery.get('interrupted') or delivery.get('stop_reason') == 'cancelled')
            and (not delivery_id or delivery_id not in packet_deliveries)
        )
        entry = {
            'status': work.status,
            'delivery_id': delivery_id,
        }
        if transient_cancelled:
            entry['transient_cancelled'] = True
        results[work.work_order_id] = entry
    return results


def latest_plan(store, task_id):
    return next((row for row in reversed(_list_events(store, task_id, kinds=('plan',)))
                 if row.get('kind') == 'plan' and not row.get('review_only')), None)


def has_unplanned_results(store, task_id):
    plan = latest_plan(store, task_id)
    return work_results(store, task_id) != (plan or {}).get('work_results', {})


def result_inputs(results):
    return frozenset(('result', identifier,
                      row['status'] if row['status'] in statuses.TERMINAL else 'active',
                      row['delivery_id']) for identifier, row in results.items()
                     if not row.get('transient_cancelled')
                     and (row['delivery_id'] or row['status'] in statuses.TERMINAL))


def results_observed(store, task_id, *, lead_session_id=None):
    plan = latest_plan(store, task_id)
    if (plan is not None and lead_session_id is not None
            and plan.get('lead_session_id') != lead_session_id):
        return False
    observed = result_inputs((plan or {}).get('work_results', {}))
    return not (result_inputs(work_results(store, task_id)) - observed)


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
    if runtime_environment_sensitive(work):
        return basis
    return {key: value for key, value in basis.items() if key != 'environment_generation'}


def impact_inputs_for(work, inputs):
    if runtime_environment_sensitive(work):
        return {tuple(row) for row in inputs if row}
    return {tuple(row) for row in inputs if row and row[0] != 'environment'}


def work_basis(work):
    ignored = {'status', 'priority', 'waiting_for', 'wait_reason', 'wait_generation'}
    data = {key: value for key, value in work.as_dict().items() if key not in ignored}
    if not data.get('effective_tags'):
        from plumb.kernel.effective_tags import effective_tags_for

        data['effective_tags'] = list(effective_tags_for(work))
    return data


def pending_inputs(store, task_id, *, now=None, events=None):
    plan = latest_plan(store, task_id)
    observed = frozenset(tuple(row) for row in (plan or {}).get('planning_inputs', ()))
    return current_inputs(store, task_id, now=now, events=events) - observed


def approved(store, task_id):
    controls = {'approved', 'pending_approval', 'paused', 'cancelled', 'stopped', 'rejected'}
    control = next((row for row in reversed(store.list_decisions(task_id, author='operator'))
                    if row.get('by') == 'operator' and row.get('disposition') in controls), None)
    return bool(control and control['disposition'] == 'approved')


def hard_wait_strict(store, task_id):
    """Hard Fence excluding soft unclassified chat Q&A (which must not freeze :auto_verify/:auto_extract)."""
    if execution_block_reason(store, task_id):
        return True
    plan = latest_plan(store, task_id) or {}
    return (not approved(store, task_id) or bool(pending_messages(store, task_id))
            or len(operator_notes(store, task_id)) > plan.get('operator_note_count', 0)
            or any(row['status'] == 'queued' for row in list_leader_inputs(store, task_id)))


def hard_wait(store, task_id):
    if input_wait_reason(store, task_id):
        return True
    return hard_wait_strict(store, task_id)


def contract_matches_frozen(store, task_id: str, work_order_id: str, current_basis: dict,
                            frozen_candidate: dict, *, events=None) -> bool:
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


def _action_refusal(code, reason, *, owner='host_coordinator', retryable=False, condition_refs=None):
    return {'code': code, 'owner': owner, 'reason': reason, 'retryable': retryable,
            'condition_refs': condition_refs or {}}


def action_refusal(store, work, session_id, *, now=None, events=None):
    if not enabled(store, work.task_id):
        return None
    from plumb.kernel.action_permit import historical_claim_permit, permit_current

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
    permit = claim.get('action_permit') or historical_claim_permit(store, work, claim)
    if not permit_current(store, work, permit):
        return _action_refusal('special_permit_changed', '原调查或复验许可已失效；等待 Lead 核对。')
    return None


def action_guard(store, work, session_id, *, now=None, events=None):
    return action_refusal(store, work, session_id, now=now, events=events) is None


def _consumer_material_problem(document, consumers):
    from plumb.kernel.product_material_index import (
        requires_runtime_environment,
        requires_static_analysis_baselines,
        runtime_environment_problem,
        static_analysis_baseline_problem,
    )

    if any(requires_static_analysis_baselines(work) for work in consumers):
        if problem := static_analysis_baseline_problem(document):
            return problem
    if any(requires_runtime_environment(work) for work in consumers):
        return runtime_environment_problem(document)
    return ''


def static_baseline_gap(store, task_id, *, candidate=None):
    from plumb.kernel.format_recovery import local_format_continuation_pending
    from plumb.kernel.port_publication import has_port_bus
    from plumb.kernel.product_material_index import (
        product_material_index_provenance_problem,
        read_product_material_index,
        requires_product_material_index,
    )
    from plumb.kernel.session_context import shares_history
    from plumb.kernel.wait_classification import classification_dispatch_allowed

    if has_port_bus(store, task_id):
        return ''
    candidates = ([candidate] if candidate is not None else
                  [row.record for row in store.list_pending_work_orders(task_id)])
    consumers = [work for work in candidates
                 if not classification_dispatch_allowed(store, work)
                 and not local_format_continuation_pending(store, work)
                 and shares_history(work, store)
                 and requires_product_material_index(work)]
    if not consumers:
        return ''
    product_id = store.load_task(task_id).record.product_id
    try:
        current = read_product_material_index(store, product_id)
    except (OSError, ValueError) as error:
        return f'Existing product materials index is unreadable: {error}'
    if current is None:
        return 'Analysis requires a published product materials index before it can be admitted.'
    if problem := product_material_index_provenance_problem(current, store, product_id):
        return 'Existing product materials index provenance is invalid: ' + problem
    return _consumer_material_problem(current, consumers)
