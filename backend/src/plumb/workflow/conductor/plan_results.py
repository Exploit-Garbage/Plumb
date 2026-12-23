"""A stop decision applies only to the work results its Lead actually observed."""

from plumb.kernel.format_recovery import FORMATS
from plumb.kernel import statuses
from plumb.workflow.conductor.supervision import INPUT_KINDS, observed_inputs as observed_supervision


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
            continue  # A host report summarizes this basis; it does not produce new research.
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


def _list_events(store, task_id, *, kinds=None):
    try:
        return store.list_events(task_id, kinds=kinds)
    except TypeError:
        events = store.list_events(task_id)
        if kinds is None:
            return events
        allowed = set(kinds)
        return [row for row in events if row.get('kind') in allowed]


def latest_plan(store, task_id):
    return next((row for row in reversed(_list_events(store, task_id, kinds=('plan',)))
                 if row.get('kind') == 'plan' and not row.get('review_only')), None)


def has_unplanned_results(store, task_id):
    plan = latest_plan(store, task_id)
    return work_results(store, task_id) != (plan or {}).get('work_results', {})


def result_inputs(results):
    # Dispatching an existing retry or auto-requeued cancelled attempt (non-terminal,
    # no new PortPacket) is activity, not another substantive result for Lead to assess.
    # The full snapshot above remains stricter for stop decisions and late results.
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
    # A fresh host snapshot cannot stand in for the inputs frozen for the actual plan.
    # Empty initial state is safe; pending/running claims alone are not new results.
    observed = result_inputs((plan or {}).get('work_results', {}))
    return not (result_inputs(work_results(store, task_id)) - observed)


def observed_inputs(store, task_id, lead_session_id, inputs):
    plan = latest_plan(store, task_id)
    if not plan or plan.get('lead_session_id') != lead_session_id:
        return inputs
    # Never sample current results here: work may have finished while the Lead was replying.
    plan_env = frozenset(
        tuple(item) for item in (plan.get('planning_inputs') or ())
        if item and item[0] == 'environment'
    )
    if plan_env:
        base = frozenset(
            item for item in inputs if item[0] not in INPUT_KINDS | {'result', 'environment'}
        ) | plan_env
    else:
        base = frozenset(item for item in inputs if item[0] not in INPUT_KINDS | {'result'})
    return base | result_inputs(plan['work_results']) | observed_supervision(store, task_id)


def planning_results(store, session):
    if session.repair_of_session_id:
        state = store._repo.load(FORMATS, session.logical_delivery_id)[0]
        return state.get('planning_results', {})
    return work_results(store, session.task_id)


def remember_results(store, session, results):
    # A formatting retry cannot claim to have assessed a result arriving after the original turn.
    if session.repair_of_session_id:
        return
    saved = store._repo.load(FORMATS, session.logical_delivery_id)
    if saved is None or 'planning_results' in saved[0]:
        return
    state, revision = saved
    store._repo.save(FORMATS, session.logical_delivery_id, {**state, 'planning_results': results}, revision)


def record_plan_event(store, ids, task_id, lead_session_id, plan, verdicts, note_count,
                       environment_generation, input_ids=(), review_only=False, observed_results=None,
                       materialized=(), reused=(), *, materialized_by_index=None) -> None:
    from plumb.workflow.conductor.impact import plan_observed_inputs

    accepted = sum(1 for v in verdicts if v.disposition == 'accepted')
    plan_id = ids.mint('plan')
    generated = _replacement_results(store, task_id, materialized)
    planning_inputs = [*plan_observed_inputs(store, task_id, lead_session_id),
                       *[list(item) for item in result_inputs(generated)]]
    store.append_event(
        plan_id,
        {
            'id': plan_id,
            'kind': 'plan',
            'task_id': task_id,
            'lead_session_id': lead_session_id,
            'materialized_work_order_ids': list(materialized),
            'materialized_by_proposal_index': {str(key): value for key, value in (materialized_by_index or {}).items()},
            'action_errors': list(plan.action_errors),
            'reused_work_order_ids': list(reused),
            'narrative': plan.progress_narrative,
            'stop_recommendation': plan.stop_recommendation,
            'accepted': accepted,
            'rejected': len(verdicts) - accepted,
            'rejection_reasons': [v.reason for v in verdicts if v.disposition == 'rejected'],
            'operator_note_count': note_count,
            'leader_input_ids': list(input_ids),
            'input_assessments': list(plan.input_assessments),
            'input_resolutions': list(plan.input_resolutions),
            'repair_resolutions': list(plan.repair_resolutions),
            'gap_assignments': list(plan.gap_assignments),
            'runtime_gap_resolutions': list(plan.runtime_gap_resolutions),
            'materials_index_entry_count': (len(plan.materials_index['entries'])
                                            if plan.materials_index else None),
            'review_only': review_only,
            'environment_generation': environment_generation,
            'work_results': {**(observed_results or {}), **generated},
            'planning_inputs': planning_inputs,
        },
    )


def _replacement_results(store, task_id, materialized):
    # The same plan caused these control-only cancellations. Do not resample results
    # from experts which finished while the model was producing that plan.
    events = [row for row in _list_events(store, task_id, kinds=('work_dependency_replaced',))
              if row.get('kind') == 'work_dependency_replaced'
              and row['replacement_work_order_id'] in materialized]
    results = {}
    for event in events:
        old = store.load_work_order(event['work_order_id']).record
        if (old.status == statuses.CANCELLED and old.attempts == 0
                and not store.list_deliveries_for_work_order(old.work_order_id)):
            results[old.work_order_id] = {'status': statuses.CANCELLED, 'delivery_id': None}
    return results
