"""A stop decision applies only to the work results its Lead actually observed."""

from plumb.kernel import statuses
from plumb.kernel.format_recovery import FORMATS
from plumb.kernel.impact_basis import (
    _list_events,
    _packet_delivery_ids,
    has_unplanned_results,
    latest_plan,
    result_inputs,
    results_observed,
    work_results,
)
from plumb.workflow.conductor.supervision import INPUT_KINDS, observed_inputs as observed_supervision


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
