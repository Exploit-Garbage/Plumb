"""Wait for owned experts without trapping explicit planner recovery behind their lifetime."""

from plumb.kernel.execution import execution_block_reason
from plumb.kernel.dialogue_admission import input_wait_reason
from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.kernel.research_contract import enabled
from plumb.workflow.conductor.planning_inputs import retry_inputs
from plumb.workflow.conductor.planning_status import COLLECTION, blocked_problem, continue_planning
from plumb.workflow.conductor.plan_correction import (
    correction_block_reason, correction_pending, recover_obsolete_wire_rejection,
)
from plumb.workflow.conductor.material_index import static_baseline_gap
from plumb.workflow.conductor.dispatch_progress import wait_for_execution
from types import SimpleNamespace


def wait_for_current_problem(conductor, task_id, *, allow_admitted_work=False):
    from plumb.workflow.conductor.goal import _planning_execution_failed

    problem = blocked_problem(conductor._store, task_id)
    if not problem:
        return False
    if input_wait_reason(conductor._store, task_id):
        conductor._kernel.wait_for_activity(task_id)
        return True
    with conductor._store.transaction() as store:
        recovered = recover_obsolete_wire_rejection(
            store, conductor._ids, task_id, conductor._kernel._clock.now())
    if recovered:
        return True
    if problem['failure_kind'] == 'tool_protocol_failed':
        from plumb.workflow.conductor.tool_protocol_recovery import recover_protocol

        with conductor._store.transaction() as store:
            if recover_protocol(store, conductor._ids, task_id, conductor._kernel._clock.now()):
                return True
    return _planning_execution_failed(
        conductor, task_id, SimpleNamespace(reason=problem['reason']),
        allow_admitted_work=allow_admitted_work)


def dispatch_admitted_work(conductor, task_id, problem=None):
    """Run exhausted-planner-fenced work through the ordinary dispatch gates.

    This is an execution continuation, not planning continuation: a rejected plan is never
    materialized and the exhausted correction record remains immutable. Only already-pending
    orders are considered; kernel admission still owns authorization, dependencies, holds,
    cleanup, capacity and operator-stop checks.
    """
    store = conductor._store
    problem = problem or blocked_problem(store, task_id)
    if (not _ready_work(store, task_id) or problem is None
            or problem.get('failure_kind') != 'planning_rejected'
            or not correction_block_reason(store, task_id)):
        return False
    from plumb.workflow.conductor.impact import dispatch_guard

    observed = frozenset(tuple(row) for row in problem.get('retry_inputs', ()))
    guard = (dispatch_guard if enabled(store, task_id) else
             lambda current, _work: not (retry_inputs(current, task_id) - observed)
             and not correction_pending(current, task_id))
    if not any(guard(store, row.record) and dispatch_ready(store, row.record)
               and not static_baseline_gap(store, task_id, candidate=row.record)
               for row in store.list_pending_work_orders(task_id)):
        return False
    outcome = conductor.dispatch_batch(task_id, admission_guard=guard)
    if outcome.dispatched or outcome.completed:
        return True
    return wait_for_execution(conductor, task_id, outcome, admission_guard=guard)


def _ready_work(store, task_id):
    return any(dispatch_ready(store, row.record)
               and not static_baseline_gap(store, task_id, candidate=row.record)
               for row in store.list_pending_work_orders(task_id))


def wait_for_planning_input(conductor, task_id):
    kernel, store = conductor._kernel, conductor._store
    while not execution_block_reason(store, task_id):
        kernel.collect_completed(task_id)
        problem = blocked_problem(store, task_id)
        if not problem:
            return True
        current = retry_inputs(store, task_id)
        if current - frozenset(tuple(row) for row in problem.get('retry_inputs', ())):
            _new_inputs(conductor, task_id, current)
            return True
        if not kernel.has_active(task_id):
            return False
        kernel.wait_for_activity(task_id)
    return False


def _new_inputs(conductor, task_id, current):
    with conductor._store.transaction() as store:
        if not blocked_problem(store, task_id):
            return
        body, revision = store._repo.load(COLLECTION, task_id)
        store._repo.save(COLLECTION, task_id, {**body,
            'retry_inputs': [list(row) for row in sorted(current, key=repr)]}, revision)
        if body['failure_kind'] == 'tool_protocol_failed':
            from plumb.workflow.conductor.tool_protocol_recovery import recover_protocol

            recover_protocol(store, conductor._ids, task_id, conductor._kernel._clock.now())
        elif body['failure_kind'] in ('planning_rejected', 'empty_model_output', 'malformed_model_output'):
            # New evidence can require a different plan; it does not repair an executor.
            # Input delivery and acknowledgment remain owned by the ordinary Lead boundary.
            continue_planning(store, conductor._ids, task_id, conductor._kernel._clock.now(),
                              reason='New user input or settled work requires a new plan.')
