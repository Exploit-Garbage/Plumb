"""is_converged / is_loop_halted — shared read-over-stored-facts predicates (docs/02 §4).

``is_converged`` reports true convergence only (``COMPLETED`` or an accepted Lead stop
decision on a clean ``RUNNING`` task). Halted non-completed states (``CANCELLING``,
``PAUSING``, ``PAUSED``, ``BLOCKED``, ``FAILED``, ``CANCELLED``) are NOT converged.
``is_loop_halted`` reports whether the adaptive execution loop should stop iterating
(either halted/terminal OR converged).
"""

from plumb.kernel import statuses
from plumb.persistence.conversation_messages import pending_messages
from plumb.workflow.conductor.lead_context import has_unplanned_notes
from plumb.contracts.environment import preparation_pending, has_unplanned_environment
from plumb.workflow.conductor.plan_results import has_unplanned_results, latest_plan

_HALTED_STATUSES = statuses.TERMINAL | {statuses.CANCELLING, statuses.PAUSING, statuses.PAUSED}
_UNCONVERGED_HALTED_STATUSES = _HALTED_STATUSES - {statuses.COMPLETED}


def is_nonblocking_optional_wait(store, task_id: str, work, *, has_report_bundle: bool) -> bool:
    """True when a waiting work order only lacks optional controller_config and formal report exists."""
    if not has_report_bundle:
        return False
    if work.status != statuses.WAITING or work.waiting_for != 'external_input':
        return False
    from plumb.kernel.external_input import (
        SCOPE_CONTROLLER_CONFIG_OPTIONAL,
        work_external_input_scope,
    )

    return (
        work_external_input_scope(store, task_id, work.work_order_id).get('dependency_scope')
        == SCOPE_CONTROLLER_CONFIG_OPTIONAL
    )


def has_accepted_report_bundle(store, task_id: str) -> bool:
    from plumb.kernel.report_closure import report_state

    return report_state(store, task_id)['reviewed']


def product_report_required(store, task_id):
    from plumb.kernel.port_publication import has_port_bus
    from plumb.workflow.dag_engine import registration

    return registration(store, task_id) is not None or has_port_bus(store, task_id)


def is_converged(store, task_id: str) -> bool:
    """Stop is not acceptance; newly settled work must reach the Lead before it can stop."""
    task = store.load_task(task_id).record
    if task.status == statuses.COMPLETED:
        return True
    if task.status in _UNCONVERGED_HALTED_STATUSES:
        return False
    if task.goal_criteria:
        return False  # Only the host's independent acceptance can complete a running goal.
    if any(row.record.task_id == task_id for row in store.list_inflight_sessions()):
        return False
    orders = [row.record for row in store.list_work_orders(task_id)]
    if any(w.status in (statuses.PENDING, statuses.RUNNING) for w in orders):
        return False
    from plumb.kernel.limited_report import STAGE as LIMITED_REPORT_STAGE
    from plumb.kernel.work_replacement import replacements

    superseded = set(replacements(store, task_id))
    if any(
        w.status == statuses.BLOCKED
        and not w.exit_review_for
        and w.research_stage != LIMITED_REPORT_STAGE
        and w.work_order_id not in superseded
        for w in orders
    ):
        return False
    waiting_orders = [w for w in orders if w.status == statuses.WAITING]
    if waiting_orders:
        has_bundle = has_accepted_report_bundle(store, task_id)
        if not all(
            is_nonblocking_optional_wait(store, task_id, w, has_report_bundle=has_bundle)
            for w in waiting_orders
        ):
            return False
    if preparation_pending(store, task_id):
        return False
    if product_report_required(store, task_id) and not has_accepted_report_bundle(store, task_id):
        return False
    if (pending_messages(store, task_id) or has_unplanned_notes(store, task_id)
            or has_unplanned_environment(store, task_id)):
        return False  # A new global instruction needs a Lead turn even after prior coverage.
    return _latest_stop_recommendation(store, task_id) and not has_unplanned_results(store, task_id)


def is_loop_halted(store, task_id: str) -> bool:
    """True when the adaptive execution loop should exit (halted/terminal or genuinely converged)."""
    task = store.load_task(task_id).record
    if task.status in _HALTED_STATUSES:
        return True
    return is_converged(store, task_id)


def _latest_stop_recommendation(store, task_id: str) -> bool:
    # The Lead's stop is advisory until the kernel reads it here; the latest plan event wins (docs/02 §4).
    plan = latest_plan(store, task_id)
    return bool(plan and plan['stop_recommendation'] and not plan.get('rejected'))
