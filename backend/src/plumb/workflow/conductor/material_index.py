"""Product material admission shares the original dispatch and planning loop."""

from types import SimpleNamespace

from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.kernel.impact_basis import _consumer_material_problem as _consumer_problem
from plumb.kernel.product_material_index import (
    product_material_index_provenance_problem, publish_product_material_index_document,
    read_product_material_index, requires_product_material_index,
    requires_runtime_environment, requires_static_analysis_baselines,
    runtime_environment_problem, static_analysis_baseline_problem,
)
from plumb.kernel.session_context import shares_history
from plumb.workflow.conductor.plan_results import results_observed


def lead_material_index_plan_problem(store, task_id, plan, *, research_stage):
    """Gate the Lead-owned index before a plan can be accepted or downstream work admitted."""
    from plumb.kernel.port_publication import has_port_bus

    task = store.load_task(task_id)
    if task is None:
        return f'Cannot validate materials_index for missing task {task_id!r}.'
    if has_port_bus(store, task_id) and plan.materials_index is None:
        return ''
    consumers = _plan_consumers(store, plan, research_stage)
    if plan.materials_index is not None:
        if problem := product_material_index_provenance_problem(
                plan.materials_index, store, task.record.product_id):
            return problem
        return _consumer_problem(plan.materials_index, consumers)
    if not consumers:
        return ''
    try:
        current = read_product_material_index(store, task.record.product_id)
    except (OSError, ValueError) as error:
        return f'Existing product materials index is unreadable: {error}'
    if current is None:
        if any(requires_runtime_environment(work) for work in consumers):
            return ('Runtime/challenge work requires plan/v1.materials_index with exactly '
                    'one available runtime_environment entry before it can be admitted.')
        return ('Static/dynamic work requires plan/v1.materials_index before it can be admitted; '
                'publish the accepted product material index in this plan.')
    if problem := product_material_index_provenance_problem(current, store, task.record.product_id):
        return 'Existing product materials index provenance is invalid: ' + problem
    return _consumer_problem(current, consumers)


def _plan_consumers(store, plan, research_stage):
    consumers = []
    for proposal in plan.next_work_orders:
        identifier = proposal.work_order_id or proposal.replacement_of
        stored = store.load_work_order(identifier) if identifier else None
        if stored is not None and not shares_history(stored.record, store):
            continue
        work = (stored.record if stored is not None else
                SimpleNamespace(expert_id=proposal.profile_id, research_stage=research_stage))
        if requires_product_material_index(work):
            consumers.append(work)
    return consumers


def publish_lead_material_index(store, ids, task_id, session_id, product_id, document):
    if document is None:
        return None
    if problem := product_material_index_provenance_problem(document, store, product_id):
        raise ValueError(problem)
    receipt = publish_product_material_index_document(
        document, sessions_root=store.sessions_root, product_id=product_id,
        task_id=task_id, work_order_id='', session_id=session_id, delivery_id='',
        source='lead_plan')
    store.append_event(ids.mint('evt'),
                        {**receipt, 'task_id': task_id, 'simulation': True})
    return receipt


from plumb.kernel.impact_basis import static_baseline_gap


def block_material_gap(conductor, task_id):
    """After an unsuccessful repair plan, expose a real input blocker instead of empty waits."""
    from plumb.workflow.conductor.goal import block, _planning_required
    from plumb.kernel.dialogue_admission import input_wait_reason

    if conductor._kernel.has_active(task_id):
        return False
    with conductor._store.transaction() as store:
        if (_planning_required(store, task_id) or input_wait_reason(store, task_id)
                or not results_observed(store, task_id)
                or any(row.record.task_id == task_id for row in store.list_inflight_sessions())):
            return False
        problem = static_baseline_gap(store, task_id)
        if not problem:
            return False
        from plumb.workflow.conductor.dispatch_progress import has_dispatch_path

        if has_dispatch_path(conductor, store, task_id):
            return False
        from plumb.kernel.limited_report import ensure_request

        if ensure_request(store, conductor._ids, conductor._kernel._evidence, task_id, problem):
            return False
        block(store, conductor._ids, task_id, problem)
        return True


def dispatch_material_batch(conductor, task_id, *, before_plan_inputs=None, admission_guard=None):
    from plumb.workflow.conductor.review_dispatch import review_before_plan

    if before_plan_inputs is not None:
        admission_guard = lambda store, work: review_before_plan(store, task_id,
            conductor._planning_input_snapshot(store, task_id) - before_plan_inputs, candidate=work)
    # A missing static baseline is repaired by a planning round, never by trying to start
    # an already-queued static actor against an incomplete index.
    def admit(store, work):
        if static_baseline_gap(store, task_id, candidate=work):
            return False
        return admission_guard is None or admission_guard(store, work)
    return conductor._kernel.run_round(task_id, admission_guard=admit)
