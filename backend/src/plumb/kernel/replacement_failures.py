"""An execution fault needs explicit recovery, not a fresh name for the same attempt."""

from plumb.kernel import statuses
from plumb.kernel.retry_receipts import recovery_blocker
from plumb.kernel.runtime_failures import RETRIES, retry_state, scope_key, rearm_retry
from plumb.kernel.runtime_recovery import (
    _recoverable_failure, _recoverable_lead_failure, rearm_work_failure,
)
from plumb.contracts.plan import ProposedWorkOrder
from plumb.kernel.records import WorkOrder


def current_failure(store, work):
    failure = retry_state(store, work.task_id, work)
    if not failure or failure.get('resolved') or failure.get('attempt') != work.attempts:
        return None
    return failure


def replacement_failure_problem(store, source):
    failure = current_failure(store, source)
    if not failure:
        return ''
    if problem := cleanup_problem(store, failure):
        return problem
    if failure.get('retry_at') is not None:
        return 'Automatic retry for this execution fault is still pending; do not replace it yet.'
    if any(row.record.replacement_of == source.work_order_id
           for row in store.list_work_orders(source.task_id)):
        return 'This work already has an explicit replacement; correct that successor instead.'
    if failure.get('replacement_retry_session_id') == failure['session_id']:
        return ''
    if source.status == statuses.BLOCKED:
        return ''
    return ('The source work has an unresolved execution fault, not a research rejection. '
            'Changing replacement_reason does not repair its executor. Resolve the fault and '
            'explicitly continue the task before retrying; preserve the original work contract.')


def cleanup_problem(store, failure):
    if not (failure.get('cleanup_confirmed') or failure.get('recovery_cleanup_confirmed')):
        return 'Execution cleanup is unconfirmed; replacement remains blocked.'
    chain = list(dict.fromkeys([*failure.get('recovery_sessions', ()), failure['session_id']]))
    sessions = [store.load_session(identifier) for identifier in chain]
    if any(row and row.record.status == statuses.SESSION_RUNNING for row in sessions):
        return 'The failed execution is still owned; replacement remains blocked.'
    for collection in ('application_resources', 'lab_operations'):
        rows = store._repo.list_collection(collection, task_id=failure['task_id'])
        if any(row.get('session_id') in chain and not row.get('cleanup_confirmed') for _, row, _ in rows):
            return 'Owned execution resources are not cleaned; replacement remains blocked.'
    # Lead failures have no research WorkOrder, but their tools still use the Session's
    # logical work ID. Preserve those receipts when applying the existing Lead retry path.
    work_id = failure['work_order_id'] or sessions[-1].record.work_order_id
    return recovery_blocker(store, failure['task_id'], work_id, chain) or ''


def continue_failed_work(store, ids, task_id, now):
    """An operator continuation covers current failures, never failures that happen later."""
    replaced = {row.record.replacement_of for row in store.list_work_orders(task_id)}
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if work.status not in (statuses.BLOCKED, statuses.PENDING) or work.work_order_id in replaced:
            continue
        failure = current_failure(store, work)
        if not failure or cleanup_problem(store, failure):
            continue
        if work.status == statuses.PENDING and failure.get('retry_at') is not None:
            continue
        if _recoverable_failure(store, failure, work, explicit_resume=True):
            rearm_work_failure(store, stored, failure, now)
        elif work.status == statuses.BLOCKED:
            _allow_replacement(store, ids, work, failure, now)
    lead = retry_state(store, task_id)
    if (lead and not lead.get('resolved') and lead.get('retry_at') is None
            and not cleanup_problem(store, lead) and _recoverable_lead_failure(lead, explicit_resume=True)):
        rearm_retry(store, task_id, None, now)


def _allow_replacement(store, ids, work, failure, now):
    if failure.get('replacement_retry_session_id') == failure['session_id']:
        return
    key = scope_key(work.task_id, work)
    current, revision = store._repo.load(RETRIES, key)
    store._repo.save(RETRIES, key, {**current,
        'replacement_retry_session_id': failure['session_id']}, revision)
    store.append_event(ids.mint('evt'), {
        'kind': 'runtime_replacement_retry_requested', 'task_id': work.task_id,
        'work_order_id': work.work_order_id, 'session_id': failure['session_id'],
        'recorded_at': now, 'simulation': True})


def materialize_runtime_replacements(store, ids, task_id):
    """Materialize successors for execution failures explicitly continued by the operator.

    ``continue_failed_work`` marks a cleaned, current execution fault as replaceable.  A fixed
    product-research WorkOrder may not have an open Lead planning thread that can consume that
    marker.  Keep its frozen contract and create exactly one successor through the ordinary
    replacement helper; this is host recovery, not a new research request or attempt reset.
    """
    from plumb.kernel import statuses
    from plumb.kernel.work_replacement import (
        inherit_replacement, replacement_inputs, replacement_problem, replacement_work, replacements,
    )
    from plumb.workflow.prerequisites import bind_requirements

    existing = replacements(store, task_id)
    created = []
    for stored in store.list_work_orders(task_id):
        source0 = stored.record
        if (source0.status != statuses.BLOCKED or source0.exit_review_for
                or source0.work_order_id in existing):
            continue
        failure = current_failure(store, source0)
        if (not failure
                or failure.get('replacement_retry_session_id') != failure.get('session_id')
                or not (failure.get('cleanup_confirmed') is True
                        or failure.get('recovery_cleanup_confirmed') is True)):
            continue
        reason = ('Operator explicitly continued after a cleaned current execution fault: '
                  + failure.get('reason', 'execution failed'))
        proposal = ProposedWorkOrder('', '', source0.priority,
                                     replacement_of=source0.work_order_id,
                                     replacement_reason=reason)
        proposal = inherit_replacement(store, task_id, proposal)
        if replacement_problem(store, task_id, proposal):
            continue
        source = store.load_work_order(source0.work_order_id).record
        proposed = WorkOrder(
            work_order_id=ids.mint('wo'), task_id=task_id, goal=proposal.goal,
            acceptance=proposal.acceptance, expert_id=proposal.profile_id,
            status=statuses.PENDING, targets=proposal.targets,
            operation=proposal.operation, priority=proposal.priority,
            inputs=replacement_inputs(store, source),
            input_media=source.input_media,
            depends_on=proposal.depends_on,
            dependency_inputs=source.dependency_inputs,
            research_stage=source.research_stage,
            research_questions=source.research_questions,
            research_subjects=source.research_subjects,
            research_required_inputs=source.research_required_inputs,
            expert_exit_gate=source.expert_exit_gate,
            artifact_contract=source.artifact_contract,
            expert_forbidden=source.expert_forbidden,
            material_requirements=proposal.material_requirements,
            production_kind=proposal.production_kind,
            port_bindings=dict(source.port_bindings or {}))
        work = bind_requirements(store, ids, replacement_work(store, proposed, proposal))
        store.create_work_order(work)
        store.append_event(ids.mint('evt'), {
            'kind': 'runtime_replacement_materialized', 'task_id': task_id,
            'work_order_id': work.work_order_id,
            'replacement_of': source0.work_order_id, 'source_session_id': failure['session_id'],
            'reason': reason, 'simulation': True})
        created.append(work.work_order_id)
    return tuple(created)



def _current_delivery(deliveries, current_attempt):
    """Return the latest valid delivery, preferring the work order's current attempt.

    Delivery ``attempt`` is the logical delivery attempt inside its round, not the WorkOrder's
    execution-attempt counter. Legacy rows may therefore contain a later stale retry with a larger
    in-round number; choosing ``deliveries[-1]`` can miss the newest judgment for the current
    WorkOrder attempt. Prefer, in order:

    1. the newest delivery whose ``attempt`` matches the WorkOrder's current attempt;
    2. if no row matches—and historical records have not yet been normalized—the newest delivery
       overall, which is still safer than silently treating an older semantic rejection as current.
    """
    if not deliveries:
        return None
    def sequence(row):
        identifier = str(row.get('delivery_id', ''))
        try:
            return int(identifier.rsplit('-', 1)[-1])
        except ValueError:
            return 0
    current = [row for row in deliveries if row.get('attempt') == current_attempt]
    return max(current or deliveries, key=sequence)


def materialize_operator_research_replacements(store, ids, task_id, *, research_stage=None):
    """Create frozen successors for explicitly continued rejected research.

    A repeated research rejection can make the current product stage terminal.  This avoids
    two failure modes: silently skipping the blocked cursor, or minting an unrelated new
    stage that loses the frozen audit contract.  The operator's explicit ``continue`` is the
    admission event; every successor still goes through the ordinary replacement gates.

    Only current semantic rejections are handled here. Executor/runtime failures stay with
    the runtime replacement path, which verifies cleanup before creating a successor.

    ``research_stage`` can narrow replacement to the current stage family, so a live sibling
    does not have to wait for an earlier blocked sibling to be repaired by an operator.
    """
    from plumb.kernel.work_replacement import (
        inherit_replacement, replacement_inputs, replacement_problem, replacement_work, replacements,
    )
    from plumb.workflow.prerequisites import bind_requirements

    existing = replacements(store, task_id)
    created = []
    for stored in store.list_work_orders(task_id):
        source0 = stored.record
        if (source0.status != statuses.BLOCKED
                or source0.exit_review_for
                or source0.work_order_id in existing
                or (research_stage and source0.research_stage != research_stage)):
            continue
        if current_failure(store, source0):
            continue
        previous = _current_delivery(store.list_deliveries_for_work_order(source0.work_order_id),
                                     source0.attempts)
        if (not previous
                or previous.get('interrupted')
                or previous.get('stop_reason')
                or previous.get('disposition') not in ('blocked', 'partial',
                                                       'review_required')):
            continue
        reason = ('Operator explicitly continued a rejected research contract; repair the frozen '
                  'delivery without changing its goal, acceptance, or evidence identity. '
                  + (previous.get('reason') or '').strip())
        proposal = ProposedWorkOrder('', '', source0.priority,
                                     replacement_of=source0.work_order_id,
                                     replacement_reason=reason)
        proposal = inherit_replacement(store, task_id, proposal)
        if replacement_failure_problem(store, source0) or replacement_problem(
                store, task_id, proposal):
            continue
        if source0.expert_id == 'dynamic_prober' and isinstance(source0.port_bindings, dict) and source0.port_bindings.get('unverified_vuln_keys'):
            from plumb.kernel.material_input_contract import resolve_material_inputs

            _resolved, mat_problems = resolve_material_inputs(store, source0)
            if any('unverified_vuln_keys already have settled verdicts' in str(p) for p in mat_problems):
                continue
        source = store.load_work_order(source0.work_order_id).record
        proposed = WorkOrder(
            work_order_id=ids.mint('wo'), task_id=task_id, goal=proposal.goal,
            acceptance=proposal.acceptance, expert_id=proposal.profile_id,
            status=statuses.PENDING, targets=proposal.targets,
            operation=proposal.operation, priority=proposal.priority,
            inputs=replacement_inputs(store, source),
            input_media=source.input_media,
            depends_on=proposal.depends_on,
            dependency_inputs=source.dependency_inputs,
            research_stage=source.research_stage,
            research_questions=source.research_questions,
            research_subjects=source.research_subjects,
            research_required_inputs=source.research_required_inputs,
            expert_exit_gate=source.expert_exit_gate,
            artifact_contract=source.artifact_contract,
            expert_forbidden=source.expert_forbidden,
            material_requirements=proposal.material_requirements,
            production_kind=proposal.production_kind,
            port_bindings=dict(source.port_bindings or {}))
        work = bind_requirements(store, ids, replacement_work(store, proposed, proposal))
        store.create_work_order(work)
        store.append_event(ids.mint('evt'), {
            'kind': 'research_replacement_materialized', 'task_id': task_id,
            'work_order_id': work.work_order_id,
            'replacement_of': source0.work_order_id,
            'source_delivery_id': previous.get('delivery_id', ''),
            'reason': reason, 'simulation': True})
        created.append(work.work_order_id)
    return tuple(created)
