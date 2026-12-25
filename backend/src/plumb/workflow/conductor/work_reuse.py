"""Reuse durable work by identity; wording changes do not create a second active queue."""

from dataclasses import replace

from plumb.contracts.deployment_policy import lead_managed
from plumb.contracts.environment import (
    DYNAMIC_EXPERTS, ENVIRONMENT_EXPERTS, environment_for, work_purpose,
)
from plumb.contracts.plan import ProposedWorkOrder
from plumb.kernel import statuses
from plumb.kernel.runtime_prerequisites import RUNTIME_PREREQUISITE_WAIT
from plumb.workflow.conductor.gate import ACCEPTED, REJECTED, ProposalVerdict
from plumb.workflow.conductor.lead_context import (
    _MAX_GOAL_CHARS,
    _clip_text,
)

ACTIVE = frozenset({statuses.PENDING, statuses.RUNNING, statuses.WAITING, statuses.PAUSED})
REUSABLE = frozenset({statuses.PENDING, statuses.RUNNING, statuses.WAITING})
_TRANSIENT_HOST_WAITS = frozenset({
    'host_control',
    'exit_gate_review',
    'format_repair',
    'inflight_static_audit',
    'lab_cleanup',
})


def _effective_purpose(store, task_id, proposal):
    if proposal.purpose:
        return proposal.purpose
    if proposal.profile_id in ENVIRONMENT_EXPERTS:
        return 'environment'
    state = environment_for(store, task_id) if store is not None and hasattr(store, '_repo') else None
    if state is not None and not lead_managed(state):
        return 'dynamic' if proposal.profile_id in DYNAMIC_EXPERTS else 'static'
    return ''


def _is_actively_unblocking_order(w) -> bool:
    return (
        w.status in (statuses.PENDING, statuses.RUNNING)
        or (w.status == statuses.WAITING and w.waiting_for in _TRANSIENT_HOST_WAITS)
    )


def _has_active_unblocking_producer(store, task_id, work) -> bool:
    upstream_ids = list(work.depends_on)
    for dep_row in (getattr(work, 'material_dependencies', ()) or ()):
        if isinstance(dep_row, dict) and dep_row.get('work_order_id'):
            upstream_ids.append(dep_row['work_order_id'])
    for dep_id in upstream_ids:
        dep = store.load_work_order(dep_id)
        if dep is not None and dep.record.status != statuses.COMPLETED:
            return True
    orders = [row.record for row in store.list_work_orders(task_id)]
    if any(
        not w.exit_review_for
        and w.work_order_id != work.work_order_id
        and (
            work_purpose(w) == 'environment'
            or w.expert_id in ENVIRONMENT_EXPERTS
            or w.expert_id == 'extractor'
        )
        and _is_actively_unblocking_order(w)
        for w in orders
    ):
        return True
    if hasattr(store, '_repo'):
        for _, req, _ in store._repo.list_collection('prerequisite_requests', task_id=task_id):
            if (req.get('consumer_work_order_id') == work.work_order_id
                    and not req.get('superseded_by')
                    and req.get('status') in ('queued', 'running', 'awaiting_resume')):
                return True
        from plumb.kernel.repair_graph import ACTIVE_RESOLVER_STATUSES
        from plumb.kernel.runtime_prerequisites import pending_runtime_gaps

        for gap in pending_runtime_gaps(store, task_id):
            if gap.get('consumer_work_order_id') != work.work_order_id:
                continue
            if gap.get('resolver_status') in ACTIVE_RESOLVER_STATUSES:
                return True
            resolver_id = gap.get('resolver_work_order_id')
            if resolver_id:
                res = store.load_work_order(resolver_id)
                if res is not None and _is_actively_unblocking_order(res.record):
                    return True
    return False


_CLIPPED_ACCEPTANCE_LIMIT = 200


def _matches_projected_text(actual: str, canonical: str, clip_limit: int) -> bool:
    if actual == canonical:
        return True
    if not isinstance(actual, str) or not isinstance(canonical, str):
        return False
    if len(canonical) > clip_limit and actual == _clip_text(canonical, clip_limit):
        return True
    return False


def _matches_projected_acceptance(actual, canonical) -> bool:
    act_tuple = tuple(actual or ())
    can_tuple = tuple(canonical or ())
    if act_tuple == can_tuple:
        return True
    if len(act_tuple) != len(can_tuple):
        return False
    return all(
        _matches_projected_text(a, c, _CLIPPED_ACCEPTANCE_LIMIT)
        for a, c in zip(act_tuple, can_tuple)
    )


def inherit_reuse(store, task_id, proposal):
    if not proposal.work_order_id:
        return proposal
    stored = store.load_work_order(proposal.work_order_id)
    if stored is None or stored.record.task_id != task_id:
        return proposal
    reference = ProposedWorkOrder('', '', 0, work_order_id=proposal.work_order_id)
    if proposal == reference:
        # Explicit empty reference carries no requested edits.
        return replace(proposal, **_contract(stored.record))
    # If Lead echoed back the clipped '…' goal/acceptance projected by lead_context.py without
    # altering any semantic field, restore the unclipped stored goal/acceptance seamlessly.
    work = stored.record
    restored = {}
    if proposal.goal != work.goal and _matches_projected_text(proposal.goal, work.goal, _MAX_GOAL_CHARS):
        restored['goal'] = work.goal
    if proposal.acceptance != work.acceptance and _matches_projected_acceptance(proposal.acceptance, work.acceptance):
        restored['acceptance'] = work.acceptance
    return replace(proposal, **restored) if restored else proposal


def _contract(work):
    return {'goal': work.goal, 'profile_id': work.expert_id, 'acceptance': work.acceptance,
            'targets': work.targets, 'operation': work.operation, 'purpose': work_purpose(work),
            'priority': work.priority, 'depends_on': work.depends_on,
            'material_requirements': work.material_requirements, 'production_kind': work.production_kind,
            'port_bindings': dict(work.port_bindings)}


def _distinct_prober_bindings(expert_id: str, bindings_a: dict, bindings_b: dict) -> bool:
    return (
        expert_id == 'dynamic_prober'
        and bool(bindings_a)
        and bool(bindings_b)
        and dict(bindings_a) != dict(bindings_b)
    )


def gate_reuse(store, task_id, verdicts, *, immutable_inputs=False, resolving_work_ids=frozenset()):
    has_other_executable_work = any(
        verdict.disposition == ACCEPTED and not verdict.proposal.work_order_id
        for verdict in verdicts
    )
    outcomes, seen = [], set()
    for verdict in verdicts:
        proposal = verdict.proposal
        if verdict.disposition != ACCEPTED or not proposal.work_order_id:
            outcomes.append(verdict)
            continue
        reason = reuse_problem(
            store, task_id, proposal,
            immutable_inputs=immutable_inputs,
            resolving_work_ids=resolving_work_ids,
            has_other_executable_work=has_other_executable_work,
        )
        dup_in_plan = not reason and proposal.work_order_id in seen
        if dup_in_plan:
            reason = 'This plan already refers to that work_order_id.'
        outcomes.append(
            ProposalVerdict(proposal, REJECTED, reason, benign_redundant=dup_in_plan)
            if reason else verdict
        )
        seen.add(proposal.work_order_id)
    return outcomes


def reuse_problem(
    store,
    task_id,
    proposal,
    *,
    immutable_inputs=False,
    resolving_work_ids=frozenset(),
    has_other_executable_work=False,
):
    if proposal.replacement_of or proposal.replacement_reason or proposal.rebind_dependents:
        return 'Reuse cannot replace closed work or rebind dependencies.'
    if immutable_inputs:
        return 'Fixed artifact batches cannot reuse work through an open research plan.'
    stored = store.load_work_order(proposal.work_order_id)
    if stored is None or stored.record.task_id != task_id:
        return 'work_order_id must identify existing work in this Task.'
    work = stored.record
    if work.status not in REUSABLE:
        return 'Only pending, waiting or running work can be reused; terminal work stays closed.'
    changed = []
    for name, value in _contract(work).items():
        actual = getattr(proposal, name)
        if name == 'purpose' and not actual:
            actual = _effective_purpose(store, task_id, proposal)
        if name == 'goal' and _matches_projected_text(actual, value, _MAX_GOAL_CHARS):
            continue
        if name == 'acceptance' and _matches_projected_acceptance(actual, value):
            continue
        if actual != value:
            changed.append(name)
    if changed:
        return ('Reuse changes existing contract fields: ' + ', '.join(changed) + '. '
                'Queued work runs automatically; omit it, or use the documented empty reference '
                'with work_order_id. Full proposals must preserve every existing contract field.')
    if proposal.independent_reason:
        return ('A reused work_order_id cannot also declare a new independent investigation. '
                'For reuse, set independent_reason="" and preserve the existing contract; '
                'already queued work needs no proposal. For distinct new work, set work_order_id="".')
    if (
        work.status == statuses.WAITING
        and work.waiting_for == 'external_input'
        and work.work_order_id not in resolving_work_ids
        and not has_other_executable_work
    ):
        from plumb.kernel.external_input import (
            SCOPE_CONTROLLER_CONFIG_OPTIONAL,
            work_external_input_scope,
        )

        scope_info = work_external_input_scope(store, task_id, work.work_order_id)
        if scope_info.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL:
            return (
                f'Work order {work.work_order_id} is WAITING(external_input) only for unconfigured '
                'local controller preparation_tools (controller_config_optional); reusing it alone '
                'is a no-op that does NOT unblock or accept it. Dispatch independently executable '
                'branches from port_planner_view (spine_next/ready_experts via degraded fallback), '
                'or replace it via replacement_of for a fallback pass, or return next_work_orders=[] '
                'if no further branch can run.'
            )
        return (
            f'Work order {work.work_order_id} is WAITING(external_input) for an unresolved external '
            'condition; reusing it alone without input_resolutions/repair_resolutions does NOT '
            'unblock or execute it. Omit it (next_work_orders=[]) if truly blocked, supply '
            'input_resolutions when new operator input exists, or dispatch independently ready '
            'branches from port_planner_view instead.'
        )
    if (
        work.status == statuses.WAITING
        and work.waiting_for not in ('external_input', *_TRANSIENT_HOST_WAITS)
        and work.work_order_id not in resolving_work_ids
        and not has_other_executable_work
        and not _has_active_unblocking_producer(store, task_id, work)
    ):
        from plumb.kernel.environment_dispatch import dispatch_block_reason

        block_text = dispatch_block_reason(store, work)
        if block_text:
            return (
                f'Work order {work.work_order_id} is WAITING({work.waiting_for or "dependency"}) '
                f'with no active upstream producer to unblock it ({block_text}); reusing it alone '
                'is a no-op that does NOT execute or unblock it. Omit it (next_work_orders=[]), '
                'resolve the underlying gate or prerequisite, or dispatch an independently ready '
                'branch from port_planner_view instead.'
            )
    return ''


def active_conflict(store, task_id, proposal, admitted, *, resolver_consumers=()):
    active = [row.record for row in store.list_work_orders(task_id) if row.record.status in ACTIVE]
    proposal_scope = _scope(proposal, store=store, task_id=task_id)
    for work in active:
        if work.work_order_id == proposal.replacement_of:
            continue  # The replacement gate has already checked this exact predecessor.
        if (work.work_order_id in resolver_consumers
                and work.status == statuses.WAITING
                and work.waiting_for == RUNTIME_PREREQUISITE_WAIT):
            continue
        if (work.expert_id, work_purpose(work), frozenset(work.targets), work.operation) != proposal_scope:
            continue
        if _distinct_prober_bindings(work.expert_id, work.port_bindings, proposal.port_bindings):
            continue
        if not _independent(proposal, work.goal, work.acceptance):
            return _conflict_reason(work.work_order_id)
    for previous in admitted:
        if _distinct_prober_bindings(previous.profile_id, previous.port_bindings, proposal.port_bindings):
            continue
        if _scope(previous, store=store, task_id=task_id) == proposal_scope and not _independent(
                proposal, previous.goal, previous.acceptance):
            return _conflict_reason('an earlier proposal in this plan')
    return ''


def _scope(proposal, *, store=None, task_id=None):
    purpose = _effective_purpose(store, task_id, proposal) if store is not None and task_id else proposal.purpose
    return proposal.profile_id, purpose, frozenset(proposal.targets), proposal.operation


def _independent(proposal, goal, acceptance):
    return (bool(proposal.independent_reason.strip()) and proposal.goal != goal
            and not set(proposal.acceptance) <= set(acceptance))


def _conflict_reason(identifier):
    return (f'Active work already covers this expert, purpose and targets: {identifier}. '
            'Keep the existing queue or reuse its work_order_id. New independent work must '
            'state independent_reason and distinct goal/acceptance; rewording alone is not new work.')
