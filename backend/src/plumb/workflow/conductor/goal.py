"""A goal finishes only after a host-assigned, independent acceptance delivery."""

import json

from plumb.contracts.io_registry import PortType
from plumb.kernel import statuses
from plumb.kernel.port_bus import list_packets
from plumb.kernel.research_contract import enabled
from plumb.workflow.conductor.impact import dispatch_guard
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.gates import PARTIAL
from plumb.kernel.task_blocking import block_task
from plumb.kernel.scheduling import refresh_dependencies
from plumb.persistence.conversation_messages import pending_messages
from plumb.kernel.dialogue_admission import input_wait_reason
from plumb.workflow.conductor.gate import ACCEPTED, REJECTED, ProposalVerdict
from plumb.workflow.conductor.lead_context import has_unplanned_notes
from plumb.workflow.conductor.lead_format import blocked_input_review
from plumb.workflow.conductor.work_reuse import active_conflict
from plumb.workflow.conductor.plan_correction import correction_pending
from plumb.workflow.conductor.plan_results import latest_plan, result_inputs, results_observed, work_results
from plumb.workflow.conductor.supervision import unplanned_inputs as unplanned_supervision
from plumb.workflow.conductor.review_dispatch import review_before_plan
from plumb.workflow.conductor.repair_resolution import (
    has_unobserved_repair_candidates, unassociated_repair_reason,
)
from plumb.kernel.runtime_prerequisites import pending_gap_requests, routeable_gaps
from plumb.contracts.environment import (
    preparation_pending, environment_for, has_unplanned_environment, work_purpose,
)
from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.contracts.deployment_policy import lead_managed
from plumb.workflow.conductor.material_index import static_baseline_gap, block_material_gap
from plumb.workflow.environment import ensure_preparation
from plumb.workflow.conductor.planning_status import blocked_problem, retry_requested
from plumb.workflow.conductor.planning_wait import wait_for_current_problem, dispatch_admitted_work, wait_for_planning_input
from plumb.workflow.conductor.dispatch_progress import dispatch_snapshot, wait_for_execution

from plumb.workflow.conductor.goal_acceptance import (
    raw_inputs, request_verification, settle_verification, goal_summary,
)

REVIEWER = 'review_attack_validator'
REQUESTED = 'goal_verification_requested'
VERIFIED = 'goal_verified'

_ENVIRONMENT_EXPERTS = frozenset({
    'deployment_engineer',
    'predeploy_planner',
    'env_doctor',
    'env_restorer',
})
_PIPELINE_EXPERTS = frozenset({
    'deployment_engineer',
    'predeploy_planner',
    'env_doctor',
    'env_restorer',
    'extractor',
    'code_restorer',
    'api_extractor',
    'free_auditor',
    'dynamic_prober',
    'chain_analyst',
    'poc_author',
    'report_writer',
})
_TERMINAL_DAG_PORTS = frozenset({
    PortType.PRODUCT_REPORT_BUNDLE.value,
    PortType.VERIFIED_EXPLOIT_SET.value,
    PortType.ATTACK_CHAIN_SET.value,
})


def _is_environment_work(work) -> bool:
    return (
        getattr(work, 'expert_id', '') in _ENVIRONMENT_EXPERTS
        or work_purpose(work) == 'environment'
    )


def _is_dag_research_flow(store, task_id, orders) -> bool:
    from plumb.workflow.dag_engine import registration

    if registration(store, task_id) is not None:
        return True
    if any(
        getattr(work, 'expert_id', '') in _PIPELINE_EXPERTS
        or str(getattr(work, 'expert_id', '') or '').startswith('vuln_')
        for work in orders
    ):
        return True
    return any(
        pkt.producer_expert_id != 'host_import'
        for pkt in list_packets(store, task_id, allow_provisional=True)
    )


def _has_terminal_dag_bundle(store, task_id) -> bool:
    from plumb.kernel.limited_report import family_ids

    reports = family_ids(store, task_id)
    return any(
        pkt.port_type in _TERMINAL_DAG_PORTS and pkt.work_order_id not in reports
        for pkt in list_packets(store, task_id, allow_provisional=False)
    )


def _should_check_verification_before_plan(store, task_id) -> bool:
    plan = latest_plan(store, task_id)
    if plan is None:
        return False
    orders = [row.record for row in store.list_work_orders(task_id)]
    if _is_dag_research_flow(store, task_id, orders):
        lead_stopped = bool(plan.get('stop_recommendation')) and not plan.get('rejected')
        if not lead_stopped and not results_observed(store, task_id):
            return False
    return True


def run_to_acceptance(conductor, task_id):
    store, ids = conductor._store, conductor._ids
    try:
        while not execution_block_reason(store, task_id):
            if _prepare_iteration(conductor, task_id):
                break
            if _dispatch_goal_work(conductor, task_id):
                continue
            if settle_verification(store, ids, task_id, evidence=conductor._kernel._evidence):
                break
            report = conductor._kernel.mount_report(task_id)
            if (_should_check_verification_before_plan(store, task_id)
                    and request_verification(store, ids, task_id, report,
                                             evidence=conductor._kernel._evidence)):
                continue
            if execution_block_reason(store, task_id):
                break
            if wait_for_current_problem(conductor, task_id, allow_admitted_work=True):
                continue
            plan = conductor.plan_round(task_id)
            if not _continue_after_plan(conductor, task_id, plan, report):
                break
    except BaseException as error:
        conductor._kernel.interrupt_task(
            task_id,
            source='coordinator_interrupted',
            error_type=type(error).__name__,
            reason=str(error),
        )
        raise
    finally:
        conductor._kernel.drain_active(task_id)
    _publish_after_goal(conductor, task_id)
    return store.load_task(task_id).record.status == statuses.COMPLETED


def _publish_after_goal(conductor, task_id):
    from plumb.workflow.dag_engine import publish_dag_final_outputs

    store, ids, evidence = conductor._store, conductor._ids, conductor._kernel._evidence
    if evidence is None:
        return
    kinds = ('research_report_publication_failed', 'research_report_publication_succeeded')
    try:
        report = publish_dag_final_outputs(store=store, evidence=evidence, ids=ids, task_id=task_id)
    except Exception as error:
        with store.transaction() as transaction:
            _record(transaction, ids, task_id, kinds[0], reason=str(error),
                    error_type=type(error).__name__, original_goal_settlement_unchanged=True)
        return
    with store.transaction() as transaction:
        previous = next(iter(reversed(transaction.list_events(task_id, kinds=kinds))), None)
        if report is not None and previous and previous['kind'] == kinds[0]:
            _record(transaction, ids, task_id, kinds[1], recovered_failure_id=previous['id'],
                    original_goal_settlement_unchanged=True)


def _continue_after_plan(conductor, task_id, plan, report):
    store, kernel = conductor._store, conductor._kernel
    if plan.waiting:
        kernel.wait_for_activity(task_id)
        return True
    if plan.materialized:
        return True
    if plan.interrupted:
        return False
    if plan.execution_failed or plan.plan_rejected and not correction_pending(store, task_id):
        return _planning_execution_failed(
            conductor, task_id, plan, rejected=not plan.execution_failed,
            allow_admitted_work=True)
    if plan.rejected and correction_pending(store, task_id):
        return True  # Protocol correction need not wait for an unrelated expert.
    if not plan.plan_rejected and _verify_after_plan(
            store, conductor._ids, task_id, report, evidence=kernel._evidence):
        return True
    if block_material_gap(conductor, task_id):
        return False
    observed = dispatch_snapshot(conductor, store, task_id)
    if _dispatch_goal_work(conductor, task_id):
        return True
    if execution_block_reason(store, task_id):
        return False
    if kernel.has_active(task_id):
        kernel.wait_for_activity(task_id)
        return True
    if correction_pending(store, task_id):
        return True
    if plan.plan_rejected or not has_unplanned_notes(store, task_id):
        no_action(store, conductor._ids, task_id, plan, dispatch_current=lambda current:
                  dispatch_snapshot(conductor, current, task_id) == observed,
                  evidence=getattr(conductor._kernel, '_evidence', None))
    return True


def _prepare_iteration(conductor, task_id):
    if settle_verification(conductor._store, conductor._ids, task_id,
                           evidence=getattr(conductor._kernel, '_evidence', None)):
        return True
    ensure_preparation(conductor._store, conductor._ids, task_id)
    refresh_dependencies(conductor._store, task_id)
    conductor._advance_reforms(task_id)
    if hasattr(conductor, '_auto_dispatch_streaming_work'):
        conductor._auto_dispatch_streaming_work(task_id)
    return False


def _verify_after_plan(store, ids, task_id, report, *, evidence=None):
    # A Lead may have just consumed a clarification that delayed a returned verdict.
    return settle_verification(store, ids, task_id, evidence=evidence) or request_verification(
        store, ids, task_id, report, evidence=evidence)


def _admitted_work_remains(store, task_id):
    """Whether previously admitted work is still actionable under ordinary dependencies.

    Planning failure must fence new planning; it cannot retroactively revoke an admitted order.
    Use dispatch readiness and static-baseline obligations, but not the task's temporary planning
    state, so a rejected plan does not turn a control-plane defect into a research blocker.
    """
    return any(dispatch_ready(store, row.record)
               and not static_baseline_gap(store, task_id, candidate=row.record)
               for row in store.list_pending_work_orders(task_id))


def _planning_execution_failed(conductor, task_id, plan, *, rejected=False,
                               allow_admitted_work=False):
    """Turn a planning failure into either an actionable wait or a bounded task stop.

    The invariant is directional: the kernel may fence *new planning*, but it may not retroactively
    revoke already-admitted work. If such work remains, leave the task active and stop this goal
    loop after any active work settles; a new basis or explicit platform continuation reopens it.
    """
    store, kernel = conductor._store, conductor._kernel
    observed = conductor._planning_input_snapshot(store, task_id)
    if (_dispatch_goal_work(conductor, task_id)
            or conductor._planning_input_snapshot(store, task_id) != observed):
        return True
    active = kernel.has_active(task_id)
    problem = blocked_problem(store, task_id)
    if allow_admitted_work and dispatch_admitted_work(conductor, task_id, problem):
        return True
    if active or problem:
        # Keep the coordinator responsive to a new plan basis or explicit continuation.
        if wait_for_planning_input(conductor, task_id) or execution_block_reason(store, task_id):
            return True
        if active and rejected:
            return True  # New results may invalidate the rejected plan's correction basis.
    reason = 'Lead planning cannot continue; no work can proceed without a new plan. ' + plan.reason
    from plumb.workflow.conductor.limited_report import drive as drive_limited_report

    if drive_limited_report(conductor, task_id, reason=reason):
        return True
    audit = build_convergence_audit(store, task_id, plan=plan if hasattr(plan, 'materialized') else None)
    block(store, conductor._ids, task_id, reason, convergence_audit=audit)
    return False


def _dispatch_goal_work(conductor, task_id):
    from plumb.workflow.conductor.limited_report import drive as drive_limited_report

    if drive_limited_report(conductor, task_id):
        return True
    store, kernel = conductor._store, conductor._kernel
    conductor._supervise_active(task_id)
    if retry_requested(store, task_id):
        return False
    if (hasattr(conductor, '_dispatch_auto_fast_lane')
            and conductor._dispatch_auto_fast_lane(task_id, conductor._planning_input_snapshot(store, task_id))):
        return True
    if enabled(store, task_id) and _reformed_ready(conductor, store, task_id):
        outcome = conductor.dispatch_batch(task_id)
        return bool(outcome.completed) or wait_for_execution(conductor, task_id, outcome)
    observed = conductor._planning_input_snapshot(store, task_id)
    if _planning_required(store, task_id, evidence=getattr(conductor._kernel, '_evidence', None)) or unplanned_supervision(conductor, store, task_id):
        return False
    ready = any(dispatch_ready(store, work.record) for work in store.list_pending_work_orders(task_id))
    if not ready and blocked_problem(store, task_id):
        return False
    if not ready and not kernel.has_active(task_id):
        return False
    inputs, changed = _review_inputs(conductor, task_id)
    candidate_filter = None
    if review_before_plan(store, task_id, changed):
        outcome = conductor.dispatch_batch(task_id, before_plan_inputs=inputs)
        guard = lambda current, work: review_before_plan(current, task_id,
            conductor._planning_input_snapshot(current, task_id) - inputs, candidate=work)
        candidate_filter = guard
    else:
        verification = _requested_verification(store, task_id) if changed else None
        routine_env_delta = (
            bool(changed)
            and verification is None
            and hasattr(conductor, '_is_routine_active_environment_delta')
            and conductor._is_routine_active_environment_delta(task_id, changed, inputs)
        )
        benign_changed = routine_env_delta or (
            bool(changed) and verification is None
            and any(
                dispatch_ready(store, row.record)
                and _is_benign_zero_candidate_static_delta(
                    store, task_id, inputs | changed, inputs, row.record)
                for row in store.list_pending_work_orders(task_id)
            )
        )
        if (_planning_required(store, task_id, evidence=getattr(conductor._kernel, '_evidence', None))
                or unplanned_supervision(conductor, store, task_id)
                or changed and verification is None and not benign_changed):
            return False
        baseline = inputs if benign_changed else observed
        guard = lambda current, work: _goal_claim_allowed(
            conductor, current, task_id, work, baseline, verification)
        outcome = conductor.dispatch_batch(task_id, admission_guard=guard)
    if outcome.completed:
        # A submitted author delivery is provisional while its owned audit is pending.
        # An old completion can also share this round with a newly started host goal check.
        next_inputs, next_changed = _review_inputs(conductor, task_id)
        if review_before_plan(store, task_id, next_changed) or _requested_verification(store, task_id) is not None:
            return True
        if not (_planning_required(store, task_id, evidence=getattr(conductor._kernel, '_evidence', None))
                or unplanned_supervision(conductor, store, task_id)):
            return any(
                dispatch_ready(store, row.record)
                and _is_benign_zero_candidate_static_delta(
                    store, task_id, next_inputs | next_changed, next_inputs, row.record)
                for row in store.list_pending_work_orders(task_id)
            )
        return False
    return wait_for_execution(conductor, task_id, outcome, admission_guard=guard,
                              candidate_filter=candidate_filter)


def _reformed_ready(conductor, store, task_id):
    from plumb.workflow.dag_engine import should_yield_auto_verify_to_0day_closure

    now = conductor._kernel._clock.now()
    yield_auto = should_yield_auto_verify_to_0day_closure(store, task_id, now=now)
    return any(dispatch_ready(store, row.record)
               and not (yield_auto and conductor._is_kernel_auto_work(row.record))
               and not static_baseline_gap(store, task_id, candidate=row.record)
               and dispatch_guard(store, row.record, now=now)
               for row in store.list_pending_work_orders(task_id))


def _planning_required(store, task_id, *, evidence=None):
    return (retry_requested(store, task_id) or correction_pending(store, task_id) or pending_messages(store, task_id)
            or bool(routeable_gaps(store, task_id, exclude_observed_diagnosed=True))
            or has_unobserved_repair_candidates(store, task_id, evidence=evidence)
            or has_unplanned_environment(store, task_id)
            or (has_unplanned_notes(store, task_id) and not blocked_input_review(store, task_id)))


def _requested_verification(store, task_id):
    request = _latest_request(store, task_id)
    if request is None:
        return None
    stored = store.load_work_order(request['work_order_id'])
    if stored is None:
        return None
    work = stored.record
    if (work.task_id != task_id or work.status not in (statuses.PENDING, statuses.RUNNING)
            or work.inputs != tuple(request['inputs']) or work.acceptance != tuple(request['criteria'])):
        return None
    # This is the host's frozen independent check, not a claim that Lead read its inputs.
    # Epoch validity remains the settlement gate's responsibility.
    return work.work_order_id


def _is_benign_zero_candidate_static_delta(store, task_id, current, observed, candidate_work) -> bool:
    """Narrow 5-condition whitelist allowing admitted ordinary static work to keep filling
    concurrency slots when only a clean 0-candidate static audit settled (avoiding 1:1 Lead churn)."""
    if not observed <= current:
        return False
    delta = current - observed
    if not delta:
        return False
    if candidate_work is None or candidate_work.exit_review_for:
        return False
    if candidate_work.expert_id in ('report_writer', 'deployment_engineer'):
        return False
    if candidate_work.research_stage in ('host:goal_verification', 'host:limited_report', 'host:closure_report'):
        return False
    from plumb.contracts.io_registry import PortType
    from plumb.kernel.material_input_state import INFLIGHT_STATIC_WAIT
    from plumb.kernel.port_bus import (
        PACKET_ACCEPTED,
        is_static_candidate_producer,
        list_packets,
    )

    if any(not isinstance(item, tuple) or not item or item[0] != 'result' for item in delta):
        return False
    # If any waiting/pending report_writer is now ready to converge, hand back to Lead/report flow.
    for row in store.list_work_orders(task_id):
        wo = row.record
        if (wo.expert_id == 'report_writer' and not wo.exit_review_for
                and (wo.status == statuses.PENDING or wo.waiting_for == INFLIGHT_STATIC_WAIT)):
            return False

    accepted_static_by_wo: dict[str, list] = {}
    for pkt in list_packets(store, task_id, allow_provisional=False):
        if pkt.status == PACKET_ACCEPTED and pkt.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value:
            accepted_static_by_wo.setdefault(pkt.work_order_id, []).append(pkt)

    for item in delta:
        if len(item) < 3:
            return False
        wid = item[1]
        stored = store.load_work_order(wid)
        if stored is None:
            return False
        wo = stored.record
        if (wo.exit_review_for or wo.status != statuses.COMPLETED
                or not is_static_candidate_producer(wo.expert_id)
                or wo.expert_id in ('deployment_engineer', 'report_writer')):
            return False
        deliveries = store.list_deliveries_for_work_order(wid)
        latest = deliveries[-1] if deliveries else None
        if not latest or latest.get('disposition') != 'accepted':
            return False
        if 'accepted_with_gaps' in str(latest.get('reason') or '').lower():
            return False
        pkts = accepted_static_by_wo.get(wid, ())
        if not pkts:
            return False
        if any(int((p.summary_meta or {}).get('candidate_count', 0) or 0) > 0
               or bool((p.summary_meta or {}).get('point_ids')) for p in pkts):
            return False
    return True


def _goal_claim_allowed(conductor, store, task_id, work, observed, verification):
    if (_planning_required(store, task_id, evidence=getattr(conductor._kernel, '_evidence', None))
            or unplanned_supervision(conductor, store, task_id)):
        return False
    current = conductor._planning_input_snapshot(store, task_id)
    if current != observed:
        if verification is not None or not _is_benign_zero_candidate_static_delta(
                store, task_id, current, observed, work):
            return False
    return verification is None or work.work_order_id == verification == _requested_verification(store, task_id)


def _review_inputs(conductor, task_id):
    current = conductor._planning_input_snapshot(conductor._store, task_id)
    plan = latest_plan(conductor._store, task_id)
    observed = result_inputs((plan or {}).get('work_results', {}))
    inputs = (frozenset(item for item in current if item[0] != 'result')
              - unplanned_supervision(conductor, conductor._store, task_id)) | observed
    return inputs, current - inputs


def _events(store, task_id, kind):
    from plumb.kernel.store import list_task_events

    return list_task_events(store, task_id, kinds=(kind,))


def _epoch(store, task_id):
    resumed = sum(bool(row.get('resumed')) for row in _events(store, task_id, 'recovery'))
    # Advice invalidates an older verification even though blind reviewers never read its claims.
    notes = [row for row in store.list_decisions(task_id, author='operator')
             if row.get('by') == 'operator' and row.get('note')]
    return resumed + len(notes) + len(_shared_messages(store, task_id))


def _shared_messages(store, task_id):
    # Addressed expert messages retain their audience; shared user constraints apply to
    # fresh goal acceptance even after the planner has acknowledged their delivery.
    return [row for _, row, _ in store._repo.list_collection('conversation_messages', task_id=task_id)
            if row['role'] == 'user' and row.get('agent_id') is None and row.get('audience') != 'lead']


def _operator_notes(store, task_id):
    return [row['note'] for row in store.list_decisions(task_id, author='operator')
            if row.get('by') == 'operator' and row.get('note') and row.get('audience') != 'lead'] + [
                row['text'] for row in _shared_messages(store, task_id)]


def _record(store, ids, task_id, kind, **body):
    identifier = ids.mint('evt')
    store.append_event(identifier, {'id': identifier, 'task_id': task_id, 'kind': kind,
                                    'simulation': True, **body})


def _latest_request(store, task_id):
    requests = _events(store, task_id, REQUESTED)
    return requests[-1] if requests else None


def build_convergence_audit(store, task_id: str, plan=None) -> dict:
    """Summarize why the claimable queue is empty without equating empty queue with exhausted research."""
    from plumb.kernel.external_input import (
        SCOPE_CONTROLLER_CONFIG_OPTIONAL,
        pending_requests,
        work_external_input_scope,
    )
    from plumb.kernel.port_bus import build_planner_view

    orders = [row.record for row in store.list_work_orders(task_id)]
    reused_ids = set(getattr(plan, 'reused', ()) or ()) if plan is not None else set()
    materialized_ids = list(getattr(plan, 'materialized', ()) or ()) if plan is not None else []
    rejected_verdicts = list(getattr(plan, 'rejected', ()) or ()) if plan is not None else []

    illegal_proposals = [
        {
            'profile_id': v.proposal.profile_id,
            'work_order_id': v.proposal.work_order_id,
            'replacement_of': v.proposal.replacement_of,
            'reason': v.reason,
        }
        for v in rejected_verdicts
    ]
    if not illegal_proposals:
        for dec in reversed(store.list_decisions(task_id)):
            if (
                dec.get('disposition') == 'accepted'
                and dec.get('work_order_id')
                and dec.get('action_kind') != 'reuse_existing_work'
                and dec.get('state_changed', True)
            ):
                break
            if dec.get('disposition') == 'rejected' and dec.get('profile_id'):
                illegal_proposals.append({
                    'profile_id': dec.get('profile_id', ''),
                    'decision_id': dec.get('decision_id', ''),
                    'reason': dec.get('reason', ''),
                })
                if len(illegal_proposals) >= 5:
                    break

    from plumb.contracts.deployment_policy import lead_managed
    from plumb.contracts.environment import DYNAMIC_EXPERTS, ENVIRONMENT_EXPERTS, environment_for
    from plumb.contracts.io_registry import PLANE_RESEARCH_DAG
    from plumb.contracts.plan import ProposedWorkOrder
    from plumb.kernel.environment_dispatch import dispatch_block_reason
    from plumb.kernel.limited_report import is_blocked_snapshot_work
    from plumb.kernel.port_publication import has_port_bus
    from plumb.kernel.records import WorkOrder
    from plumb.kernel.runtime_prerequisites import pending_gap_requests
    from plumb.kernel.vuln_ledger import ACTIVE_LEDGER_STATES, VULN_LEDGER
    from plumb.kernel.work_replacement import replacements
    from plumb.workflow.environment import proposal_reason

    pending_ext = pending_requests(store, task_id)
    replaced_sources = set(replacements(store, task_id)) if hasattr(store, '_repo') else set()
    existing_unclaimable_work = []
    for wo in orders:
        if (
            wo.exit_review_for
            or is_blocked_snapshot_work(wo)
            or wo.work_order_id in replaced_sources
            or wo.status not in (statuses.WAITING, statuses.BLOCKED, statuses.PAUSED)
        ):
            continue
        row = {
            'work_order_id': wo.work_order_id,
            'expert_id': wo.expert_id,
            'status': wo.status,
            'waiting_for': wo.waiting_for,
            'reused_noop': wo.work_order_id in reused_ids and not materialized_ids,
        }
        if wo.status == statuses.WAITING and wo.waiting_for == 'external_input' and wo.work_order_id in pending_ext:
            scope_info = work_external_input_scope(store, task_id, wo.work_order_id)
            row['dependency_scope'] = scope_info['dependency_scope']
            row['linked_prerequisite_ids'] = list(scope_info.get('linked_prerequisite_ids') or ())
        existing_unclaimable_work.append(row)

    independently_executable_branches: list[str] = []
    degraded_fallback_eligible = False
    port_bus_task = hasattr(store, '_repo') and has_port_bus(store, task_id)
    view_resolved_ok = not port_bus_task
    ready_ports: dict = {}
    verification_queue: list = []
    coverage_gaps: list[dict] = []
    if port_bus_task:
        try:
            view = build_planner_view(store, task_id, planes=(PLANE_RESEARCH_DAG,))
            if isinstance(view, dict):
                view_resolved_ok = True
                candidates: list[str] = []
                for key in ('spine_next', 'ready_experts', 'recommended_rce_specialists'):
                    for eid in (view.get(key) or ()):
                        if isinstance(eid, str) and eid and eid not in candidates:
                            candidates.append(eid)
                ready_ports = view.get('ready_ports') or {}
                verification_queue = list(view.get('verification_queue') or ())
                coverage_gaps = [g for g in (view.get('coverage_gaps') or ()) if isinstance(g, dict)]
                has_bootstrap_ports = bool(
                    PortType.EXTRACTED_TREE.value in ready_ports
                    or PortType.RUNTIME_ENV_STATE.value in ready_ports
                )
                bootstrap_enrichment = {'predeploy_planner'}
                gap_requested_experts: set[str] = set()
                for gap in coverage_gaps:
                    owner = gap.get('owner')
                    if isinstance(owner, str) and owner:
                        for tok in owner.split('|'):
                            tok = tok.strip()
                            if tok and tok != 'controller_config':
                                gap_requested_experts.add(tok)
                    for sugg in (gap.get('suggested_experts') or ()):
                        if isinstance(sugg, str) and sugg:
                            gap_requested_experts.add(sugg)
                if view.get('condition_blocked_board'):
                    gap_requested_experts.add('cred_config_hunter')
                enrichment = (view.get('on_demand_enrichment') or {}).get('experts') or ()
                for eid in enrichment:
                    if not isinstance(eid, str) or not eid or eid in candidates:
                        continue
                    if has_bootstrap_ports:
                        if eid not in gap_requested_experts:
                            continue
                    elif eid in bootstrap_enrichment or candidates:
                        continue
                    candidates.append(eid)
                # Exclude experts that already have an active non-terminal work order,
                # non-discovery reporting/review roles, and experts that already completed
                # without being reopened by spine_next, an open coverage_gap, or a newer
                # substantive upstream PortPacket (e.g. late RestoredSourceTree / RouteRegistry).
                from plumb.workflow.conductor import gate as conductor_gate

                spine_next_set = {eid for eid in (view.get('spine_next') or ()) if isinstance(eid, str)}
                active_eids = {
                    wo.expert_id for wo in orders
                    if not wo.exit_review_for and not is_blocked_snapshot_work(wo)
                    and wo.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING)
                }
                latest_completed_by_eid: dict[str, WorkOrder] = {}
                for wo in orders:
                    if (
                        wo.exit_review_for
                        or is_blocked_snapshot_work(wo)
                        or wo.work_order_id in replaced_sources
                        or wo.status != statuses.COMPLETED
                    ):
                        continue
                    prev = latest_completed_by_eid.get(wo.expert_id)
                    if prev is None or conductor_gate._id_seq(wo.work_order_id) >= conductor_gate._id_seq(prev.work_order_id):
                        latest_completed_by_eid[wo.expert_id] = wo
                non_discovery_eids = frozenset({
                    'report_writer', 'report_compliance',
                    'review_falsifier', 'review_reanalyst', 'review_attack_validator',
                    'review_merge_auditor',
                })
                env_state = environment_for(store, task_id) if hasattr(store, '_repo') else None
                for eid in candidates:
                    if eid in active_eids or eid in non_discovery_eids:
                        continue
                    latest_done = latest_completed_by_eid.get(eid)
                    if (
                        latest_done is not None
                        and eid not in spine_next_set
                        and eid not in gap_requested_experts
                        and not conductor_gate._has_new_upstream_packet(
                            store, task_id, latest_done,
                            ProposedWorkOrder(profile_id=eid, goal='audit-probe', priority=0),
                        )
                    ):
                        continue
                    if env_state is not None and not lead_managed(env_state):
                        purpose = (
                            'environment' if eid in ENVIRONMENT_EXPERTS
                            else 'dynamic' if eid in DYNAMIC_EXPERTS
                            else 'static'
                        )
                        syn_prop = ProposedWorkOrder(profile_id=eid, goal='audit-probe', priority=0, purpose=purpose)
                        syn_work = WorkOrder(
                            'wo-audit-probe', task_id, 'audit-probe', (), eid,
                            research_stage='lab:' + purpose,
                        )
                        if proposal_reason(store, env_state, syn_prop) or dispatch_block_reason(store, syn_work):
                            continue
                    independently_executable_branches.append(eid)
                degraded_fallback_eligible = any(
                    isinstance(gap, dict) and gap.get('type') == 'code_restoration_degraded'
                    for gap in (view.get('coverage_gaps') or ())
                ) and PortType.STATIC_CANDIDATE_BUNDLE.value not in ready_ports
        except Exception:
            independently_executable_branches = []
            view_resolved_ok = False

    no_proposal = (
        plan is not None
        and not materialized_ids
        and not reused_ids
        and not rejected_verdicts
    )
    all_ext_optional = bool(pending_ext) and all(
        work_external_input_scope(store, task_id, wid).get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL
        for wid in pending_ext
    )
    has_active_research_work = any(
        not wo.exit_review_for
        and not is_blocked_snapshot_work(wo)
        and wo.status in (statuses.PENDING, statuses.RUNNING)
        for wo in orders
    )
    no_required_unclaimable = all(
        row.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL
        for row in existing_unclaimable_work
    )
    no_active_control_fault = (
        blocked_problem(store, task_id) is None
        and not pending_gap_requests(store, task_id)
    )
    has_unsettled_vuln = False
    if hasattr(store, '_repo'):
        for _, row, _ in store._repo.list_collection(VULN_LEDGER, task_id=task_id):
            if isinstance(row, dict) and row.get('state') in ACTIVE_LEDGER_STATES:
                has_unsettled_vuln = True
                break
    structural_gap_types = frozenset({
        'interface_coverage',
        'verification_condition',
        'runtime_environment',
        'restoration_carriers',
    })
    has_open_structural_gap = any(
        g.get('type') in structural_gap_types
        or (g.get('type') == 'code_restoration_incomplete' and not all_ext_optional)
        for g in coverage_gaps
    )
    if port_bus_task:
        has_research_baseline = (
            (PortType.EXTRACTED_TREE.value in ready_ports or PortType.RESTORED_SOURCE_TREE.value in ready_ports)
            and any(
                pt in ready_ports
                for pt in (
                    PortType.STATIC_CANDIDATE_BUNDLE.value,
                    PortType.DYNAMIC_VERIFICATION_SET.value,
                    PortType.VERIFIED_EXPLOIT_SET.value,
                )
            )
            and not verification_queue
        )
    else:
        has_research_baseline = any(
            not wo.exit_review_for
            and not is_blocked_snapshot_work(wo)
            and wo.expert_id not in ENVIRONMENT_EXPERTS
            and wo.expert_id not in ('report_writer', 'report_compliance', 'extractor')
            and wo.status == statuses.COMPLETED
            for wo in orders
        )
    exhaustion_proven = bool(
        view_resolved_ok
        and not independently_executable_branches
        and not degraded_fallback_eligible
        and not has_active_research_work
        and no_required_unclaimable
        and no_active_control_fault
        and has_research_baseline
        and not has_unsettled_vuln
        and not has_open_structural_gap
    )
    return {
        'no_proposal': no_proposal,
        'illegal_proposals': illegal_proposals,
        'existing_unclaimable_work': existing_unclaimable_work,
        'independently_executable_branches': independently_executable_branches,
        'degraded_fallback_eligible': degraded_fallback_eligible,
        'all_external_waits_controller_config_optional': all_ext_optional,
        'exhaustion_proven': exhaustion_proven,
    }


def no_action(store, ids, task_id, plan, *, dispatch_current=None, evidence=None):
    with store.transaction() as transaction:
        if execution_block_reason(transaction, task_id):
            return
        if input_wait_reason(transaction, task_id):
            return
        if correction_pending(transaction, task_id):
            return
        if (not plan.plan_rejected and not plan.execution_failed
                and not results_observed(transaction, task_id, lead_session_id=plan.lead_session_id)):
            return  # A result settled during this Lead reply still needs normal planning.
        if dispatch_current is not None and not dispatch_current(transaction):
            return  # A new result, claim opportunity or input supersedes the empty round.
        if any(row.record.task_id == task_id for row in transaction.list_inflight_sessions()):
            return
        # A reply can arrive after the caller checked the completed plan but before this lock.
        if has_unplanned_notes(transaction, task_id) and not blocked_input_review(transaction, task_id):
            return
        gap_rows = routeable_gaps(transaction, task_id)
        basis = _no_action_basis(transaction, task_id, gap_rows)
        prior = _events(transaction, task_id, 'goal_no_action')
        audit = build_convergence_audit(transaction, task_id, plan=plan)
        # Never inject free-text LLM plan.narrative into host blocking reasons; keep factual state only.
        reasons = [verdict.reason for verdict in plan.rejected]
        if plan.reason:
            reasons.append(plan.reason)
        if plan.reused and not plan.materialized:
            reused_states = []
            for wid in plan.reused:
                loaded_wo = transaction.load_work_order(wid)
                if loaded_wo is not None:
                    wo = loaded_wo.record
                    reused_states.append(
                        f'{wid}({wo.expert_id}:{wo.status}'
                        + (f'/{wo.waiting_for}' if wo.waiting_for else '') + ')'
                    )
            if reused_states:
                reasons.append(
                    '复用既有工单身份未解除等待，当前无可领取执行工单：' + ', '.join(reused_states)
                )
        reasons.extend(active_wait_reasons(transaction, task_id))
        reason = '; '.join(dict.fromkeys(reasons)) or 'Lead provided no admissible next work.'
        lead_narrative = str(getattr(plan, 'narrative', '') or '').strip()
        from plumb.kernel.external_input import (
            SCOPE_CONTROLLER_CONFIG_OPTIONAL,
            pending_requests,
            work_external_input_scope,
        )

        if gap_rows:
            if any(row['basis'] == basis for row in prior):
                _block_or_report(transaction, ids, task_id, evidence, 'Lead repeatedly failed to route an actionable '
                      'runtime prerequisite gap. ' + reason,
                      lead_narrative=lead_narrative, convergence_audit=audit)
                return
            _record(transaction, ids, task_id, 'goal_no_action', basis=basis,
                    convergence_audit=audit,
                    reason=reason + ' Lead must assign each unassigned runtime prerequisite gap '
                    'to an authorized internal expert, or explain a concrete external requirement.')
            return
        pending_ext = pending_requests(transaction, task_id)
        if pending_ext:
            all_optional_config = all(
                work_external_input_scope(transaction, task_id, wid).get('dependency_scope')
                == SCOPE_CONTROLLER_CONFIG_OPTIONAL
                for wid in pending_ext
            )
            executable_branches = audit.get('independently_executable_branches') or []
            if all_optional_config and executable_branches and not any(row['basis'] == basis for row in prior):
                _record(
                    transaction, ids, task_id, 'goal_no_action', basis=basis,
                    convergence_audit=audit,
                    reason=(
                        reason
                        + ' Waiting work only lacks optional local controller preparation_tools '
                          '(blocker_scope=controller_config); PortBus degraded fallback onto '
                          'EXTRACTED_TREE is active. Do NOT reuse the waiting work order as a no-op; '
                          'dispatch independently executable branches now: '
                        + ', '.join(executable_branches[:6])
                    ),
                )
                return
            repair = unassociated_repair_reason(transaction, task_id, evidence=evidence)
            prefix = repair or (
                '本地控制面可选准备工具未配置（controller_config），且当前未派发其他独立可执行分支；原验收尚未通过。'
                if all_optional_config else '等待用户补充外部条件；原验收尚未通过。'
            )
            _block_or_report(transaction, ids, task_id, evidence, prefix + reason,
                  lead_narrative=lead_narrative, convergence_audit=audit)
            return
        if any(row['basis'] == basis for row in prior):
            _block_or_report(transaction, ids, task_id, evidence, 'Goal remains unverified and no new executable action '
                  'or original evidence was provided. ' + reason,
                  lead_narrative=lead_narrative, convergence_audit=audit)
            return
        branch_hint = (
            ' Independently executable branches available: '
            + ', '.join(audit['independently_executable_branches'][:6]) + '.'
            if audit.get('independently_executable_branches') else ''
        )
        _record(transaction, ids, task_id, 'goal_no_action', basis=basis,
                convergence_audit=audit,
                reason=reason + branch_hint
                + ' Lead stop is advisory; propose work to resolve the original criteria '
                'or identify the exact missing permission/material. Completion requires independent acceptance.')


def _no_action_basis(store, task_id, gap_rows):
    from plumb.kernel.research_admission import research_admission_waits

    basis = {'inputs': list(raw_inputs(store, task_id)), 'epoch': _epoch(store, task_id),
             'runtime_gaps': sorted(row['gap_id'] for row in gap_rows)}
    if results := result_inputs(work_results(store, task_id)):
        # Failed/provisional deliveries are planning feedback, never verification evidence.
        # Omit the empty set so historical empty bases retain their finite stop behavior.
        basis['results'] = [list(row) for row in sorted(results)]
    if admission := research_admission_waits(store, task_id):
        basis['admission'] = admission
    return basis


def _block_or_report(store, ids, task_id, evidence, reason, **details):
    from plumb.kernel.limited_report import ensure_request

    if ensure_request(store, ids, evidence, task_id, reason):
        return True
    block(store, ids, task_id, reason, **details)
    return False


def block(store, ids, task_id, reason, *, lead_narrative: str = '', convergence_audit: dict | None = None):
    block_task(store, ids, task_id, reason, lead_narrative=lead_narrative,
               convergence_audit=convergence_audit)


def active_wait_reasons(store, task_id):
    """Return current waiting/blocking reasons, excluding explicitly replaced contracts.

    A blocked source work order is retained as evidence after its replacement exists. Its old
    failure remains available in history; the current explanation names the successor.
    This projection does not change dispatch or acceptance decisions.
    """
    from plumb.kernel.work_replacement import replacements
    from plumb.kernel.research_admission import research_admission_waits

    replaced_sources = set(replacements(store, task_id))
    reasons = [
        row.record.wait_reason
        for row in store.list_work_orders(task_id)
        if row.record.work_order_id not in replaced_sources
        and row.record.status in (statuses.WAITING, statuses.BLOCKED)
        and row.record.wait_reason
    ]
    reasons.extend(row['admission']['reason'] for row in research_admission_waits(store, task_id)
                   if row['work_order_id'] not in replaced_sources)
    return list(dict.fromkeys(reasons))


def distinct_proposals(store, task_id, verdicts, *, resolver_consumers=None):
    from plumb.kernel.store import list_task_events

    epoch = _epoch(store, task_id)
    basis = _proposal_basis(store, task_id)
    admit_events = list_task_events(store, task_id, kinds=('work_admitted', 'goal_work_admitted'))
    admitted = [row['proposal'] for row in admit_events
                if row.get('kind') in ('work_admitted', 'goal_work_admitted')
                if row['epoch'] == epoch and _unchanged_admission(store, row, basis)]
    outcomes, active = [], []
    for proposal_index, verdict in enumerate(verdicts):
        if verdict.disposition != ACCEPTED or verdict.proposal.work_order_id:
            outcomes.append(verdict)
            continue
        proposal = _proposal_identity(verdict.proposal)
        conflict = active_conflict(
            store, task_id, verdict.proposal, active,
            resolver_consumers=(resolver_consumers or {}).get(proposal_index, frozenset()),
        )
        if proposal in admitted:
            verdict = ProposalVerdict(
                verdict.proposal,
                REJECTED,
                'This exact work was already admitted; address its feedback '
                'with a distinct investigation instead of repeating it.',
                benign_redundant=True,
            )
        elif conflict:
            verdict = ProposalVerdict(verdict.proposal, REJECTED, conflict, benign_redundant=True)
        else:
            admitted.append(proposal)
            active.append(verdict.proposal)
        outcomes.append(verdict)
    return outcomes


def _proposal_identity(proposal):
    return {key: value for key, value in proposal.as_dict().items()
            if key not in ('priority', 'work_order_id', 'independent_reason')}


def record_admitted(store, ids, task_id, work_order_id, proposal):
    _record(store, ids, task_id, 'work_admitted', work_order_id=work_order_id,
            proposal=_proposal_identity(proposal), epoch=_epoch(store, task_id),
            basis=_proposal_basis(store, task_id), independent_reason=proposal.independent_reason)


def _proposal_basis(store, task_id):
    state = environment_for(store, task_id)
    environment = None if state is None else {
        key: state.get(key) for key in ('material', 'material_ready', 'material_preparation',
                                      'plan', 'compatibility', 'deployment_failure')}
    if environment is not None:
        environment['ready'] = state['status'] == 'ready'
    return {'environment': _observation_basis(environment), 'originals': list(raw_inputs(store, task_id))}


def _observation_basis(environment):
    if environment is None:
        return None
    facts = dict(environment)
    # A checkpoint generation labels when a fact was recorded, not new research evidence.
    # Keep changed checks, outcomes and original evidence IDs, including on legacy admissions.
    for field in ('compatibility', 'deployment_failure'):
        value = environment.get(field)
        facts[field] = {key: item for key, item in value.items() if key != 'generation'} if value else value
    return facts


def _unchanged_admission(store, admitted, basis):
    work = store.load_work_order(admitted['work_order_id']).record
    # Additional observations never justify redoing completed work. A previously blocked
    # investigation may become executable after material preparation or new accepted originals.
    previous = admitted.get('basis', basis)
    previous = {**previous, 'environment': _observation_basis(previous.get('environment'))}
    return work.status != statuses.BLOCKED or previous == basis


def goal_brief(store, task_id):
    task = store.load_task(task_id).record
    if not task.goal_criteria:
        return []
    return [
        'goal_contract: ' + json.dumps({'criteria': list(task.goal_criteria)}, ensure_ascii=False),
        'goal_contract: Original user criteria cannot be removed, weakened or replaced by subtask '
        'criteria. Work until independent host acceptance. Ordinary coverage and your stop '
        'recommendation never complete this goal. Stop only to request acceptance or describe a '
        'concrete permission/material blocker. Produce distinct, evidence-backed next investigations.',
        f'goal_contract: {REVIEWER} may be dispatched by Lead for independent B-class blind '
        'replay of exploits/PoCs in the DAG pipeline; terminal host goal acceptance still runs '
        'after convergence.',
    ]
