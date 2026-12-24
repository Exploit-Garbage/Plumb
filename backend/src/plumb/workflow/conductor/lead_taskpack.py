"""Assemble the Lead's compact TaskPack (<15 KiB with all 67 experts mounted)."""

import json

from plumb.contracts.budget import Budget
from plumb.contracts.deployment_policy import lead_managed
from plumb.contracts.environment import environment_for
from plumb.contracts.host_tools import capability_brief, grant_for
from plumb.contracts.research_experts import dispatchable_experts, task_dispatchable_roster
from plumb.contracts.research_target import target_ref
from plumb.contracts.scheduling import SchedulingPolicy
from plumb.contracts.taskpack import Capability, TaskPack
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.taskpack_builder import find_expert_entry, read_must_read
from plumb.persistence.leader_inputs import list_leader_inputs
from plumb.persistence.supervision import context_line
from plumb.workflow.conductor.external_input import input_brief
from plumb.workflow.conductor.goal import REVIEWER, goal_brief
from plumb.workflow.conductor.lead_context import history_lines, operator_notes, work_state_line
from plumb.workflow.conductor.lead_knowledge import role_lines
from plumb.workflow.conductor.leader_inputs import leader_input_lines
from plumb.workflow.conductor.research_contract import research_lines

CONDUCTOR_EXPERT_ID = 'conductor'

_PLAN_CONTRACT_LINES = (
    'plan_contract: return strict plan/v1 JSON: {"next_work_orders":[{"profile_id":"<dispatchable_profile_ids>",'
    '"goal":"...","priority":1,"acceptance":["..."],"depends_on":[]}],"stop_recommendation":false,"progress_narrative":"..."}.',
    'plan_contract: use declared plan/v1 keys only (no invented keys like progress_note). Optional fields '
    '(targets, operation, purpose, work_order_id, independent_reason, replacement_of, replacement_reason, '
    'rebind_dependents, material_requirements, production_kind, port_bindings, materials_index, '
    'input_resolutions, repair_resolutions, gap_assignments, environment_responsibilities, runtime_gap_resolutions) '
    'default cleanly when omitted; expert_id is accepted as an alias for profile_id.',
    'plan_contract: deploy-first when live deploy is needed (deployment_engineer->extractor->code_restorer->'
    'api_extractor->vuln_*+cred_config_hunter+sca_analyst+free_auditor(on-demand)->dynamic_prober->chain_analyst->poc_author->review_attack_validator->report_writer).',
    'plan_contract: omit material_requirements unless binding target/prereq material; request_id and source_refs are mutually exclusive.',
    'plan_contract: follow port_planner_view (spine_next->recommended_rce_specialists+static_sweep; skip completed_singleton_ports, '
    'stack_mismatch, waiting_experts & degraded_experts; Stages 1-4 serial, bypassing Stage 3 on code_restoration_degraded; '
    'Stage 5 breadth-first static sweep: proactively roll unrun applicable specialists from static_sweep.unrun/handoff_unrun/signals '
    '(incl. cred_config_hunter, vuln_crypto_misuse, vuln_file_access, sca_analyst & vuln_*) before locking all slots into a single non-RCE thread; '
    'on_demand_enrichment gap-only; keep acceptance to 1-3 goal-level criteria; never solo-reuse WAITING orders).',
    'plan_contract: keep STATIC_CANDIDATE/CONDITION_BLOCKED/NOT_REPRODUCED/REFUTED distinct (never call CONDITION_BLOCKED or NOT_REPRODUCED falsified); '
    'track coverage_gaps & completed_audits (require independent_reason delta before re-auditing); dispatch report_writer when verification settles at 0 confirmed.',
    'plan_contract: zero execution authority — propose work orders only; write progress_narrative in user language.',
)


def lead_brief(
    store, task_id: str, *, roster: tuple[str, ...] = (), plan_contract: bool = True, notes=None,
    host_capabilities=True, scheduling=None, leader_inputs=None, expert_roles=(), evidence=None,
    supervision_now=None, supervision_interval_s=None, supervision_context=None,
) -> tuple[str, ...]:
    """Project compact Task & PortBus readiness facts for Conductor."""
    task = store.load_task(task_id).record
    notes = operator_notes(store, task_id) if notes is None else notes
    ledger = BudgetLedger.from_dict(store.load_budget(task_id)[0], task.budget)
    lines = [
        f'task_goal: {task.goal}',
        f'target_ref: {target_ref(store, task_id)}',
        f'authorization_scope: {task.scope}',
        f'mode: {task.mode}',
        f'authorized_read_roots: {list(task.read_roots)}',
    ]
    if task.lab_observation is not None:
        lines.append('authorized_lab_observation: ' + json.dumps(task.lab_observation, ensure_ascii=False))
    lines.extend(_budget_accounting(task.budget, ledger))
    lines.extend(_concurrency_policy(scheduling or SchedulingPolicy()))
    lines.append('dispatchable_profile_ids: ' + json.dumps(list(roster), ensure_ascii=False))
    lines.extend(expert_roles)
    if plan_contract:
        lines.extend(_plan_contract_lines(grant_for(store, task_id)))
        if _should_project_exit_contracts(store, task_id, expert_roles):
            lines.append(_EXPERT_DEGRADATION_CONTRACTS)
        lines.extend(research_lines(store, task_id))
    lines.extend(f'operator_note: {note}' for note in notes)
    if leader_inputs is None:
        leader_inputs = list_leader_inputs(store, task_id)
    lines.extend(leader_input_lines([row for row in leader_inputs if row['status'] in ('queued', 'assessed')]))
    lines.extend(goal_brief(store, task_id))
    lines.extend(history_lines(store, task_id, notes=notes, evidence=evidence))
    lines.append(work_state_line(store, task_id))
    lines.extend(_supervision_lines(store, task_id, supervision_now, supervision_interval_s, supervision_context))
    lines.extend(input_brief(store, task_id, evidence=evidence))
    if host_capabilities:
        lines.extend(capability_brief(store, task_id))
        if state := environment_for(store, task_id):
            lines.append('environment_state: ' + json.dumps(state, ensure_ascii=False))
    return tuple(lines)


def _supervision_lines(store, task_id, now, interval_s, snapshot):
    return (
        'runtime_supervision_policy: Interim stage reports are unverified status updates; '
        'retain healthy work with next_work_orders=[] unless new facts or blockers require routing.',
        context_line(store, task_id, now, interval_s, snapshot=snapshot),
    )


_EXPERT_DEGRADATION_CONTRACTS = (
    'expert_exit_contracts: '
    + json.dumps({
        'code_restorer': 'unrestored primary=>partial/blocked (javap!=source_text); missing controller cfr/ilspy=>PortBus degrades to EXTRACTED_TREE (advance api_extractor+vuln_*)',
        'deployment_engineer': 'single deployment_result.json+live access; no cfr/ilspy; owns recovery without env_doctor',
        'waiting_orders': 'solo reuse never clears external_input; advance ready branches or wait with []',
    }, ensure_ascii=False, separators=(',', ':'))
)


def _should_project_exit_contracts(store, task_id: str, expert_roles) -> bool:
    for line in (expert_roles or ()):
        if not isinstance(line, str) or not line.startswith('port_planner_view: '):
            continue
        try:
            view = json.loads(line.removeprefix('port_planner_view: '))
        except ValueError:
            continue
        if view.get('degraded_experts') or view.get('waiting_experts'):
            return True
        if any(
            isinstance(g, dict) and g.get('type') == 'code_restoration_degraded'
            for g in (view.get('coverage_gaps') or ())
        ):
            return True
        if (
            'ProductReportBundle' not in (view.get('completed_singleton_ports') or {})
            and set(view.get('spine_next') or ()).intersection(('code_restorer', 'deployment_engineer'))
        ):
            return True
    return any(
        row.record.status == 'waiting' and not row.record.exit_review_for
        for row in store.list_work_orders(task_id)
    )


def _plan_contract_lines(grant):
    if not lead_managed(grant):
        return _PLAN_CONTRACT_LINES
    return (
        *_PLAN_CONTRACT_LINES,
        'plan_contract: lower priority numbers dispatch first among ready DAG nodes; '
        'declare explicit depends_on only for true data dependencies.',
    )


def build_lead_taskpack(
    report: dict, *, task_id: str, lead_session_id: str, store, notes=None,
    host_capabilities=True, scheduling=None, leader_inputs=None, evidence=None,
    supervision_now=None, supervision_interval_s=None, supervision_context=None,
) -> TaskPack:
    """Build the conductor's compact TaskPack for one planning round."""
    entry = find_expert_entry(report, CONDUCTOR_EXPERT_ID)
    task = store.load_task(task_id).record
    ledger = BudgetLedger.from_dict(store.load_budget(task_id)[0], task.budget)
    grant = grant_for(store, task_id) or {}
    roster = task_dispatchable_roster(
        report,
        goal=task.goal,
        goal_criteria=task.goal_criteria,
        goal_reviewer=REVIEWER,
    )
    return TaskPack(
        task_id=task_id,
        work_order_id=lead_session_id,
        goal=task.goal,
        inputs=lead_brief(
            store, task_id, roster=roster, notes=notes,
            host_capabilities=host_capabilities, scheduling=scheduling,
            leader_inputs=leader_inputs,
            expert_roles=role_lines(report, roster, store=store, task_id=task_id),
            evidence=evidence,
            supervision_now=supervision_now,
            supervision_interval_s=supervision_interval_s,
            supervision_context=supervision_context,
        ),
        capability=Capability(
            expert_id=CONDUCTOR_EXPERT_ID,
            must_read=read_must_read(entry),
        ),
        budget=Budget.from_dict(ledger.remaining()),
        acceptance=(),
        scope=task.scope,
        mode=task.mode,
        network_access=grant.get('network_access', False),
        lab_observation=task.lab_observation,
    )


def _concurrency_policy(policy: SchedulingPolicy) -> tuple[str, ...]:
    return (
        f'concurrency_policy: max_inflight={policy.max_inflight}, '
        f'max_inflight_per_task={policy.max_inflight_per_task}',
    )


def _budget_accounting(cap: Budget | None, ledger: BudgetLedger) -> tuple[str, ...]:
    observed = ledger.observed_usage()
    return (
        'usage_accounting: uncapped=true, observed=' + json.dumps(observed, ensure_ascii=False),
    )


def _dispatchable_roster(report: dict, *, goal_mode: bool = False) -> tuple[str, ...]:
    return dispatchable_experts(report, goal_mode=goal_mode, goal_reviewer=REVIEWER)
