"""User-facing research records, read from delivery verdicts and host checkpoints."""

from collections import Counter

from plumb.contracts.environment import environment_for, work_purpose
from plumb.contracts.deployment_policy import isolated_planning, lead_managed, policy_for
from plumb.kernel import statuses
from plumb.kernel.limited_report import is_blocked_snapshot_work
from plumb.service.progress import _work_stage, delivery_observations
from plumb.service.work_status import current_delivery, outstanding_work, unresolved_delivery, helper_facts_available
from plumb.kernel.work_replacement import replacements
from plumb.service.execution_progress import execution_progress
from plumb.service.readiness_result import verification_summary
from plumb.service.research_start import research_start_summary
from plumb.service.work_execution import work_execution_context


def research_summary(store, task_id, *, execution=None):
    execution = execution or work_execution_context(store, task_id)
    task = execution['task']
    latest = store.latest_deliveries_for_task(task_id)
    results, unresolved, outstanding = [], [], []
    environment_deliveries = []
    adaptive = lead_managed({'deployment_policy': policy_for(store, task_id)})
    work_orders, historical_reviews = _current_work(store, task_id, latest)
    blocked_snapshot_ids = {
        row.record.work_order_id for row in work_orders
        if is_blocked_snapshot_work(row.record)
    }
    blocked_snapshot_family = blocked_snapshot_ids | {
        row.record.work_order_id for row in work_orders
        if row.record.exit_review_for in blocked_snapshot_ids
    }
    successors = replacements(store, task_id)
    failures = {row['work_order_id']: row for row in execution['failures']
                if row['retry_state'] not in ('resolved', 'superseded')}
    for stored in work_orders:
        work = stored.record
        delivery = current_delivery(work, latest.get(work.work_order_id))
        observed = delivery_observations(delivery)
        preparation = work_purpose(work) == 'environment' and not adaptive
        is_snapshot_work = work.work_order_id in blocked_snapshot_family
        is_exit_review = bool(work.exit_review_for)
        if not preparation and not is_snapshot_work and not is_exit_review and observed.get('observations'):
            results.append({'work_order_id': work.work_order_id, 'expert_id': work.expert_id,
                            'findings': observed['observations'], 'evidence_ids': observed['evidence_ids']})
        if (not preparation and not is_snapshot_work
                and not (is_exit_review and work.status == statuses.COMPLETED)
                and work.work_order_id not in successors):
            unresolved.extend(unresolved_delivery(work, delivery))
        elif (preparation and delivery and work.work_order_id not in successors
              and not helper_facts_available(store, work)):
            environment_deliveries.append((work, delivery))
        if work.status in ('pending', 'waiting', 'paused', 'blocked', 'running'):
            outstanding.append(outstanding_work(store, work, delivery, stage=_work_stage(work),
                failure=failures.get(work.work_order_id), successor=successors.get(work.work_order_id), execution=execution))
    environment = _environment(store, task_id, environment_deliveries, unresolved)
    if failures:
        unresolved = [reason for reason in unresolved if not (
            reason.startswith('Task is ') and reason.endswith('; execution is stopped.'))]
    from plumb.workflow.constrained_state import blocking_state
    from plumb.workflow.conductor.planning_status import historical_planning_faults

    blocking = blocking_state(store, task_id)
    constrained_summary = _constrained_summary(store, task_id, task, blocking)
    audit = _convergence_audit(store, task_id, task, constrained_summary)
    return {'objective': task.goal, 'task_status': task.status, 'results': results,
            'research_start': research_start_summary(store, task_id),
            'execution_progress': execution_progress(store, task_id, states=execution['operation_states']),
            'unresolved': list(dict.fromkeys(unresolved)), 'outstanding': outstanding, 'environment': environment,
            'historical_reviews': historical_reviews,
            'historical_planning_faults': historical_planning_faults(store, task_id),
            'current_blockers': blocking['current_blockers'], 'continuation': blocking['continuation'],
            'report_publication': blocking['report_publication'],
            'work_order_counts': dict(Counter(row.record.status for row in work_orders)),
            'blockers': [row for row in outstanding if row['phase'] in ('blocked', 'failed', 'format_blocked')],
            **({'convergence_audit': audit} if audit is not None else {}),
            **({'constrained_report': constrained_summary} if constrained_summary else {})}


def _current_work(store, task_id, latest):
    from plumb.workflow.constrained_state import current_work

    return current_work(store, task_id, latest)


def _constrained_summary(store, task_id, task, blocking):
    if task.status not in (
        statuses.BLOCKED, statuses.PAUSED, statuses.PAUSING, statuses.CANCELLED, statuses.CANCELLING,
    ):
        return None
    snapshot = None
    for event in store.list_events(
        task_id,
        kinds=('constrained_report_published', 'recovery', 'task.resumed', 'task_resumed'),
    ):
        kind = event.get('kind')
        if kind in ('task.resumed', 'task_resumed') or (kind == 'recovery' and event.get('resumed') is True):
            snapshot = None
        elif kind == 'constrained_report_published':
            snapshot = event
    if snapshot is None:
        return None
    keys = ('report_path', 'coverage_limits_path', 'continuation_contract_path', 'completed_ports',
            'report_kind', 'acceptance_effect', 'formal_report_review_status', 'original_goal_achieved',
            'formal_report_writer_delivery_id', 'cleanup', 'convergence_audit')
    return {**{key: snapshot[key] for key in keys if key in snapshot}, **blocking,
            'report_kind': 'host_constrained_snapshot', 'acceptance_effect': 'none',
            'artifact_snapshot_current': snapshot.get('state_basis') == blocking}


def _convergence_audit(store, task_id, task, constrained_summary):
    if isinstance(constrained_summary, dict) and isinstance(constrained_summary.get('convergence_audit'), dict):
        return constrained_summary['convergence_audit']
    if task.status not in (
        statuses.BLOCKED, statuses.PAUSED, statuses.PAUSING, statuses.CANCELLED, statuses.CANCELLING,
    ):
        return None
    for dec in reversed(store.list_decisions(task_id)):
        if isinstance(dec.get('convergence_audit'), dict):
            return dict(dec['convergence_audit'])
    from plumb.workflow.conductor.goal import build_convergence_audit

    return build_convergence_audit(store, task_id)


def _environment(store, task_id, deliveries, unresolved):
    environment = environment_for(store, task_id)
    if not environment:
        return None
    if lead_managed(environment) and environment['status'] == 'unobserved':
        return None
    unresolved.extend(environment.get('blockers', []))
    ready = environment['status'] == 'ready'
    if not ready and deliveries:
        latest = max(deliveries, key=lambda row: int(row[1]['delivery_id'].removeprefix('del-')))
        unresolved.extend(unresolved_delivery(*latest))
    material_ready = bool(environment['material_ready'])
    runtime_env_published = ready
    from plumb.kernel.port_publication import has_port_bus

    use_port_bus = lead_managed(environment) or isolated_planning(environment) or has_port_bus(store, task_id)
    if use_port_bus:
        from plumb.contracts.io_registry import PortType
        from plumb.kernel.port_bus import PACKET_ACCEPTED, list_packets

        accepted_packets = [
            pkt for pkt in list_packets(store, task_id, allow_provisional=False)
            if pkt.status == PACKET_ACCEPTED
        ]
        if not material_ready:
            material_ready = any(
                pkt.port_type in (PortType.EXTRACTED_TREE.value, PortType.RESTORED_SOURCE_TREE.value)
                for pkt in accepted_packets
            )
        if not runtime_env_published:
            runtime_env_published = any(
                pkt.port_type == PortType.RUNTIME_ENV_STATE.value
                for pkt in accepted_packets
            )
    reverify = (
        {'needs_reverify': True, 'invalidated_reason': environment.get('invalidated_reason')}
        if environment.get('needs_reverify') and not ready else {}
    )
    return {**{key: environment[key] for key in ('stage', 'status', 'blockers')},
            'material_ready': material_ready, 'service_ready': ready,
            **({'runtime_env_published': runtime_env_published} if use_port_bus else {}),
            **reverify,
            **({'lead_managed': True} if lead_managed(environment) else {}),
            **verification_summary(environment), **_deployment(environment)}


def _deployment(environment):
    policy = environment.get('deployment_policy')
    if not policy:
        return {}
    # Lead-managed plan details follow the original expert contract, not a host blueprint schema.
    blueprint = {} if lead_managed(environment) else (environment.get('plan') or {}).get('isolation_blueprint', {})
    carrier = blueprint.get('carrier')
    if not carrier and isolated_planning(environment):
        service_probe = ((environment.get('verification') or {}).get('checks') or {}).get('service')
        if isinstance(service_probe, dict) and service_probe.get('container'):
            carrier = 'container'
    return {'deployment': {'allowed_modes': policy['allowed_modes'],
                          'research_order': policy['research_order'],
                          **({'orchestration': 'lead'} if lead_managed(environment) else {}),
                          'selected_carrier': carrier,
                          'selected_machine_ref': blueprint.get('selected_machine_ref'),
                          'spec_recorded': bool(environment.get('deployment_spec'))}}
