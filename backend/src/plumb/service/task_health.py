"""Pure read-only 3D progress, 4-way settlement, and workflow health projection (F01-F08).

Reads stored facts only; never alters scheduling, admission, or acceptance verdicts and never
infers negative vulnerability results or unverified cleanup confirmation.
"""

from __future__ import annotations

from collections import Counter

from plumb.contracts.environment import ENVIRONMENT_EXPERTS
from plumb.contracts.io_registry import PortType
from plumb.kernel import statuses
from plumb.kernel.limited_report import (
    CLOSURE_STAGE,
    PURPOSE_CLOSURE_REPORT,
    STAGE as LIMITED_REPORT_STAGE,
    current as limited_request_current,
    is_blocked_snapshot_work,
    requests as limited_report_requests,
    settlement as limited_report_settlement,
)
from plumb.kernel.port_bus import PACKET_ACCEPTED, VULN_LEDGER, list_packets
from plumb.kernel.vuln_ledger import (
    POSITIVE_LEDGER_STATES,
    STATE_CONDITION_BLOCKED,
    STATE_NOT_REPRODUCED,
    STATE_REFUTED,
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    STATE_WITHDRAWN,
)
from plumb.workflow.conductor.planning_status import blocked_problem, historical_planning_faults

_REPORTING_EXPERTS = frozenset({'report_writer', 'report_compliance'})
_SPINE_STAGES = (
    (PortType.PRODUCT_REPORT_BUNDLE.value, 'report_reviewed'),
    (PortType.VERIFIED_EXPLOIT_SET.value, 'poc_verified'),
    (PortType.AGGREGATED_CHAIN_SET.value, 'chained'),
    (PortType.ATTACK_CHAIN_SET.value, 'chained'),
    (PortType.DYNAMIC_VERIFICATION_SET.value, 'dynamically_probed'),
    (PortType.STATIC_CANDIDATE_BUNDLE.value, 'static_audited'),
    (PortType.ROUTE_REGISTRY.value, 'routes_mapped'),
    (PortType.RESTORED_SOURCE_TREE.value, 'restored'),
    (PortType.EXTRACTED_TREE.value, 'extracted'),
    (PortType.RUNTIME_ENV_STATE.value, 'deployment_ready'),
)


def _is_reporting_work(work) -> bool:
    return bool(
        work.exit_review_for
        or is_blocked_snapshot_work(work)
        or work.research_stage in (CLOSURE_STAGE, 'host:goal_verification')
        or work.expert_id in _REPORTING_EXPERTS
    )


def _wo_seq(work_order_id: str) -> int:
    parts = str(work_order_id or '').rsplit('-', 1)
    try:
        return int(parts[-1])
    except (ValueError, IndexError):
        return 0


def _spine_stage(accepted_ports: set[str], environment: dict | None, research_works: list) -> str:
    for port_name, stage_label in _SPINE_STAGES:
        if port_name in accepted_ports:
            return stage_label
    if isinstance(environment, dict):
        if environment.get('service_ready'):
            return 'deployment_ready'
        if environment.get('status') in ('planned', 'running', 'observed'):
            return 'deploying'
    if any(w.expert_id in ENVIRONMENT_EXPERTS and w.status in (statuses.PENDING, statuses.RUNNING)
           for w in research_works):
        return 'deploying'
    return 'unobserved'


def _has_own_pending_cleanup(cleanup_pending, task_id: str | None = None) -> bool:
    """Return True only when THIS task owns unconfirmed cleanup (never for pure ``dependency_only=True``)."""
    if not isinstance(cleanup_pending, dict):
        return False
    ops = cleanup_pending.get('operations') or ()
    if task_id is not None and any(
        isinstance(op, dict) and op.get('task_id') == task_id and op.get('cleanup_confirmed') is not True
        for op in ops
    ):
        return True
    if cleanup_pending.get('dependency_only'):
        return False
    if cleanup_pending.get('blocked') or cleanup_pending.get('session_ids'):
        return True
    for op in ops:
        if not isinstance(op, dict):
            continue
        if task_id is not None and op.get('task_id') not in (None, task_id):
            continue
        if op.get('cleanup_confirmed') is not True:
            return True
    return False


def _settlement_cleanup(store, task_id, *, execution=None, constrained=None, evidence=None) -> dict:
    has_inflight = any(
        row.record.task_id == task_id for row in store.list_inflight_sessions()
    ) if hasattr(store, 'list_inflight_sessions') else False
    cleanup_pending = (execution or {}).get('cleanup')
    if _has_own_pending_cleanup(cleanup_pending, task_id):
        return {
            'status': 'unconfirmed',
            'cleanup_confirmed': False,
            'scope': 'recorded_execution_resources',
            'untracked_remote_applications': 'unknown',
        }
    if hasattr(store, '_repo'):
        from plumb.workflow.report_cleanup import recorded_cleanup

        cl = recorded_cleanup(store, evidence, task_id)
        confirmed = cl['cleanup_confirmed']
        status = cl['status']
        if has_inflight and confirmed is True:
            confirmed = None
            status = 'unknown'
        if (
            status == 'unknown'
            and evidence is None
            and not has_inflight
            and isinstance(constrained, dict)
            and isinstance(constrained.get('cleanup'), dict)
        ):
            c_cl = constrained['cleanup']
            return {
                'status': c_cl.get('status', 'unknown'),
                'cleanup_confirmed': c_cl.get('cleanup_confirmed'),
                'scope': c_cl.get('scope', 'recorded_execution_resources'),
                'untracked_remote_applications': c_cl.get('untracked_remote_applications', 'unknown'),
            }
        return {
            'status': status,
            'cleanup_confirmed': confirmed,
            'scope': cl['scope'],
            'untracked_remote_applications': cl['untracked_remote_applications'],
        }
    if not has_inflight and isinstance(constrained, dict) and isinstance(constrained.get('cleanup'), dict):
        cl = constrained['cleanup']
        return {
            'status': cl.get('status', 'unknown'),
            'cleanup_confirmed': cl.get('cleanup_confirmed'),
            'scope': cl.get('scope', 'recorded_execution_resources'),
            'untracked_remote_applications': cl.get('untracked_remote_applications', 'unknown'),
        }
    return {
        'status': 'unknown',
        'cleanup_confirmed': None,
        'scope': 'recorded_execution_resources',
        'untracked_remote_applications': 'unknown',
    }


def _terminal_classification(task_status: str, *, goal_verified: bool, exhaustion_proven,
                             planning: dict | None, blockers: list[dict],
                             execution_failures: list[dict],
                             cleanup_blocked: bool = False) -> str:
    if task_status == statuses.COMPLETED and goal_verified:
        return 'goal_achieved'
    if task_status == statuses.COMPLETED:
        return 'completed_unverified'
    if task_status in (statuses.PAUSED, statuses.PAUSING):
        if cleanup_blocked or any(
            f.get('retry_state') not in ('resolved', 'superseded') for f in execution_failures
        ):
            return 'cleanup_blocked'
        return 'paused'
    if task_status in (statuses.CANCELLED, statuses.CANCELLING):
        return 'cancelled'
    if task_status not in (statuses.BLOCKED, statuses.FAILED):
        return 'running'
    if planning and planning.get('state') == 'blocked':
        if planning.get('failure_kind') in ('empty_model_output', 'malformed_model_output'):
            return 'model_output_fault'
        return 'internal_fault'
    if any(f.get('retry_state') not in ('resolved', 'superseded') for f in execution_failures):
        return 'internal_fault'
    if exhaustion_proven is True:
        return 'blocked_exhausted'
    if any(b.get('code') == 'external_input' or b.get('category') in (
        'external_input', 'operator_control', 'controller_config_optional',
    ) for b in blockers):
        return 'waiting_external'
    return 'blocked_unexhausted'


def _zero_days_exported_count(zero_day_outputs) -> int:
    if isinstance(zero_day_outputs, dict):
        if isinstance(zero_day_outputs.get('finding_count'), int):
            return max(0, zero_day_outputs['finding_count'])
        findings = zero_day_outputs.get('findings')
        return len(findings) if isinstance(findings, (list, tuple)) else 0
    if isinstance(zero_day_outputs, (list, tuple, set)):
        return len(zero_day_outputs)
    return 0


def build_task_observability(
    store,
    task_id: str,
    *,
    execution: dict | None = None,
    environment: dict | None = None,
    current_blockers: list[dict] | None = None,
    constrained_report: dict | None = None,
    convergence_audit: dict | None = None,
    goal: dict | None = None,
    stage_deliveries_rows: list[dict] | None = None,
    publication: dict | None = None,
    zero_day_outputs: dict | list[dict] | None = None,
    evidence=None,
) -> dict:
    """Compute orthogonal 3D progress, 4-way settlement, and workflow health diagnostics."""
    task = store.load_task(task_id).record
    all_orders = [row.record for row in store.list_work_orders(task_id)]
    orders_by_id = {w.work_order_id: w for w in all_orders}
    research_orders = [w for w in all_orders if not _is_reporting_work(w)]
    reporting_orders = [w for w in all_orders if _is_reporting_work(w)]

    # Axis 1: System activity (Lead vs research expert vs report/review + full lab operation counts)
    sessions = [row for _, row, _ in store._repo.list_collection('sessions', task_id=task_id)] if hasattr(store, '_repo') else []
    lead_sessions = 0
    research_sessions = 0
    report_review_sessions = 0
    active_sessions = 0
    for s in sessions:
        if s.get('status') == statuses.SESSION_RUNNING:
            active_sessions += 1
        if s.get('role') == 'lead':
            lead_sessions += 1
            continue
        wo = orders_by_id.get(s.get('work_order_id', ''))
        if wo is not None and _is_reporting_work(wo):
            report_review_sessions += 1
        else:
            research_sessions += 1

    lab_counts = {'total': 0, 'succeeded': 0, 'failed': 0, 'cancelled': 0, 'running': 0}
    if hasattr(store, '_repo'):
        for _, op, _ in store._repo.list_collection('lab_operations', task_id=task_id):
            lab_counts['total'] += 1
            st = str(op.get('status') or '')
            if st in lab_counts:
                lab_counts[st] += 1

    # Axis 2: Work / DAG spine progress
    accepted_packets = [
        pkt for pkt in list_packets(store, task_id, allow_provisional=False)
        if pkt.status == PACKET_ACCEPTED
    ] if hasattr(store, '_repo') else []
    accepted_ports = sorted({pkt.port_type for pkt in accepted_packets})
    accepted_port_set = set(accepted_ports)
    non_env_research = [w for w in research_orders if w.expert_id not in ENVIRONMENT_EXPERTS]
    executed_non_env = [w for w in non_env_research if w.attempts > 0]
    executed_any_research = [w for w in research_orders if w.attempts > 0]
    executed_any_research.sort(key=lambda w: _wo_seq(w.work_order_id))
    last_executed = None
    if executed_any_research:
        w = executed_any_research[-1]
        last_executed = {
            'work_order_id': w.work_order_id,
            'expert_id': w.expert_id,
            'status': w.status,
            'attempts': w.attempts,
        }
    from plumb.kernel.store import list_task_events
    from plumb.kernel.work_replacement import replacements

    superseded = set(replacements(store, task_id)) if hasattr(store, '_repo') else set()
    need_zd_events = not (isinstance(zero_day_outputs, dict) and isinstance(zero_day_outputs.get('retracted'), list))
    obs_kinds = (
        ('exploratory_wait_closed_on_goal_verified', 'zero_day_exported', 'zero_day_retracted')
        if need_zd_events
        else ('exploratory_wait_closed_on_goal_verified',)
    )
    obs_events = list_task_events(store, task_id, kinds=obs_kinds)
    closed_exploratory = {
        row['work_order_id']
        for row in obs_events
        if isinstance(row, dict)
        and row.get('kind') == 'exploratory_wait_closed_on_goal_verified'
        and row.get('work_order_id')
    }
    abnormal_cancelled_orders = [
        w.work_order_id
        for w in all_orders
        if w.status == statuses.CANCELLED
        and not w.exit_review_for
        and w.research_stage != LIMITED_REPORT_STAGE
        and w.work_order_id not in closed_exploratory
        and w.work_order_id not in superseded
    ]
    waiting_unexecuted = [
        w.work_order_id for w in research_orders
        if w.work_order_id not in superseded and w.status == statuses.WAITING and w.attempts == 0
    ]
    waiting_by_expert = Counter(
        w.expert_id for w in research_orders
        if w.work_order_id not in superseded and w.status == statuses.WAITING and w.attempts == 0
    )

    # Axis 3: Original Goal progress (orthogonal 5-stage funnel, backwards-compatible)
    vuln_rows = [
        row for _, row, _ in store._repo.list_collection(VULN_LEDGER, task_id=task_id)
        if isinstance(row, dict)
    ] if hasattr(store, '_repo') else []
    dynamic_confirmed = sum(1 for r in vuln_rows if r.get('state') in POSITIVE_LEDGER_STATES)
    pending_candidates = sum(
        1 for r in vuln_rows
        if r.get('state') in (STATE_STATIC_CANDIDATE, STATE_VERIFYING)
    )
    excluded_candidates = sum(
        1 for r in vuln_rows
        if r.get('state') in (STATE_NOT_REPRODUCED, STATE_REFUTED, STATE_WITHDRAWN)
    )
    refuted_candidates = sum(
        1 for r in vuln_rows if r.get('state') == STATE_REFUTED
    )
    condition_blocked_candidates = sum(
        1 for r in vuln_rows if r.get('state') == STATE_CONDITION_BLOCKED
    )
    if isinstance(zero_day_outputs, dict) and isinstance(zero_day_outputs.get('retracted'), list):
        retracted_zero_days = len(zero_day_outputs['retracted'])
    elif obs_events:
        from plumb.workflow.dag_engine import _active_zero_day_outputs

        retracted_zero_days = len(_active_zero_day_outputs(store, task_id, events=obs_events).get('retracted') or ())
    else:
        retracted_zero_days = 0
    agg_chain_pkts = [
        p for p in accepted_packets
        if p.port_type == PortType.AGGREGATED_CHAIN_SET.value
    ]
    raw_chain_pkts = [
        p for p in accepted_packets
        if p.port_type == PortType.ATTACK_CHAIN_SET.value
    ]
    chain_source_pkts = agg_chain_pkts if agg_chain_pkts else raw_chain_pkts
    attack_chains = sum(
        int((p.summary_meta or {}).get('chain_count', 0) or 0)
        for p in chain_source_pkts
    )
    verified_pocs = sum(
        int((p.summary_meta or {}).get('poc_count', 0) or 0)
        for p in accepted_packets
        if p.port_type == PortType.VERIFIED_EXPLOIT_SET.value
    )
    if goal is None and task.goal_criteria:
        from plumb.workflow.conductor.goal_acceptance import goal_summary

        goal = goal_summary(store, task_id)
    goal_verified = bool((goal or {}).get('verified'))
    exhaustion_proven = (
        convergence_audit.get('exhaustion_proven')
        if isinstance(convergence_audit, dict) and 'exhaustion_proven' in convergence_audit
        else None
    )

    progress_axes = {
        'activity': {
            'lead_sessions': lead_sessions,
            'research_sessions': research_sessions,
            'report_review_sessions': report_review_sessions,
            'active_sessions': active_sessions,
            'lab_operations': lab_counts,
        },
        'work': {
            'completed_ports': accepted_ports,
            'spine_stage': _spine_stage(accepted_port_set, environment, research_orders),
            'research_work_counts': dict(Counter(w.status for w in research_orders)),
            'reporting_work_counts': dict(Counter(w.status for w in reporting_orders)),
            'executed_research_work_orders': len(executed_non_env),
            'waiting_unexecuted_work_orders': waiting_unexecuted,
            'abnormal_cancelled_work_orders': abnormal_cancelled_orders,
            'last_executed_work_order': last_executed,
        },
        'goal': {
            'verified': goal_verified,
            'static_candidates': len(vuln_rows),
            'pending_candidates': pending_candidates,
            'excluded_candidates': excluded_candidates,
            'refuted_candidates': refuted_candidates,
            'condition_blocked_candidates': condition_blocked_candidates,
            'dynamic_confirmed': dynamic_confirmed,
            'attack_chains': attack_chains,
            'verified_pocs': verified_pocs,
            'zero_days_exported': _zero_days_exported_count(zero_day_outputs),
            'retracted_zero_days': retracted_zero_days,
            'exhaustion_proven': exhaustion_proven,
        },
    }

    # Four-way orthogonal settlement summary (F07)
    from plumb.kernel.report_closure import report_state

    rstate = report_state(store, task_id) if hasattr(store, '_repo') else {}
    formal_delivery_id = rstate.get('delivery_id') or rstate.get('author_delivery_id')
    rstatus = str(rstate.get('status') or '')
    if rstate.get('reviewed') or rstatus == 'independently_reviewed':
        formal_status = 'reviewed'
    elif rstatus == 'author_accepted_unreviewed' or (
        formal_delivery_id and rstate.get('current', True) and rstatus != 'stale'
    ):
        formal_status = 'present_unreviewed'
    elif rstatus == 'stale' or formal_delivery_id:
        formal_status = 'stale'
    else:
        formal_status = 'absent'

    limited_delivery_id = None
    limited_current = False
    limited_output_dir = None
    if stage_deliveries_rows:
        for row in reversed(stage_deliveries_rows):
            if row.get('publication_scope') == 'limited_report':
                limited_delivery_id = row.get('delivery_id')
                limited_current = True
                limited_output_dir = row.get('directory')
                break
    if limited_delivery_id is None and hasattr(store, '_repo'):
        for req in reversed(limited_report_requests(store, task_id)):
            if req.get('purpose') == PURPOSE_CLOSURE_REPORT:
                continue
            settled = limited_report_settlement(store, req)
            if settled and settled.get('state') == 'accepted':
                limited_delivery_id = settled.get('delivery_id')
                limited_current = limited_request_current(store, req)
                if limited_delivery_id and getattr(store, 'sessions_root', None):
                    loaded = store._repo.load('deliveries', limited_delivery_id)
                    if loaded and isinstance(loaded[0], dict) and loaded[0].get('session_id'):
                        sid = loaded[0]['session_id']
                        limited_output_dir = str(
                            (store.sessions_root / task.product_id / task_id / sid / f'out-{sid}').resolve()
                        )
                break

    settlement = {
        'original_goal': {
            'status': 'verified' if goal_verified else 'unverified',
            'verified': goal_verified,
            'delivery_id': (goal or {}).get('verification_delivery_id'),
            'assessment_status': (goal or {}).get('assessment_status', 'pending'),
        },
        'formal_report': {
            'status': formal_status,
            'delivery_id': formal_delivery_id,
            'publication_status': (publication or {}).get('status', 'not_evaluated'),
        },
        'blocked_snapshot': {
            'status': (
                'present' if (limited_delivery_id and limited_current)
                else 'stale' if limited_delivery_id
                else 'absent'
            ),
            'acceptance_effect': 'none',
            'delivery_id': limited_delivery_id,
            'current': limited_current,
            **({'output_directory': limited_output_dir} if limited_output_dir else {}),
        },
        'cleanup': _settlement_cleanup(
            store, task_id, execution=execution, constrained=constrained_report, evidence=evidence,
        ),
    }

    # Health diagnostics & warnings (F08 + F04 + F05 + F06)
    planning = blocked_problem(store, task_id) if hasattr(store, '_repo') else None
    hist_faults = historical_planning_faults(store, task_id) if hasattr(store, '_repo') else []
    blockers = list(current_blockers or ())
    exec_failures = list((execution or {}).get('failures') or ())
    warnings: list[dict] = []

    if lead_sessions >= 6 and lead_sessions > max(1, research_sessions) * 4:
        warnings.append({
            'code': 'control_plane_spin',
            'severity': 'warn',
            'message': f'Lead 与研究专家会话比偏高（{lead_sessions}:{research_sessions}），控制面存在高频重规划。',
        })
    if (isinstance(environment, dict) and environment.get('service_ready')
            and len(executed_non_env) == 0 and waiting_unexecuted):
        warnings.append({
            'code': 'zero_research_execution',
            'severity': 'warn',
            'message': (
                f'部署已就绪，但非环境研究专家尚未执行（等待未执行工单：'
                f'{", ".join(waiting_unexecuted)}）。'
            ),
        })
    dup_experts = sorted(eid for eid, cnt in waiting_by_expert.items() if cnt >= 2)
    if dup_experts:
        warnings.append({
            'code': 'duplicate_waiting_work_orders',
            'severity': 'warn',
            'message': f'存在重复的未执行等待工单（{", ".join(dup_experts)}）。',
        })
    if planning and planning.get('failure_kind') == 'empty_model_output':
        warnings.append({
            'code': 'active_empty_model_output',
            'severity': 'error',
            'message': f'Lead 会话 {planning.get("session_id")} 正常退出但未输出有效结构化内容（空响应）。',
        })
    elif planning and planning.get('failure_kind') == 'malformed_model_output':
        warnings.append({
            'code': 'active_malformed_model_output',
            'severity': 'error',
            'message': f'Lead 会话 {planning.get("session_id")} 输出的 JSON 损坏且格式修复无法证明内容保留。',
        })
    if hist_faults:
        latest_hist = hist_faults[-1]
        warnings.append({
            'code': 'historical_planning_fault_resolved',
            'severity': 'info',
            'message': (
                f'历史规划故障 {latest_hist.get("session_id") or "lead"} '
                f'（{latest_hist.get("failure_kind")}）已解除。'
            ),
        })

    cleanup_blocked = (
        _has_own_pending_cleanup((execution or {}).get('cleanup'), task_id)
        or settlement['cleanup'].get('status') == 'unconfirmed'
    )
    unresolved_exec_failures = [
        f for f in exec_failures
        if isinstance(f, dict) and f.get('retry_state') not in ('resolved', 'superseded')
    ]
    if cleanup_blocked:
        warnings.append({
            'code': 'cleanup_unconfirmed',
            'severity': 'error',
            'message': '存在未确认的远端实验节点清理回执，任务保持挂起等待清理核对与环境复验。',
        })
    elif unresolved_exec_failures and task.status in (statuses.PAUSING, statuses.PAUSED):
        warnings.append({
            'code': 'paused_with_execution_failure',
            'severity': 'warn',
            'message': '任务在存在未解决执行故障时暂停，恢复前需先核对执行与清理状态。',
        })

    terminal_class = _terminal_classification(
        task.status,
        goal_verified=goal_verified,
        exhaustion_proven=exhaustion_proven,
        planning=planning,
        blockers=blockers,
        execution_failures=exec_failures,
        cleanup_blocked=cleanup_blocked,
    )
    if task.status in (statuses.BLOCKED, statuses.FAILED) or cleanup_blocked:
        health_state = 'blocked'
    elif any(w['severity'] in ('warn', 'error') for w in warnings):
        health_state = 'stalled' if (active_sessions == 0 and waiting_unexecuted) else 'warning'
    else:
        health_state = 'healthy'

    return {
        'progress_axes': progress_axes,
        'settlement': settlement,
        'health': {
            'state': health_state,
            'terminal_classification': terminal_class,
            'warnings': warnings,
        },
        'historical_planning_faults': hist_faults,
    }


def usage_by_role(store, task_id: str, usage_map: dict | None) -> dict | None:
    """Split observed token/session usage honestly into Lead vs Expert/Review roles."""
    if not usage_map or not hasattr(store, '_repo'):
        return None
    roles_by_session = {
        row['session_id']: ('lead' if row.get('role') == 'lead' else 'expert')
        for _, row, _ in store._repo.list_collection('sessions', task_id=task_id)
    }
    buckets = {
        'lead': {'sessions': 0, 'observed_total_tokens': 0, 'incomplete_sessions': 0,
                 'unknown_sessions': 0, 'complete': True},
        'expert': {'sessions': 0, 'observed_total_tokens': 0, 'incomplete_sessions': 0,
                   'unknown_sessions': 0, 'complete': True},
    }
    for sid, rec in usage_map.items():
        bucket = buckets[roles_by_session.get(sid, 'expert')]
        bucket['sessions'] += 1
        in_tok = getattr(rec, 'input_tokens', None)
        out_tok = getattr(rec, 'output_tokens', None)
        complete = bool(getattr(rec, 'complete', False))
        if in_tok is None and out_tok is None:
            bucket['unknown_sessions'] += 1
            bucket['complete'] = False
        else:
            bucket['observed_total_tokens'] += int(in_tok or 0) + int(out_tok or 0)
            if not complete:
                bucket['incomplete_sessions'] += 1
                bucket['complete'] = False
    return buckets
