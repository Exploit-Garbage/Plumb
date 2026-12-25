"""Human-facing projections of messages and receipts; rendering never changes task verdicts."""

import json
from dataclasses import dataclass, field, replace
import threading
from plumb.cli.i18n import is_en, tr
from plumb.cli.leader_inputs import leader_input_text
from plumb.cli.streaming_text import body_fragments, fragments, object_start, without_fence
from plumb.contracts.ui_stream import NATIVE_TEXT_FORMATS
from plumb.executor.structured_output import parse_object_with_span
from plumb.cli.cleanup_display import cleanup_text, display_status, display_work_status
from plumb.cli.delivery_display import (
    delivery_text, extract_zero_day_findings, goal_check_text, publication_text,
    stage_delivery_text, zero_day_text,
)
from plumb.cli.usage_display import usage_text
from plumb.cli.planning_display import planning_text


STATUS_LABELS = {
    'running': '研究中', 'pending': '等待中', 'completed': '已完成', 'blocked': '已阻塞',
    'pausing': '正在暂停并清理', 'paused': '已暂停', 'cancelling': '正在停止并清理',
    'cancelled': '已停止', 'failed': '执行失败', 'draft': '新会话', 'idle': '等待输入',
    'waiting': '等待前置条件', 'planned': '已安排', 'ready': '已就绪', 'static_only': '仅静态研究',
    'reviewing': '等待独立审核', 'format_repair': '等待交付纠正', 'format_blocked': '交付格式阻塞',
    'format_repair_running': '正在纠正交付',
    'replaced': '已有显式替代工单', 'observed': '观察已记录', 'unobserved': '尚未观察',
    'stage_recorded': '前置事实已取得，专家报告仍须验收',
    'cleanup_pending': '清理待确认',
    'host_control': '等待内部协调条件解除',
}
STATUS_LABELS_EN = {
    'running': 'Running', 'pending': 'Pending', 'completed': 'Completed', 'blocked': 'Blocked',
    'pausing': 'Pausing & Cleaning Up', 'paused': 'Paused', 'cancelling': 'Stopping & Cleaning Up',
    'cancelled': 'Stopped', 'failed': 'Failed', 'draft': 'New Session', 'idle': 'Ready',
    'waiting': 'Waiting on Prerequisites', 'planned': 'Planned', 'ready': 'Ready', 'static_only': 'Static Only',
    'reviewing': 'Awaiting Independent Review', 'format_repair': 'Awaiting Format Repair', 'format_blocked': 'Format Blocked',
    'format_repair_running': 'Repairing Format',
    'replaced': 'Superseded', 'observed': 'Observed', 'unobserved': 'Unobserved',
    'stage_recorded': 'Stage Recorded (Report Pending)',
    'cleanup_pending': 'Cleanup Unconfirmed',
    'host_control': 'Awaiting Host Coordination',
}


def status_label(status):
    if is_en():
        return STATUS_LABELS_EN.get(status, status or 'Ready')
    return STATUS_LABELS.get(status, status or '等待输入')


def runtime_text(frame):
    text = frame.get('text', '')
    if frame.get('kind') != 'status' or frame.get('item_id') or frame.get('item'):
        return text
    if is_en():
        labels_en = {
            'inProgress': 'Model is replying.',
            'completed': 'Model reply turn finished; delivery & Goal verdicts come from task reports.',
            'failed': 'Model execution failed.',
            'interrupted': 'Model turn interrupted.',
        }
        return labels_en.get(text, text)
    labels = {'inProgress': '本轮模型正在回复。',
              'completed': '本轮模型回复已结束；交付与目标验收以任务报告为准。',
              'failed': '本轮模型执行失败。', 'interrupted': '本轮模型已中断。'}
    return labels.get(text, text)


def agent_name(agent):
    label = agent.get('label')
    if label and label != agent['expert_id']:
        if not is_en() or all(ord(ch) < 0x4E00 or ord(ch) > 0x9FFF for ch in str(label)):
            return label
    return expert_title(agent['expert_id'])


def expert_title(identifier):
    if is_en():
        names_en = {
            'conductor': 'Plumb', 'predeploy_planner': 'Setup Planner',
            'deployment_engineer': 'Lab Deployer', 'env_doctor': 'Env Doctor',
            'surface_mapper': 'Surface Mapper', 'extractor': 'Extractor',
            'api_extractor': 'API Mapper', 'arch_analyst': 'Arch Analyst',
            'dynamic_prober': 'Live Prober', 'review_reanalyst': 'Independent Reviewer',
            'vuln_sqli': 'SQLi Analyst', 'auth_auditor': 'Auth Auditor',
            'cred_config_hunter': 'Cred & Config Analyst', 'sca_analyst': 'SCA Analyst',
        }
        name = names_en.get(identifier)
        return f'{name} ({identifier})' if name and identifier != 'conductor' else name or identifier
    names = {'conductor': 'Plumb', 'predeploy_planner': '材料与安装规划专家',
             'deployment_engineer': '部署专家', 'env_doctor': '环境诊断专家',
             'surface_mapper': '攻击面专家', 'extractor': '材料提取专家',
             'api_extractor': '接口分析专家',
             'dynamic_prober': '动态验证专家', 'review_reanalyst': '独立复核专家',
             'vuln_sqli': 'SQL 注入分析专家', 'auth_auditor': '认证审计专家',
             'cred_config_hunter': '凭据与配置分析专家', 'sca_analyst': '组件分析专家'}
    name = names.get(identifier)
    return f'{name}（{identifier}）' if name and identifier != 'conductor' else name or identifier


def short_expert_title(identifier):
    if identifier in ('', 'Plumb', 'conductor'):
        return 'Leader'
    title = expert_title(identifier)
    return title.split(' (', 1)[0] if is_en() else title.split('（', 1)[0]


def agent_description(agent):
    role_map = {'lead': tr('编排', 'Orchestration'), 'expert': tr('研究专家', 'Research Specialist'), 'experiment': tr('实验专家', 'Experimental Specialist')}
    role = role_map[agent['role']]
    lane = agent['lane']
    scope = (
        tr(f'独立工单 {lane}', f'WorkOrder {lane}')
        if lane != agent['expert_id']
        else tr('任务内专家', 'Task specialist')
    )
    conversation = tr('已有连续会话', 'persistent thread') if agent['thread_id'] else tr('未建立连续会话', 'no persistent thread')
    return ' · '.join((agent_name(agent), role, status_label(agent['status']), scope, conversation))


_SPINE_STAGE_LABELS = {
    'unobserved': '尚未开始',
    'deploying': '部署中',
    'deployment_ready': '部署已就绪（待材料提取）',
    'extracted': '材料已提取',
    'restored': '源码已恢复',
    'routes_mapped': '接口已映射',
    'static_audited': '静态审计已产出',
    'dynamically_probed': '动态验证已产出',
    'chained': '攻击链已产出',
    'poc_verified': 'PoC 已验证',
    'report_reviewed': '正式报告已复核',
}
_SPINE_STAGE_LABELS_EN = {
    'unobserved': 'Not Started',
    'deploying': 'Deploying Lab',
    'deployment_ready': 'Lab Ready (Pending Extraction)',
    'extracted': 'Materials Extracted',
    'restored': 'Source Restored',
    'routes_mapped': 'Routes Mapped',
    'static_audited': 'Static Audit Ready',
    'dynamically_probed': 'Live Probing Ready',
    'chained': 'Attack Chains Built',
    'poc_verified': 'PoC Verified',
    'report_reviewed': 'Formal Report Reviewed',
}
_TERMINAL_CLASS_LABELS = {
    'goal_achieved': '目标已通过独立验收',
    'completed_unverified': '任务结束（目标未独立验收）',
    'blocked_exhausted': '受阻停机（研究主链已穷尽，未发现可验证目标链路）',
    'blocked_unexhausted': '受阻未收敛（研究主链尚未穷尽，存在未解除阻塞）',
    'waiting_external': '等待外部条件',
    'model_output_fault': '上游模型输出异常阻塞（空响应或损坏 JSON）',
    'internal_fault': '控制面或执行异常阻塞',
    'paused': '已暂停',
    'cancelled': '已停止',
    'running': '运行中',
}
_TERMINAL_CLASS_LABELS_EN = {
    'goal_achieved': 'Goal Independently Verified',
    'completed_unverified': 'Completed (Goal Unverified)',
    'blocked_exhausted': 'Blocked (Research Spine Exhausted, No Verified Chain)',
    'blocked_unexhausted': 'Blocked (Unresolved Blockers Remain)',
    'waiting_external': 'Waiting on External Input',
    'model_output_fault': 'Blocked on Upstream Model Output Fault (Empty/Malformed JSON)',
    'internal_fault': 'Blocked on Control Plane / Execution Fault',
    'paused': 'Paused',
    'cancelled': 'Stopped',
    'running': 'Running',
}


def health_summary_lines(state) -> list[str]:
    """Pure read-only rendering of 3D progress, 4-way settlement, and health warnings (F03/F04/F07/F08)."""
    en = is_en()
    lines: list[str] = []
    health = state.get('health')
    if isinstance(health, dict) and health.get('terminal_classification'):
        tclass = health['terminal_classification']
        if tclass != 'running':
            tmap = _TERMINAL_CLASS_LABELS_EN if en else _TERMINAL_CLASS_LABELS
            lines.append(tr('运行定性：', 'Classification: ') + tmap.get(tclass, tclass))
    axes = state.get('progress_axes')
    if isinstance(axes, dict):
        act = axes.get('activity') or {}
        wrk = axes.get('work') or {}
        gl = axes.get('goal') or {}
        lab = act.get('lab_operations') or {}
        lab_str = (
            tr(
                f'；实验操作 {lab["total"]}（成功 {lab.get("succeeded", 0)} · '
                f'失败 {lab.get("failed", 0)} · 取消 {lab.get("cancelled", 0)}）',
                f'; lab ops {lab["total"]} (ok {lab.get("succeeded", 0)} · '
                f'fail {lab.get("failed", 0)} · cancel {lab.get("cancelled", 0)})',
            )
            if lab.get('total') else ''
        )
        smap = _SPINE_STAGE_LABELS_EN if en else _SPINE_STAGE_LABELS
        stage_label = smap.get(wrk.get('spine_stage', ''), wrk.get('spine_stage', tr('未知', 'unknown')))
        waiting_zero = wrk.get('waiting_unexecuted_work_orders') or []
        wait_str = (
            tr(
                f' · 未执行等待 {len(waiting_zero)}（{", ".join(waiting_zero[:3])}）',
                f' · waiting unexecuted {len(waiting_zero)} ({", ".join(waiting_zero[:3])})',
            )
            if waiting_zero else ''
        )
        exh = gl.get('exhaustion_proven')
        exh_str = (
            tr(' · 穷尽证明=是', ' · exhaustion_proven=yes') if exh is True
            else tr(' · 穷尽证明=否', ' · exhaustion_proven=no') if exh is False
            else ''
        )
        if 'pending_candidates' in gl or 'attack_chains' in gl:
            goal_str = tr(
                f'待查候选 {gl.get("pending_candidates", gl.get("static_candidates", 0))}'
                f'（已排除 {gl.get("excluded_candidates", 0)} · 条件受阻 {gl.get("condition_blocked_candidates", 0)}，'
                f'累计 {gl.get("static_candidates", 0)}）'
                f' / 原语验证 {gl.get("dynamic_confirmed", 0)}'
                f' / 攻击链 {gl.get("attack_chains", 0)}'
                f' / 已固化PoC {gl.get("verified_pocs", 0)}'
                f' / 0day交付 {gl.get("zero_days_exported", 0)}{exh_str}',
                f'pending {gl.get("pending_candidates", gl.get("static_candidates", 0))} '
                f'(excl {gl.get("excluded_candidates", 0)} · cond-blk {gl.get("condition_blocked_candidates", 0)}, '
                f'total {gl.get("static_candidates", 0)})'
                f' / primitives {gl.get("dynamic_confirmed", 0)}'
                f' / chains {gl.get("attack_chains", 0)}'
                f' / verified PoCs {gl.get("verified_pocs", 0)}'
                f' / 0-day exported {gl.get("zero_days_exported", 0)}{exh_str}',
            )
        else:
            goal_str = tr(
                f'候选 {gl.get("static_candidates", 0)} / 原语验证 {gl.get("dynamic_confirmed", 0)} '
                f'/ 0day交付 {gl.get("zero_days_exported", 0)}{exh_str}',
                f'candidates {gl.get("static_candidates", 0)} / primitives {gl.get("dynamic_confirmed", 0)} '
                f'/ 0-day exported {gl.get("zero_days_exported", 0)}{exh_str}',
            )
        lines.append(tr(
            f'三维进度：系统活动 Lead {act.get("lead_sessions", 0)} / 研究专家 {act.get("research_sessions", 0)} '
            f'/ 报告复核 {act.get("report_review_sessions", 0)}{lab_str}'
            f' ｜ 工作进度 {stage_label} · 已执行非环境研究 {wrk.get("executed_research_work_orders", 0)} 项{wait_str}'
            f' ｜ 目标进度 {goal_str}',
            f'3D Progress: Activity Lead {act.get("lead_sessions", 0)} / Specialists {act.get("research_sessions", 0)} '
            f'/ Report Review {act.get("report_review_sessions", 0)}{lab_str}'
            f' | Work {stage_label} · {wrk.get("executed_research_work_orders", 0)} research orders executed{wait_str}'
            f' | Goal {goal_str}',
        ))
    settlement = state.get('settlement')
    if isinstance(settlement, dict):
        og = settlement.get('original_goal') or {}
        fr = settlement.get('formal_report') or {}
        bs = settlement.get('blocked_snapshot') or {}
        cl = settlement.get('cleanup') or {}
        og_str = tr('已通过独立验收', 'Independently Verified') if og.get('verified') else tr('未通过验收', 'Not Verified')
        fr_map = {
            'reviewed': tr('已通过独审', 'Reviewed'),
            'present_unreviewed': tr('已提交待独审', 'Submitted (Unreviewed)'),
            'stale': tr('已过期（需重新复核）', 'Stale (Needs Re-review)'),
            'absent': tr('无', 'Absent'),
        }
        fr_label = fr_map.get(fr.get('status', 'absent'), str(fr.get('status')))
        fr_str = f'{fr_label} {fr["delivery_id"]}' if fr.get('delivery_id') else fr_label
        if bs.get('delivery_id') and bs.get('current', True):
            bs_str = tr(
                f'已接纳 {bs["delivery_id"]}（仅记录受阻现场，非研究结论）',
                f'Accepted {bs["delivery_id"]} (blocked snapshot only, not a finding)',
            )
        elif bs.get('delivery_id'):
            bs_dir = f' -> {bs["output_directory"]}' if bs.get('output_directory') else ''
            bs_str = tr(
                f'历史快照 {bs["delivery_id"]}（已过期，非研究结论）{bs_dir}',
                f'Historical snapshot {bs["delivery_id"]} (stale, not a finding){bs_dir}',
            )
        else:
            bs_str = tr('无', 'None')
        cl_map = {
            'confirmed': tr('已登记回执确认', 'Confirmed'),
            'unconfirmed': tr('存在未确认项', 'Unconfirmed'),
            'unknown': tr('未知/无记录', 'Unknown / No Records'),
        }
        cl_str = cl_map.get(cl.get('status', 'unknown'), str(cl.get('status')))
        lines.append(tr(
            f'四维结算：原 Goal {og_str} · 正式报告 {fr_str} · 受限快照 {bs_str} '
            f'· 资源清理 {cl_str}（未跟踪远端应用：{cl.get("untracked_remote_applications", "unknown")}）',
            f'4-Way Settlement: Goal {og_str} · Formal Report {fr_str} · Blocked Snapshot {bs_str} '
            f'· Cleanup {cl_str} (untracked remote apps: {cl.get("untracked_remote_applications", "unknown")})',
        ))
    hist_faults = state.get('historical_planning_faults') or (
        (state.get('research_summary') or {}).get('historical_planning_faults')
        if isinstance(state.get('research_summary'), dict) else None
    )
    if hist_faults:
        latest = hist_faults[-1]
        lines.append(tr(
            f'历史规划故障（已解除）：{latest.get("session_id") or "lead"} · '
            f'{latest.get("failure_kind", "planning_rejected")}（共 {len(hist_faults)} 条，不构成当前阻塞）',
            f'Historical planning fault (resolved): {latest.get("session_id") or "lead"} · '
            f'{latest.get("failure_kind", "planning_rejected")} ({len(hist_faults)} total, not blocking)',
        ))
    if isinstance(health, dict) and health.get('warnings'):
        warn_texts = [
            f'[{tr("告警", "WARN") if w.get("severity") in ("warn", "error") else tr("提示", "INFO")}] {w.get("message", "")}'
            for w in health['warnings']
        ]
        lines.append(tr('运行健康：', 'Health: ') + ' · '.join(warn_texts))
    return lines


def status_text(state):
    groups = state.get('work_orders_by_status', {})
    counts = [f'{status_label(display_work_status(name, state.get("status")))} {len(items)}'
              for name, items in groups.items() if items]
    capacity = concurrency_text(state)
    text = ' · '.join([status_label(display_status(state)), *([capacity] if capacity else []), *counts])
    if extra := health_summary_lines(state):
        text += '\n' + '\n'.join(extra)
    if cleanup := cleanup_text(state):
        text += '\n' + cleanup
    if planning := planning_text(state):
        text += '\n' + planning
    if zd := zero_day_text(state):
        text += '\n' + zd
    return text + ('\n' + pause_text(state) if state.get('pause') else '')


def pause_text(state):
    pause = state.get('pause')
    if not pause:
        return ''
    text = tr('暂停来源：', 'Pause source: ') + pause['reason']
    if pause.get('error_type'):
        text += tr(' 异常类型：', ' error type: ') + pause['error_type']
    return text


def concurrency_text(state):
    scheduling = state.get('scheduling')
    if scheduling is None:
        return ''
    text = tr(
        f'本任务在途 {scheduling["active_task"]}/{scheduling["max_inflight_per_task"]}'
        f' · 全局 {scheduling["active_total"]}/{scheduling["max_inflight"]}',
        f'Task active {scheduling["active_task"]}/{scheduling["max_inflight_per_task"]}'
        f' · Global {scheduling["active_total"]}/{scheduling["max_inflight"]}',
    )
    if scheduling.get('provider_max_inflight') is not None:
        text += tr(
            f' · 服务商 {scheduling["active_provider"]}/{scheduling["provider_max_inflight"]}',
            f' · Provider {scheduling["active_provider"]}/{scheduling["provider_max_inflight"]}',
        )
    if scheduling['reviewing_count']:
        text += tr(f' · 待验收 {scheduling["reviewing_count"]}', f' · Reviewing {scheduling["reviewing_count"]}')
    if scheduling.get('rework_count'):
        text += tr(f' · 返工 {scheduling["rework_count"]}', f' · Rework {scheduling["rework_count"]}')
    if scheduling.get('format_repair_count'):
        text += tr(f' · 格式修复 {scheduling["format_repair_count"]}', f' · Format Repair {scheduling["format_repair_count"]}')
    reasons = dict.fromkeys(row['reason'] for row in scheduling.get('waiting', ())
                            if row['kind'] in ('resource', 'capacity') and row.get('reason'))
    if reasons:
        text += ' · ' + ' / '.join(reasons)
    return text


def report_text(report):
    from plumb.cli.research_start import timing_text
    from plumb.cli.constrained_display import constrained_lines

    lines = [tr(
        f'任务 {report["task_id"]} · {status_label(display_status(report))}',
        f'Task {report["task_id"]} · {status_label(display_status(report))}',
    )]
    lines.extend(health_summary_lines(report))
    lines.extend(_delivery_sections(report, details=True))
    if planning := planning_text(report):
        lines.append(planning)
    summary = report.get('research_summary', {})
    if summary.get('objective'):
        lines.append(tr('研究目标：', 'Objective: ') + summary['objective'])
    if timing := timing_text(summary.get('research_start')):
        lines.append(timing)
    lines.extend(_execution_issues(report, details=True))
    if cleanup := cleanup_text(report):
        lines.append(cleanup)
    if report.get('pause'):
        lines.append(pause_text(report))
    lines.extend(_research_results(summary, details=True))
    lines.extend(constrained_lines(summary))
    if zd := zero_day_text(report):
        lines.append(zd)
    lines.extend(leader_input_text(row, details=True) for row in report.get('leader_inputs', ()))
    if report['status'] == 'running':
        lines.append(tr(
            '本轮调用已返回，任务尚未进入最终完成状态。',
            'Current invocation returned; task has not reached a terminal state yet.',
        ))
    goal = report.get('goal')
    if goal:
        lines.append(
            tr('目标验收：', 'Goal verification: ')
            + (tr('已通过独立验收。', 'Independently verified.') if goal['verified'] else tr('尚未通过。', 'Not verified yet.'))
        )
        if checks := goal_check_text(goal):
            lines.append(checks)
        if goal.get('feedback') and goal['feedback'] != report.get('stop_reason'):
            lines.append(goal['feedback'])
    pending = (goal or report).get('open_criteria', ())
    if pending:
        lines.append(tr('仍需处理：\n', 'Open criteria:\n') + '\n'.join(f'- {row["criterion_id"]}' for row in pending))
    lines.append(usage_text(report.get('usage')))
    if report.get('stop_reason'):
        lines.append(tr('停止原因：', 'Stop reason: ') + report['stop_reason'])
    return '\n\n'.join(lines)


def conversation_reply(report):
    summary = report.get('research_summary', {})
    lines = _delivery_sections(report)
    lines.extend(_research_results(summary, include_outstanding=False))
    if planning := planning_text(report):
        lines.append(planning)
    has_positive_stage = any(
        row.get('publication_scope') not in ('limited_report',)
        for row in report.get('stage_deliveries', ())
    )
    if not summary.get('results') and not has_positive_stage:
        lines.insert(0, tr(
            '当前尚无已接纳并附证据引用的研究结论。',
            'No accepted evidenced research findings yet.',
        ))
    lines.extend(health_summary_lines(report))
    from plumb.cli.constrained_display import constrained_lines

    if constrained := constrained_lines(summary):
        lines.extend(constrained)
    if zd := zero_day_text(report):
        lines.append(zd)
    lines.extend(_outstanding_summary(summary, False))
    lines.extend(_execution_issues(report))
    if cleanup := cleanup_text(report):
        lines.append(cleanup)
    if report.get('pause'):
        lines.append(pause_text(report))
    if (report.get('stop_reason') and (
            report['status'] in ('blocked', 'failed')
            or (report['status'] in ('pausing', 'cancelling') and report.get('cleanup_pending'))
        )
            and report['stop_reason'] not in summary.get('unresolved', [])):
        lines.append(tr('当前阻塞：', 'Current blocker: ') + public_excerpt(report['stop_reason']))
    goal = report.get('goal')
    if goal and goal['verified']:
        lines.append(tr('原始目标已通过独立验收。', 'Original Goal independently verified.'))
    elif goal:
        lines.append(tr('原始目标尚未通过独立验收。', 'Original Goal not yet independently verified.'))
    else:
        lines.append(tr(
            '任务状态：' + status_label(display_status(report)) + '；未提供独立目标验收结论。',
            'Task status: ' + status_label(display_status(report)) + '; no independent Goal verdict recorded.',
        ))
    lines.append(_next_step(report))
    return '\n\n'.join(lines)


def _delivery_sections(report, *, details=False):
    sections = [stage_delivery_text(report.get('stage_deliveries', []), details=details),
                publication_text(report.get('publication'))]
    if details:
        sections.append(delivery_text(report.get('expert_deliveries', [])))
    return [section for section in sections if section]


def _next_step(report):
    if cleanup := report.get('cleanup_pending'):
        return tr(
            '下一步：' + cleanup['recovery']
            + ' 确认实验机状态后输入 /continue 重新核对清理回执并继续剩余闭环；输入 /report 查看未确认操作与已落盘产物路径。',
            'Next step: ' + cleanup['recovery']
            + ' Verify lab host reachability then run /continue to reconcile cleanup; run /report for unconfirmed ops & artifact paths.',
        )
    steps_zh = {'paused': '研究已暂停。输入 /continue 可从当前记录继续研究。',
                'blocked': '研究遇到阻塞，尚未完成。先解决上述阻塞，再继续未完成的研究。',
                'failed': '本轮执行失败，研究尚未完成。先处理执行失败，再继续未完成的研究。',
                'running': '本轮调用已返回，任务尚未进入最终完成状态。后续仍需处理未完成事项。',
                'cancelled': '研究已停止，未完成事项保留在记录中。',
                'pausing': '研究已挂起并等待清理回执确认；确认实验机可达后输入 /continue 核对清理并继续。',
                'cancelling': '研究正在停止并等待清理回执确认；确认实验机可达后输入 /continue 核对清理。',
                'completed': '本轮研究已结束，可查看报告中的证据与验收记录。'}
    steps_en = {'paused': 'Research paused. Run /continue to resume from current records.',
                'blocked': 'Research blocked and incomplete. Resolve blockers above before resuming.',
                'failed': 'Run failed and research is incomplete. Address execution errors before resuming.',
                'running': 'Current invocation returned; task is not terminal yet.',
                'cancelled': 'Research stopped; unfinished items remain recorded.',
                'pausing': 'Research pausing pending cleanup receipts; run /continue once lab host is reachable.',
                'cancelling': 'Research stopping pending cleanup receipts; run /continue once lab host is reachable.',
                'completed': 'Research finished; inspect evidence and verification records in /report.'}
    steps = steps_en if is_en() else steps_zh
    default_step = tr('查看当前记录，按未完成事项继续研究。', 'Review current records and continue open work.')
    return tr('下一步：', 'Next step: ') + steps.get(report['status'], default_step) + tr(' 输入 /report 查看完整报告。', ' Run /report for full details.')


def _execution_issues(report, *, details=False):
    failures = report.get('execution_failures', [])
    if not details:
        failures = [row for row in failures if row['retry_state'] not in ('resolved', 'superseded')]
    if not failures:
        return []
    states_zh = {'waiting': '已安排延迟重试', 'ready': '等待重新启动', 'running': '正在重试',
                 'exhausted': '自动故障重试已耗尽', 'blocked': '需要处理执行故障',
                 'cleanup_pending': '执行清理尚未确认', 'resolved': '已恢复',
                 'superseded': '已有后续故障记录'}
    states_en = {'waiting': 'Backoff retry scheduled', 'ready': 'Ready to restart', 'running': 'Retrying',
                 'exhausted': 'Automatic retries exhausted', 'blocked': 'Execution fault requires attention',
                 'cleanup_pending': 'Cleanup unconfirmed', 'resolved': 'Recovered',
                 'superseded': 'Superseded by newer fault'}
    states = states_en if is_en() else states_zh
    rows = []
    for failure in failures:
        owner = expert_title(failure['expert_id']) if details else short_expert_title(failure['expert_id'])
        phase = tr('初始化握手', 'initialize handshake') if failure['phase'] == 'initialize' else failure['phase']
        if failure.get('error_kind') == 'provider_rate_limit':
            phase = tr('服务商限流', 'provider rate limit')
        state = states.get(failure['retry_state'], failure['retry_state'])
        identity = f' · {failure["session_id"]}' if details else ''
        reason = failure['reason'] if details else public_excerpt(failure['reason'])
        rows.append(tr(
            f'- {owner}{identity} · {phase}：{state}。\n  原因：{reason}',
            f'- {owner}{identity} · {phase}: {state}.\n  Reason: {reason}',
        ))
    return [tr('执行故障与恢复：\n\n', 'Execution faults & recovery:\n\n') + '\n'.join(rows)]


def _research_results(summary, *, details=False, include_outstanding=True):
    lines = []
    results = summary.get('results', [])
    observations = [(row, text) for row in results for text in row['findings']]
    if observations:
        if details:
            shown = observations
        else:
            _OBS_PRIORITY = {
                'report_writer': 0,
                'poc_author': 1,
                'review_attack_validator': 2,
                'chain_analyst': 3,
                'dynamic_prober': 4,
            }
            ranked_obs = sorted(
                enumerate(observations),
                key=lambda pair: (_OBS_PRIORITY.get(pair[1][0].get('expert_id', ''), 10), pair[0]),
            )
            shown = [item for _idx, item in ranked_obs[:5]]
        sep = tr('、', ', ')
        rows = [
            tr(
                f'- {text if details else public_excerpt(text)}\n  来源：{_result_source(row, details)}；证据：',
                f'- {text if details else public_excerpt(text)}\n  Source: {_result_source(row, details)}; Evidence: ',
            ) + sep.join(row['evidence_ids'] if details else row['evidence_ids'][:3])
            for row, text in shown
        ]
        lines.append(tr('已接纳的研究记录：\n\n', 'Accepted research findings:\n\n') + '\n'.join(rows))
        if len(observations) > len(shown):
            lines.append(tr(
                f'其余 {len(observations) - len(shown)} 条研究记录和引用保留在 /report 完整视图。',
                f'{len(observations) - len(shown)} additional finding(s) available in full /report.',
            ))
    activity = summary.get('execution_progress', [])
    if activity:
        shown = activity if details else activity[-3:]
        sep = tr('；', '; ')
        rows = [
            '- ' + row['text'] + tr('；证据：', '; evidence: ') + row['evidence_id']
            + ('\n  ' + sep.join(row['details']) if row['details'] else '')
            for row in shown
        ]
        lines.append(tr(
            '已记录的执行进展（不代表研究结论或材料就绪）：\n\n',
            'Recorded execution progress (not findings or readiness proof):\n\n',
        ) + '\n'.join(rows))
    environment = summary.get('environment')
    if environment:
        from plumb.cli.terminal_progress import stage_name

        stage = stage_name(environment['stage'])
        lines.append(tr(
            f'环境进度：{stage} · {status_label(environment["status"])}。',
            f'Environment: {stage} · {status_label(environment["status"])}.',
        ))
        if deployment := environment.get('deployment'):
            lines.append(_deployment_text(deployment))
        if 'service_ready' in environment:
            material = tr('材料已可读', 'Materials readable') if environment['material_ready'] else tr('材料可用于研究尚未确认', 'Material readiness unconfirmed')
            service = (
                tr('实际就绪验证通过', 'live readiness verified')
                if environment['service_ready']
                else tr('服务未就绪，动态研究等待实际验证', 'service not ready; dynamic research awaits live verification')
            )
            if environment.get('lead_managed'):
                service = (
                    tr('所报服务检查已通过', 'reported service check passed')
                    if environment['service_ready']
                    else tr('尚无通过的服务就绪验证', 'no passing readiness verification yet')
                )
            lines.append(tr(f'{material}；{service}。', f'{material}; {service}.'))
        verification = environment.get('verification', {})
        if verification.get('error'):
            reason = verification['error'] if details else public_excerpt(verification['error'])
            lines.append(
                tr('本次就绪检查未通过：', 'Readiness check failed: ') + reason
                + tr('\n证据：', '\nEvidence: ') + tr('、', ', ').join(verification['evidence_ids'])
            )
    if include_outstanding:
        lines.extend(_outstanding_summary(summary, details))
    return lines


def _deployment_text(deployment):
    carriers_zh = {'container': 'Docker 容器', 'qemu_vm': 'QEMU 虚拟机',
                   'dedicated_vm': '独立虚拟机', 'isolated_rootfs': '隔离根文件系统'}
    carriers_en = {'container': 'Docker container', 'qemu_vm': 'QEMU VM',
                   'dedicated_vm': 'Dedicated VM', 'isolated_rootfs': 'Isolated rootfs'}
    carriers = carriers_en if is_en() else carriers_zh
    selected = deployment.get('selected_carrier')
    mode = carriers.get(selected, selected) if selected else tr('待选择隔离载体', 'carrier TBD')
    if deployment.get('orchestration') == 'lead':
        return tr('工作顺序由 Lead 按目标编排。', 'Execution order orchestrated by Lead.') + (
            tr(f'已记录载体：{mode}。', f' Recorded carrier: {mode}.') if selected else ''
        )
    order = (
        tr('部署验证通过后开展研究', 'research starts after deployment verification')
        if deployment['research_order'] == 'deployment_first'
        else tr('静态研究可并行', 'static research runs in parallel')
    )
    return tr(f'部署方案：{mode}；{order}。', f'Deployment: {mode}; {order}.')


def _result_source(row, details):
    name = expert_title(row['expert_id']) if details else short_expert_title(row['expert_id'])
    return name + (f' · {row["work_order_id"]}' if row.get('work_order_id') else '')


def _outstanding_summary(summary, details):
    lines = []
    counts = summary.get('work_order_counts', {})
    if counts:
        sep = tr('、', ', ')
        states = sep.join(f'{status_label(display_work_status(status, summary.get("task_status")))} {count}'
                          for status, count in counts.items())
        lines.append(tr(f'工单共 {sum(counts.values())} 项：{states}。', f'Work orders ({sum(counts.values())} total): {states}.'))
    history = summary.get('historical_reviews', [])
    if history:
        lines.append(tr(
            f'另有 {len(history)} 项历史审核，原结论保留在完整报告。',
            f'{len(history)} historical review(s) preserved in full report.',
        ))
        if details:
            lines.append(tr('历史审核：\n\n', 'Historical reviews:\n\n') + '\n'.join(
                tr(
                    f'- {row["work_order_id"]} · {status_label(row["status"])} · '
                    f'对应 {row["source_work_order_id"]} 第 {row["source_attempt"]} 次提交；'
                    f'当前为第 {row["current_source_attempt"]} 次提交。\n  原因：{row["reason"]}'
                    + (f'；纠正复核：{row["superseded_by"]}' if row['superseded_by'] else ''),
                    f'- {row["work_order_id"]} · {status_label(row["status"])} · '
                    f'for {row["source_work_order_id"]} attempt {row["source_attempt"]} '
                    f'(current attempt {row["current_source_attempt"]}).\n  Reason: {row["reason"]}'
                    + (f'; superseded by: {row["superseded_by"]}' if row['superseded_by'] else ''),
                )
                for row in history
            ))
    unresolved = list(dict.fromkeys(summary.get('unresolved', [])))
    if unresolved:
        shown_unres = unresolved if details else unresolved[-6:]
        lines.append(tr('尚待解决：\n\n', 'Unresolved items:\n\n') + '\n'.join('- ' + public_excerpt(text) for text in shown_unres))
        if len(shown_unres) < len(unresolved):
            lines.append(tr(
                f'另有 {len(unresolved) - len(shown_unres)} 条历史静态覆盖缺口已折叠；输入 /report 查看全量清单。',
                f'{len(unresolved) - len(shown_unres)} earlier static coverage gap(s) folded; run /report for full list.',
            ))
    outstanding = summary.get('outstanding', [])
    if details:
        shown = outstanding
    else:
        _CLOSURE_EIDS = {'poc_author', 'review_attack_validator', 'report_writer', 'report_compliance'}
        ranked_out = sorted(
            enumerate(outstanding),
            key=lambda pair: (
                1 if (pair[1].get('phase') == 'replaced' or pair[1].get('superseded_by')) else 0,
                0 if pair[1].get('phase') == 'cleanup_pending' else 1,
                0 if pair[1].get('expert_id') in _CLOSURE_EIDS else 1,
                pair[0],
            ),
        )
        shown = [item for _idx, item in ranked_out[:5]]
    if shown:
        lines.append(tr('未完成工单：\n\n', 'Outstanding work orders:\n\n') + '\n'.join('- ' + _outstanding_text(row) for row in shown))
    if len(shown) < len(outstanding):
        lines.append(tr(
            f'另有 {len(outstanding) - len(shown)} 项未完成工单；输入 /report 查看完整清单。',
            f'{len(outstanding) - len(shown)} more outstanding work order(s); run /report for full list.',
        ))
    return lines


def _outstanding_text(row):
    from plumb.cli.terminal_progress import stage_name

    stage = stage_name(row['stage'])
    reason = row.get('wait_reason') or status_label(row.get('phase', row['status']))
    upstream = row.get('upstream_work_order_ids', [])
    sep = tr('、', ', ')
    details = (tr(' 上游：', ' Upstream: ') + sep.join(upstream) + tr('。', '.')) if upstream else ''
    if row.get('delivery_reason') and row['delivery_reason'] != reason:
        label = (
            tr(' 历史交付诊断（非当前状态）：', ' Historical delivery diagnostic: ')
            if row.get('delivery_historical')
            else tr(' 原交付诊断：', ' Delivery diagnostic: ')
        )
        details += label + row['delivery_reason'] + tr('。', '.')
    for refusal in row.get('host_refusals', []):
        details += tr(
            f' 未执行动作：{refusal["reason"]}（{refusal["refusal_id"]}）。',
            f' Refused action: {refusal["reason"]} ({refusal["refusal_id"]}).',
        )
    for prerequisite in row.get('prerequisites', []):
        producer = prerequisite.get('producer_work_order_id') or tr('尚无可执行生产者', 'no producer yet')
        condition = prerequisite.get('resume_condition') or prerequisite.get('blocker_code') or ''
        details += tr(
            f' 前置请求 {prerequisite["request_id"]}：{producer}；{condition}。',
            f' Prerequisite {prerequisite["request_id"]}: {producer}; {condition}.',
        )
    prefix = f'{row["work_order_id"]} · ' if row.get('work_order_id') else ''
    return tr(
        f'{prefix}{stage}：{expert_title(row["expert_id"])}，{reason}。{details}',
        f'{prefix}{stage}: {expert_title(row["expert_id"])}, {reason}.{details}',
    )


def public_excerpt(text, limit=480):
    return (
        text
        if len(text) <= limit
        else text[:limit].rstrip() + tr('…（节选，全文见详情或报告）', '… (excerpt; see details or /report)')
    )


def public_message(text, *, streaming=False):
    """Keep machine deliveries out of the conversation without inventing accepted conclusions."""
    parts = public_fragments(text, streaming=streaming)
    fallback = (
        tr('正在生成回复…', 'Generating reply…')
        if streaming
        else tr('已收到回复，完整内容保留在证据记录。', 'Reply received; full content preserved in evidence.')
    )
    return '\n\n'.join(value for path, value in parts if path[0] != 'next_work_orders') or fallback


def collapsible_reply(entry):
    return entry.role == 'assistant' and entry.kind == 'message' and expert_entry(entry)


def expert_entry(entry):
    return (entry.actor_role in ('expert', 'experiment') or entry.label not in ('', 'conductor', 'Plumb')
            or bool(entry.agent_id and not entry.label))


def tool_failed(entry):
    return entry.exit_code not in (None, 0) or entry.status in ('failed', 'blocked')


def public_fragments(text, *, streaming=False):
    original = text or ''
    if streaming:
        trimmed, start = object_start(original)
        if start is None:
            return [(('prefix',), trimmed)]
        prefix = without_fence(trimmed[:start])
        parts = [(('prefix',), prefix)] if prefix else []
        return parts + list(fragments(trimmed[start:]))
    try:
        body, start, end = parse_object_with_span(original)
    except ValueError:
        trimmed, start = object_start(original)
        if start is None:
            return [(('prefix',), trimmed)]
        prefix = without_fence(trimmed[:start])
        parts = [(('prefix',), prefix)] if prefix else []
        return parts + [(('format',), tr(
            '已收到专家回复，交付格式仍待检查。原文保留在证据记录。',
            'Specialist reply received; delivery format awaiting validation (raw text preserved in evidence).',
        ))]
    prefix = without_fence(original[:start])
    parts = [(('prefix',), prefix)] if prefix else []
    try:
        _check_public_fields(body)
    except ValueError:
        return parts + [(('format',), tr(
            '已收到专家回复，交付格式仍待检查。原文保留在证据记录。',
            'Specialist reply received; delivery format awaiting validation (raw text preserved in evidence).',
        ))]
    if not any(key in body for key in ('progress_narrative', 'next_work_orders', 'work_order_id')):
        return [(('prefix',), original)]
    parts.extend(body_fragments(body))
    if 'work_order_id' in body:
        parts.append((('submission',), tr(
            '专家已提交研究结果，是否接纳由交付门禁判定。',
            'Specialist submitted research output; acceptance is determined by the delivery gate.',
        )))
    suffix = without_fence(original[end:])
    if suffix:
        parts.append((('suffix',), suffix))
    return parts


def _check_public_fields(body):
    if 'progress_narrative' in body:
        narrative, orders = body['progress_narrative'], body.get('next_work_orders', [])
        if not isinstance(narrative, str) or not isinstance(orders, list):
            raise ValueError('Invalid public plan fields')
        if any(not isinstance(row, dict) or not isinstance(row.get('goal'), str) for row in orders):
            raise ValueError('Invalid public work order')
    if 'work_order_id' not in body:
        return
    for name in ('findings', 'open_items'):
        values = body.get(name, [])
        if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
            raise ValueError('Invalid public delivery fields')


@dataclass
class ChatEntry:
    key: str
    role: str
    text: str
    created_at: float | None
    agent_id: str | None = None
    label: str = ''
    kind: str = 'message'
    status: str = ''
    command: str = ''
    exit_code: int | None = None
    item: dict | None = None
    streaming: bool = False
    message_phase: str | None = None
    actor_role: str | None = None
    audience: str | None = None
    reply_status: str | None = None
    content_format: str | None = None
    response_format: str | None = None
    reply_id: str | None = None
    session_id: str | None = None
    turn_id: str | None = None
    stream_outcome: str | None = None
    stream_channel: str | None = None
    partial_reply_text: str | None = None
    error_reason: str | None = None
    version: int = field(default=0, compare=False)


class Transcript:
    MAX_ENTRIES = 4000
    MAX_SEEN_STREAM_SEQS = 32768

    def __init__(self):
        self.entries = {}
        self.revision = 0
        self.tool_revision = 0
        self.historical_resume = False
        self._notices = 0
        self._lock = threading.RLock()
        self._visible_cache_key = None
        self._sorted_all = []
        self._visible_main = []
        self._by_agent = {}
        self._evict_limit = self.MAX_ENTRIES
        self._last_cap = self.MAX_ENTRIES
        self._seen_stream_seqs: dict[tuple[str, int], None] = {}
        self._keys_by_session: dict[str, set[str]] = {}
        self._agent_revisions: dict[str, int] = {}
        self._active_tools_by_session: dict[str, dict[str, ChatEntry]] = {}

    def _index_active_tool(self, key: str, entry: ChatEntry | None, *, session_id: str | None = None) -> None:
        sid = (entry.session_id if entry is not None else None) or session_id
        if not sid and ':' in key:
            sid = key.split(':', 1)[0]
        if entry is not None and entry.kind == 'tool' and entry.streaming and sid:
            bucket = self._active_tools_by_session.setdefault(sid, {})
            prev = bucket.pop(key, None)
            bucket[key] = entry
            if (
                prev is None
                or prev.command != entry.command
                or prev.item != entry.item
                or prev.status != entry.status
            ):
                self.tool_revision += 1
            return
        removed_any = False
        if sid:
            bucket = self._active_tools_by_session.get(sid)
            if bucket is not None and key in bucket:
                bucket.pop(key, None)
                removed_any = True
                if not bucket:
                    self._active_tools_by_session.pop(sid, None)
        else:
            for cand_sid in list(self._active_tools_by_session):
                bucket = self._active_tools_by_session[cand_sid]
                if key in bucket:
                    bucket.pop(key, None)
                    removed_any = True
                    if not bucket:
                        self._active_tools_by_session.pop(cand_sid, None)
        if removed_any:
            self.tool_revision += 1

    def _put_entry(self, key: str, entry: ChatEntry) -> None:
        old = self.entries.get(key)
        if old is not None:
            if old.session_id and old.session_id != entry.session_id:
                bucket = self._keys_by_session.get(old.session_id)
                if bucket is not None:
                    bucket.discard(key)
                self._index_active_tool(key, None, session_id=old.session_id)
            if old.agent_id and old.agent_id != entry.agent_id:
                self._agent_revisions[old.agent_id] = self._agent_revisions.get(old.agent_id, 0) + 1
        self.entries[key] = entry
        if entry.session_id:
            self._keys_by_session.setdefault(entry.session_id, set()).add(key)
        if entry.agent_id:
            self._agent_revisions[entry.agent_id] = self._agent_revisions.get(entry.agent_id, 0) + 1
        self._index_active_tool(key, entry, session_id=old.session_id if old is not None else None)

    def _pop_entry(self, key: str):
        removed = self.entries.pop(key, None)
        if removed is not None:
            if removed.session_id:
                bucket = self._keys_by_session.get(removed.session_id)
                if bucket is not None:
                    bucket.discard(key)
                    if not bucket:
                        self._keys_by_session.pop(removed.session_id, None)
            if removed.agent_id:
                self._agent_revisions[removed.agent_id] = self._agent_revisions.get(removed.agent_id, 0) + 1
            self._index_active_tool(key, None, session_id=removed.session_id)
        return removed

    def agent_revision(self, agent_id: str | None) -> int:
        if not agent_id:
            return 0
        with self._lock:
            return self._agent_revisions.get(agent_id, 0)

    def latest_active_tool_for_session(self, session_id: str | None) -> ChatEntry | None:
        if not session_id:
            return None
        with self._lock:
            bucket = self._active_tools_by_session.get(session_id)
            if not bucket:
                return None
            # Break timestamp ties deterministically in favor of the most recently indexed tool.
            return max(
                enumerate(bucket.values()),
                key=lambda pair: (pair[1].created_at or 0, pair[0]),
            )[1]

    def get_entry(self, key):
        with self._lock:
            return self.entries.get(key)

    def has_entry(self, key):
        with self._lock:
            return key in self.entries

    def user_keys(self):
        with self._lock:
            return {key for key, entry in self.entries.items() if entry.role == 'user'}

    def message(self, message):
        entry = ChatEntry(message['message_id'], message['role'], message['text'],
                          message.get('created_at', 0), message.get('agent_id'),
                          kind=message.get('kind', 'message'), status=message.get('status', ''),
                          audience=message.get('audience'), reply_status=message.get('reply_status'),
                          content_format=message.get('content_format'), response_format=message.get('response_format'),
                          partial_reply_text=message.get('partial_reply_text'),
                          error_reason=message.get('error_reason'))
        with self._lock:
            self._merge_final_reply(entry)
            previous = self.entries.get(entry.key)
            if previous != entry:
                version = (previous.version + 1) if previous is not None else 1
                self._put_entry(entry.key, replace(entry, version=version))
                self.revision += 1
                self._evict_if_needed()

    def _merge_final_reply(self, entry):
        if entry.response_format not in NATIVE_TEXT_FORMATS or entry.kind not in ('dialogue_reply', 'dialogue_error'):
            return
        for key, streamed in list(self.entries.items()):
            if streamed.reply_id != entry.key or not _absorbed_reply(entry.kind, streamed.message_phase):
                continue
            if not streamed.text or streamed.text in entry.text:
                self._pop_entry(key)
                self.revision += 1
            elif streamed.streaming or streamed.stream_outcome != 'not_in_final':
                self._put_entry(key, replace(
                    streamed,
                    streaming=False,
                    stream_outcome='not_in_final',
                    version=streamed.version + 1,
                ))
                self.revision += 1

    def notice(self, text, now):
        with self._lock:
            self._notices += 1
            key = f'ui-{self._notices}'
            self._put_entry(key, ChatEntry(key, 'system', text, now, version=1))
            self.revision += 1
            self._evict_if_needed()

    def frame(self, frame):
        self.ingest_frames((frame,))

    def ingest_frames(self, frames):
        if not frames:
            return
        delta_chunks: dict[str, list[str]] = {}

        def _flush_key(target_key: str) -> None:
            chunks = delta_chunks.pop(target_key, None)
            if chunks is not None:
                cur = self.entries.get(target_key)
                if cur is not None:
                    cur.text = ''.join(chunks)

        def _flush_all() -> None:
            if not delta_chunks:
                return
            for target_key in list(delta_chunks):
                _flush_key(target_key)

        with self._lock:
            dirty = False
            for frame in frames:
                payload = frame.get('item')
                if payload and payload.get('type') in ('reasoning', 'userMessage'):
                    # Older archives contain internal input echoes and reasoning lifecycle items.
                    continue
                item = (payload or {}).get('callId') or frame.get('item_id') or str(frame['seq'])
                key = frame.get('message_id') or f'{frame["session_id"]}:{item}'
                seq = frame.get('seq')
                stream_sig = (frame.get('session_id'), seq) if frame.get('session_id') and isinstance(seq, int) else None
                if stream_sig is not None and frame.get('event') == 'delta':
                    if stream_sig in self._seen_stream_seqs:
                        continue
                    self._seen_stream_seqs[stream_sig] = None
                    if len(self._seen_stream_seqs) > self.MAX_SEEN_STREAM_SEQS:
                        drop = max(1, self.MAX_SEEN_STREAM_SEQS // 4)
                        for old_sig in list(self._seen_stream_seqs.keys())[:drop]:
                            self._seen_stream_seqs.pop(old_sig, None)
                if key in delta_chunks and frame.get('reply_id'):
                    _flush_key(key)
                if self._absorbed_frame(frame, key):
                    delta_chunks.pop(key, None)
                    continue
                kind = frame['kind']
                tool_item = payload and payload.get('type') not in ('contextCompaction', 'plan')
                tool = kind in ('command', 'output') or tool_item
                event = frame.get('event', 'completed')
                existing = self.entries.get(key)
                if existing is None:
                    entry = ChatEntry(key, 'assistant', '', frame.get('wall') or 0,
                                      frame.get('agent_id'), frame.get('expert_id') or 'Plumb',
                                      kind='tool' if tool else kind)
                else:
                    # Drop previous dict reference before copying/mutating so text buffers never O(L^2)-copy.
                    if event != 'delta' or tool_item or kind == 'command':
                        _flush_key(key)
                    entry = replace(existing)
                if tool and frame.get('command'):
                    entry.command = tool_name(entry.item) if entry.item else frame['command']
                if tool_item:
                    entry.kind, entry.item = 'tool', _merge_tool_item(entry.item, payload)
                    entry.command = tool_name(entry.item)
                entry.message_phase = frame.get('message_phase') or entry.message_phase
                entry.stream_channel = frame.get('stream_channel') or entry.stream_channel
                entry.content_format = frame.get('content_format') or entry.content_format
                entry.response_format = frame.get('response_format') or entry.response_format
                entry.reply_id = frame.get('reply_id') or entry.reply_id
                entry.session_id = frame['session_id']
                entry.turn_id = frame.get('turn_id') or entry.turn_id
                entry.actor_role = frame.get('role') or entry.actor_role
                if kind == 'plan' and 'plan' in frame:
                    entry.item = {'type': 'plan', 'plan': frame['plan']}
                entry.streaming = event in ('started', 'delta', 'updated')
                if kind == 'command':
                    entry.command = tool_name(payload) if tool_item else frame.get('command') or frame.get('text', '')
                elif tool_item:
                    pass  # Lifecycle payload replaces the prior snapshot; output deltas remain separate.
                elif event == 'delta':
                    piece = frame.get('text', '')
                    buf = delta_chunks.get(key)
                    if buf is None:
                        buf = [entry.text] if entry.text else []
                        delta_chunks[key] = buf
                        entry.text = ''
                    if piece:
                        buf.append(piece)
                else:
                    delta_chunks.pop(key, None)
                    entry.text = runtime_text(frame)
                entry.status = frame.get('status') or event
                entry.exit_code = frame.get('exit_code', entry.exit_code)
                _host_result_state(entry)
                self._unmerged_native(entry)
                entry.version += 1
                self._put_entry(key, entry)
                if kind == 'status' and not frame.get('item_id') and not frame.get('item'):
                    _flush_all()
                self._finish_streams(frame)
                self.revision += 1
                dirty = True
            _flush_all()
            if dirty:
                self._evict_if_needed()

    def _finish_streams(self, frame):
        outcome = frame.get('text')
        if (frame['kind'] != 'status' or frame.get('item_id') or frame.get('item')
                or outcome not in ('completed', 'failed', 'interrupted')):
            return
        frame_sid = frame.get('session_id')
        frame_turn = frame.get('turn_id')
        session_keys = tuple(self._keys_by_session.get(frame_sid) or ())
        for key in session_keys:
            entry = self.entries.get(key)
            if entry is None or entry.stream_outcome == 'not_in_final':
                continue
            if entry.session_id != frame_sid:
                continue
            if entry.kind == 'tool':
                # Settle orphaned streaming tool entries when turn finishes/fails/interrupts
                # so they leave _active_tools_by_session and never become immortal against MAX_ENTRIES eviction.
                turn_matches = (
                    frame_turn is None
                    or entry.turn_id is None
                    or entry.turn_id == frame_turn
                )
                if entry.streaming and turn_matches:
                    next_status = (
                        outcome
                        if entry.status in ('', 'started', 'delta', 'updated', 'inProgress')
                        else entry.status
                    )
                    self._put_entry(key, replace(
                        entry,
                        streaming=False,
                        status=next_status,
                        stream_outcome=entry.stream_outcome or ('turn_completed' if outcome == 'completed' else outcome),
                        version=entry.version + 1,
                    ))
                continue
            native_answer = (entry.response_format in NATIVE_TEXT_FORMATS and entry.reply_id
                             and entry.message_phase not in ('commentary', 'partial_answer'))
            if entry.turn_id == frame_turn and (entry.streaming or native_answer):
                self._put_entry(key, replace(
                    entry,
                    streaming=False,
                    stream_outcome='turn_completed' if outcome == 'completed' else outcome,
                    version=entry.version + 1,
                ))

    def _unmerged_native(self, entry):
        reply = self.entries.get(entry.reply_id)
        if (reply and reply.response_format in NATIVE_TEXT_FORMATS
                and _absorbed_reply(reply.kind, entry.message_phase)):
            entry.streaming, entry.stream_outcome = False, 'not_in_final'

    def _absorbed_frame(self, frame, key):
        reply = self.entries.get(frame.get('reply_id'))
        if reply is None or reply.response_format not in NATIVE_TEXT_FORMATS:
            return False
        previous = self.entries.get(key)
        phase = frame.get('message_phase') or (previous.message_phase if previous else None)
        if not _absorbed_reply(reply.kind, phase):
            return False
        text = frame.get('text', '')
        if frame.get('event') == 'delta' and previous:
            text = previous.text + text
        if text and text not in reply.text:
            return False
        if key in self.entries:
            self._pop_entry(key)
            self.revision += 1
        return True

    def _evict_if_needed(self):
        cap = self.MAX_ENTRIES
        if cap <= 0:
            return
        if cap != self._last_cap:
            self._evict_limit = cap
            self._last_cap = cap
        elif self._evict_limit < cap:
            self._evict_limit = cap
        if len(self.entries) <= self._evict_limit:
            return
        target = max(0, cap - max(1, cap // 10))
        need = len(self.entries) - target
        if need <= 0:
            return
        tiers = ([], [], [], [])
        for key, entry in self.entries.items():
            if entry.streaming:
                continue
            if entry.kind == 'tool':
                tiers[2 if tool_failed(entry) else 0].append((entry.created_at or 0, key))
            elif entry.kind in ('status', 'plan') and not entry.key.endswith(':connection'):
                tiers[1].append((entry.created_at or 0, key))
            elif entry.role == 'assistant' and entry.kind == 'message' and expert_entry(entry):
                tiers[3].append((entry.created_at or 0, key))
        evicted = 0
        for bucket in tiers:
            if evicted >= need:
                break
            if not bucket:
                continue
            bucket.sort(key=lambda item: item[0])
            for _created, key in bucket[:need - evicted]:
                self._pop_entry(key)
                evicted += 1
        if len(self.entries) > cap:
            self._evict_limit = len(self.entries) + max(1, cap // 10)
        else:
            self._evict_limit = cap

    def visible(self, agent_id=None, *, details=False):
        with self._lock:
            cache_key = (self.revision, len(self.entries))
            if self._visible_cache_key != cache_key:
                sorted_all = sorted(self.entries.values(), key=lambda entry: entry.created_at)
                visible_main = []
                by_agent = {}
                for entry in sorted_all:
                    if _main_entry(entry):
                        visible_main.append(entry)
                    if entry.agent_id:
                        by_agent.setdefault(entry.agent_id, []).append(entry)
                self._sorted_all = sorted_all
                self._visible_main = visible_main
                self._by_agent = by_agent
                self._visible_cache_key = cache_key
            if agent_id:
                return list(self._by_agent.get(agent_id, ()))
            if details:
                return list(self._sorted_all)
            return list(self._visible_main)


def _merge_tool_item(previous, current):
    merged = {**(previous or {}), **current}
    if (previous and previous.get('origin') == 'host' and 'result' in previous
            and current.get('origin') != 'host'):
        # Codex may echo only the lifecycle. Its empty payload must not erase a host receipt.
        merged.update({key: previous[key] for key in ('origin', 'result', 'arguments', 'tool', 'status', 'success')
                       if key in previous})
    return merged


def _host_result_state(entry):
    if not entry.item or entry.item.get('origin') != 'host' or 'result' not in entry.item:
        return
    result = entry.item['result']
    entry.streaming = False
    entry.status = result.get('status') or entry.item.get('status') or entry.status
    entry.exit_code = result.get('exit_code', entry.exit_code)


def _absorbed_reply(kind, phase):
    return kind == 'dialogue_error' or kind == 'dialogue_reply' and phase not in ('commentary', 'partial_answer')


def _main_entry(entry):
    if entry.role in ('user', 'system') or entry.kind == 'error':
        return True
    if entry.kind == 'tool':
        return tool_failed(entry)
    if entry.kind == 'status':
        return entry.key.endswith(':connection')
    return not expert_entry(entry)


def tool_name(item):
    name = item.get('tool') or item.get('name') or item['type']
    labels_zh = {
        'plumb_lab_material': '读取安装包', 'plumb_lab_read': '读取远程文件',
        'plumb_lab_inspect': '检查远程目录', 'plumb_lab_run': '执行 SSH 命令',
        'plumb_lab_prepare': '准备运行环境', 'plumb_lab_upload': '上传研究材料',
        'plumb_lab_verify': '检查服务就绪', 'plumb_environment_record': '记录环境进度',
        'plumb_docs_read': '读取安装资料', 'dynamicToolCall': '工具调用',
        'plumb_observations': '检索已有观测',
        'plumb_session_read': '读取本会话材料',
        'plumb_artifact_submit': '暂存交付文件', 'plumb_prerequisite_request': '申请前置准备',
        'plumb_prerequisite_execute': '执行前置准备',
        'plumb_dialogue_assess': '评估消息意图',
        'commandExecution': '执行命令', 'fileChange': '更新文件',
    }
    labels_en = {
        'plumb_lab_material': 'Read archive material', 'plumb_lab_read': 'Read remote file',
        'plumb_lab_inspect': 'Inspect remote dir', 'plumb_lab_run': 'Run lab command',
        'plumb_lab_prepare': 'Prepare lab runtime', 'plumb_lab_upload': 'Upload material',
        'plumb_lab_verify': 'Verify service readiness', 'plumb_environment_record': 'Record env progress',
        'plumb_docs_read': 'Read setup docs', 'dynamicToolCall': 'Tool call',
        'plumb_observations': 'Query observations',
        'plumb_session_read': 'Read session material',
        'plumb_artifact_submit': 'Stage delivery file', 'plumb_prerequisite_request': 'Request prerequisite',
        'plumb_prerequisite_execute': 'Execute prerequisite',
        'plumb_dialogue_assess': 'Assess operator intent',
        'commandExecution': 'Execute command', 'fileChange': 'Update file',
    }
    labels = labels_en if is_en() else labels_zh
    title = labels.get(name, name)
    args = item.get('arguments')
    if isinstance(args, dict) and name in ('plumb_lab_material', 'plumb_lab_read', 'plumb_lab_inspect'):
        path = args.get('member') or args.get('path') or ''
        if isinstance(path, str) and path:
            title += tr('：', ': ') + path.rstrip('/').rsplit('/', 1)[-1]
    return title


def tool_action(entry):
    if entry.item:
        return tool_name(entry.item)
    fallback = tr('工具调用', 'Tool call')
    command = entry.command.splitlines()[0] if entry.command else fallback
    if command.startswith('lab '):
        return tool_name({'type': 'dynamicToolCall', 'tool': 'plumb_lab_' + command.split()[1]})
    return fallback if command == 'dynamicToolCall' else command


def entry_title(entry):
    if entry.role == 'user':
        target = f' → {entry.agent_id}' if entry.agent_id else ''
        if entry.audience == 'lead':
            target = ''
        if is_en():
            badge = {'queued': ' · queued', 'delivered': ' · delivered',
                     'assessed': ' · assessed', 'recorded': ' · recorded',
                     'cancelled': ' · cancelled'}.get(entry.status, '')
            if entry.reply_status:
                badge = {'queued': ' · queued', 'answering': ' · replying', 'waiting': ' · waiting on Leader',
                         'answered': ' · answered', 'failed': ' · reply failed', 'dismissed': ' · skipped',
                         'needs_clarification': ' · needs clarification'}.get(entry.reply_status, '')
            return 'You' + target + badge
        badge = {'queued': ' · 已排队', 'delivered': ' · 已投递',
                 'assessed': ' · 已评估', 'recorded': ' · 仅记录',
                 'cancelled': ' · 未处理，已取消'}.get(entry.status, '')
        if entry.reply_status:
            badge = {'queued': ' · 等待回复', 'answering': ' · 正在回复', 'waiting': ' · 等待 Leader',
                     'answered': ' · 已回复', 'failed': ' · 回复失败', 'dismissed': ' · 已跳过',
                     'needs_clarification': ' · 等待补充'}.get(entry.reply_status, '')
        return '你' + target + badge
    if entry.role == 'system':
        return tr('系统', 'System')
    if entry.kind == 'summary':
        return tr('研究总结', 'Research Summary')
    if entry.kind in ('status', 'error') and not expert_entry(entry):
        return tr('研究状态', 'Research Status')
    title = short_expert_title(entry.label)
    if expert_entry(entry) and entry.agent_id:
        title += f' · {entry.agent_id}'
    if entry.stream_outcome == 'not_in_final':
        return title + tr(' · 未归并的过程正文', ' · unmerged process text')
    if entry.stream_outcome in ('failed', 'interrupted'):
        return title + tr(' · 本轮未完成的已观察正文', ' · partial observed text')
    if entry.stream_outcome == 'turn_completed':
        return title + tr(' · 本轮已结束的过程正文', ' · finished turn text')
    return title + (tr(' · 正在回复', ' · replying') if entry.streaming and entry.kind == 'message' else '')


def tool_text(entry, expanded=False):
    failed = tool_failed(entry)
    state = (
        tr('执行失败', 'Failed')
        if failed
        else (tr('执行中', 'Running') if entry.streaming else tr('工具已返回', 'Tool Returned'))
    )
    title = tool_action(entry)
    if not expanded:
        return tr(
            f'› {state} · {title}\n  在专家过程中选中此项，按 Enter 展开完整记录',
            f'› {state} · {title}\n  Select in specialist timeline and press Enter for full record',
        )
    result = '\n\n' + entry.text if entry.text else ''
    if entry.item is not None:
        result += '\n\n' + json.dumps(entry.item, ensure_ascii=False, indent=2)
    code = tr(f'\n\n退出码：{entry.exit_code}', f'\n\nExit code: {entry.exit_code}') if entry.exit_code is not None else ''
    return entry.command + result + code
