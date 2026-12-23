"""A bounded research summary from current public records, without inferred progress."""

from collections import Counter
from plumb.cli.planning_display import planning_text
from plumb.cli.terminal_render import extract_zero_day_findings

from plumb.cli.research_members import (
    _clip, _current_work, _wait_reason, member_category, member_phase,
)


def summary_lines(controller, width=80):
    state = controller.state
    agents = [row for row in controller.agents if row.get('role') != 'lead']
    counts = Counter(member_category(member_phase(row, state)) for row in agents)
    question = _question(agents, state)
    meaning = _attention(controller, agents, state) or _progress(agents, state)
    # Counts have a compact spelling on narrow terminals, never an omitted tail
    # which silently turns the visible members into the task's whole population.
    lines = [_clip(question, width), _clip(meaning, width), _population(counts, len(agents), width)]
    if deliveries := state.get('stage_deliveries'):
        positive = [
            row for row in deliveries
            if row.get('publication_scope') not in ('limited_report', 'accepted_stage_chain_unverified_poc')
        ]
        chains = [
            row for row in deliveries
            if row.get('publication_scope') == 'accepted_stage_chain_unverified_poc'
        ]
        limited = [row for row in deliveries if row.get('publication_scope') == 'limited_report']
        if positive:
            lines.append(f'已有阶段成果：{len(positive)} 份 · 输入 /report 查看文件和成果包')
        if chains:
            lines.append(f'已跑通攻击链材料：{len(chains)} 份（待 PoC 固化与双审，非最终 0day）· 输入 /report 查看本机路径')
        if limited:
            lines.append(f'受限阻塞快照：{len(limited)} 份（非研究结论，原 Goal 未验收）· 输入 /report 查看')
    for row in _controller_zero_days(controller, state):
        lines.append(
            f'0day 已落盘：{row["directory_path"]}/（含 poc.py、{row["vul_name"]}.md、evidence/）'
        )
    return lines


def _controller_zero_days(controller, state):
    if not isinstance(state, dict):
        return []
    items = extract_zero_day_findings(state)
    if items:
        return items
    if 'zero_day_events' in state:
        raw_events = state.get('zero_day_events')
        return extract_zero_day_findings({'events': raw_events}) if isinstance(raw_events, (list, tuple)) else []
    if any(key in state for key in ('zero_day_outputs', 'zero_day_output', 'zero_day_exported', 'events')):
        return []
    cached = getattr(controller, '_cached_zero_days', None)
    if cached is not None:
        return cached
    if not state.get('task_id'):
        return []
    store = getattr(controller, 'store', None) or getattr(
        getattr(getattr(controller, 'terminal', None), 'service', None), '_store', None
    )
    if store is None or not hasattr(store, 'list_events'):
        return []
    try:
        events = store.list_events(
            state['task_id'], kinds=('zero_day_exported', 'zero_day_retracted'),
        )
    except Exception:
        return []
    return extract_zero_day_findings({'events': events})


def _question(agents, state):
    if not state.get('task_id'):
        return '尚无研究任务 · 可以先讨论；开始执行仍需明确授权'
    active = [_current_work(row) for row in agents if member_phase(row, state) == 'running']
    goals = list(dict.fromkeys(row['goal'] for row in active if row.get('goal')))
    goal = goals[0] if goals else state.get('goal') or '当前目标尚无可显示记录'
    parallel = f' · 另有 {len(goals) - 1} 项并行问题' if len(goals) > 1 else ''
    return '当前问题：' + goal + parallel


def _attention(controller, agents, state):
    cleanup = state.get('cleanup_pending')
    if cleanup and cleanup.get('blocked'):
        return '清理未确认：' + cleanup['reason']
    status = state.get('status')
    controls = {'pausing': '正在暂停：等待执行退出和清理确认；讨论不会恢复研究',
                'cancelling': '正在终止：等待执行退出和清理确认；旧授权不会恢复',
                'paused': '研究已暂停；可继续讨论，执行须明确继续',
                'cancelled': '研究已停止；旧任务授权不再用于执行，新研究须明确新建'}
    if status in controls:
        return controls[status]
    if controller.authorization_action:
        return '等待授权配置；请求已保留，尚未开始研究'
    if status == 'running' and state.get('approval') in ('pending_approval', 'rejected', 'stopped'):
        return '执行尚未获准；输入与讨论不等于批准研究'
    if status in ('blocked', 'failed'):
        return '当前阻塞：' + (state.get('stop_reason') or '执行未完成，原因见 /report')
    if status == 'completed':
        return '研究已结束；目标独立验收与未决项见 /report，工单完成不代替目标验收'
    if planning := planning_text(state):
        return planning
    if any(row.get('status') == 'queued' for row in state.get('leader_inputs', ())):
        return '补充已记录，等待 Lead 评估；尚不能视为已生效'
    return _waiting(agents, state)


def _waiting(agents, state):
    reasons = list(dict.fromkeys(_wait_reason(_current_work(row), state) for row in agents
                                if member_category(member_phase(row, state)) in ('waiting', 'blocked')))
    reasons = [reason for reason in reasons if reason]
    if not reasons:
        reasons = list(dict.fromkeys(row['reason'] for row in state.get('scheduling', {}).get('waiting', ())
                                    if row.get('reason')))
    if not reasons:
        return ''
    active = any(row.get('current_session_id') and member_phase(row, state) in ('running', 'review_running')
                 for row in agents)
    prefix = '部分工作等待：' if active else '等待条件：'
    other = f' · 另 {len(reasons) - 1} 项见专家总览' if len(reasons) > 1 else ''
    return prefix + reasons[0] + other


def _progress(agents, state):
    accepted = {work['work_order_id']: work for agent in agents for work in agent.get('work_orders', ())
                if work.get('observations') and work.get('evidence_ids')
                and work.get('delivery_agent_id') == agent.get('agent_id')}
    if accepted:
        reviewed = sum(bool(work.get('review_delivery_id')) for work in accepted.values())
        return (f'已接纳 {len(accepted)} 项有据研究记录 · 其中 {reviewed} 项有独审回执'
                '；目标验收见 /report')
    timing = state.get('research_start') or {}
    if timing.get('result'):
        return '已记录可复查的候选成果；Lead 资格判断不等于独立验收'
    if timing.get('research'):
        return '已记录与目标关联的研究观察；研究成果仍待交付核验'
    if not state.get('task_id'):
        return '输入交给 Lead；浏览专家过程不会改变收件人或开始执行'
    return '尚无已接纳的有据研究记录；正在执行不代表已有结论'


def _population(counts, total, width):
    labels = {'running': '执行', 'waiting': '等待', 'reviewing': '复核', 'completed': '完成',
              'paused': '暂停/退出', 'blocked': '阻塞', 'other': '其他'}
    if width < 55:
        labels.update(running='执', waiting='等', reviewing='审', completed='完', paused='停/退',
                      blocked='阻', other='其')
    keys = ['running', 'waiting', 'reviewing', 'completed']
    keys.extend(key for key in ('paused', 'blocked', 'other') if counts[key])
    return f'专家 {total} · ' + ' '.join(f'{labels[key]} {counts[key]}' for key in keys)
