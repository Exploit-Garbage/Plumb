"""Narrate recorded dispatch and delivery facts, independently of model turn receipts."""

from collections import defaultdict

from plumb.cli.i18n import is_en, tr
from plumb.cli.terminal_render import expert_title, public_excerpt, short_expert_title, tool_action
from plumb.cli.cleanup_display import cleanup_text

PHASES = {'observed': '观察已记录', 'unobserved': '尚未观察', 'succeeded': '操作已完成',
          'planned': '已列入计划', 'running': '正在执行', 'accepted': '交付已接纳', 'waiting': '等待条件就绪',
          'blocked': '已阻塞', 'completed': '工单已完成', 'rejected': '交付未接纳',
          'paused': '已暂停', 'cancelled': '已停止', 'skipped': '已跳过', 'failed': '执行失败'}
PHASES.update(reviewing='正在验收交付', rework='等待补充交付', startup_retry='等待重试启动',
              provider_retry='等待服务商限流恢复', plan_decided='计划已评估',
              checkpoint_recovered='检查点错误已恢复', format_repair='等待交付纠正',
              format_repair_running='正在纠正交付',
              format_blocked='交付格式恢复未成功', replaced='已有显式替代工单',
              external_input='等待用户补充外部条件',
              cleanup_pending='清理待确认',
              stage_recorded='前置事实已取得，专家报告仍须验收')
PHASES_EN = {
    'observed': 'Observation recorded', 'unobserved': 'Not observed', 'succeeded': 'Operation succeeded',
    'planned': 'Planned', 'running': 'Running', 'accepted': 'Delivery accepted', 'waiting': 'Waiting on prerequisite',
    'blocked': 'Blocked', 'completed': 'WorkOrder completed', 'rejected': 'Delivery rejected',
    'paused': 'Paused', 'cancelled': 'Stopped', 'skipped': 'Skipped', 'failed': 'Failed',
    'reviewing': 'Verifying delivery', 'rework': 'Awaiting rework', 'startup_retry': 'Awaiting startup retry',
    'provider_retry': 'Awaiting provider rate-limit cooldown', 'plan_decided': 'Plan assessed',
    'checkpoint_recovered': 'Checkpoint recovered', 'format_repair': 'Awaiting format repair',
    'format_repair_running': 'Repairing format', 'format_blocked': 'Format repair blocked',
    'replaced': 'Superseded by replacement order', 'external_input': 'Awaiting operator external input',
    'cleanup_pending': 'Cleanup unconfirmed', 'stage_recorded': 'Stage recorded; report still awaits verification',
}
STAGES = {'environment_observations': '环境观察', 'execution': '实验节点操作',
          'material_identification': '材料识别', 'install_docs': '安装资料查询',
          'material_preparation': '解包与材料准备', 'deployment': 'ECS 部署',
          'readiness': '就绪检查', 'research': '研究', 'compatibility': '运行兼容性检查',
          'environment_repair': '环境与依赖修复', 'prerequisite': '前置诊断与材料准备', 'cleanup': '执行清理'}
STAGES_EN = {'environment_observations': 'Environment observation', 'execution': 'Lab operation',
             'material_identification': 'Material identification', 'install_docs': 'Install docs lookup',
             'material_preparation': 'Extraction & prep', 'deployment': 'Lab deployment',
             'readiness': 'Readiness check', 'research': 'Research', 'compatibility': 'Runtime compatibility',
             'environment_repair': 'Environment repair', 'prerequisite': 'Prerequisite prep', 'cleanup': 'Cleanup'}


def stage_name(key: str | None) -> str:
    if is_en():
        return STAGES_EN.get(key or '', 'Research')
    return STAGES.get(key or '', '研究')


def _phase_label(event):
    stage, phase = event.get('stage'), event['phase']
    if stage and phase == 'completed':
        return tr('部署操作完成', 'Deployment completed') if stage == 'deployment' else tr('阶段已完成', 'Stage completed')
    if phase == 'ready':
        return tr('实际就绪验证通过', 'Live readiness verified') if stage == 'readiness' else tr('阶段结果已记录', 'Stage result recorded')
    if phase == 'static_only':
        return tr('仅静态研究（动态未完成）', 'Static-only research (dynamic pending)')
    return (PHASES_EN if is_en() else PHASES).get(phase, phase)


def _details(event):
    if event.get('cleanup_pending'):
        return cleanup_text(event)
    text = event.get('wait_reason') or event.get('text') or event.get('goal')
    if event['phase'] == 'accepted':
        text = ''
    lines = [text] if text else []
    if event['phase'] != 'accepted' and event.get('delivery_reason') and event['delivery_reason'] != text:
        lines.append(tr('原交付诊断：', 'Prior delivery diagnostic: ') + public_excerpt(event['delivery_reason']))
    operation = event.get('operation', {})
    if operation.get('command'):
        lines.append(tr('命令：', 'Command: ') + public_excerpt(operation['command']))
    if operation.get('exit_code') is not None:
        lines.append(tr('退出码：', 'Exit code: ') + str(operation['exit_code']))
    if operation.get('error'):
        lines.append(tr('原因：', 'Reason: ') + public_excerpt(operation['error']))
    for zh_lbl, en_lbl, field in (('观察', 'Observation', 'observations'), ('阻塞', 'Blocker', 'blockers')):
        lines.extend(
            tr(f'{zh_lbl}：{public_excerpt(item)}', f'{en_lbl}: {public_excerpt(item)}')
            for item in event.get(field, [])[:2] if item != text
        )
    return '\n'.join(lines)


class ProgressTranscript:
    def __init__(self):
        self.seen = set()

    def render(self, state, *, details=False):
        blocks = []
        for record in progress_records(state, details=details):
            identity = details, record['key']
            if identity in self.seen:
                continue
            self.seen.add(identity)
            blocks.append(f'\n**{record["title"]}**\n\n' + record['text'] + '\n\n')
        return ''.join(blocks)

    def activity(self, entries, now, *, working):
        return ''


def progress_records(state, *, details=False):
    """Project the same host facts for native history and the full conversation reader."""
    records = []
    agents = state.get('research_members', ())
    by_work = defaultdict(list)
    for agent in agents:
        for work in agent.get('work_orders', ()):
            by_work[work['work_order_id']].append((agent, work))
    member_names = {}
    for event in state.get('progress', ()):
        if not details and not _important(event, state):
            continue
        owner = _event_owner(event, agents, by_work=by_work, member_names=member_names)
        records.append({'key': ('progress', _progress_key(event)),
                        'title': owner if event['phase'] == 'accepted' else tr('研究进展', 'Research Progress'),
                        'text': _progress_text(event, owner)})
    for handoff in state.get('research_handoffs', ()) if details else ():
        records.append({'key': ('handoff', handoff['key']), 'title': tr('研究交接', 'Research Handoff'), 'text': handoff['text']})
    return records


def _important(event, state=None):
    phase = event['phase']
    if event.get('cleanup_pending') or phase in ('cleanup_pending', 'external_input'):
        return True
    if phase == 'accepted' and event.get('stage') == 'research':
        return bool(event.get('observations') and event.get('evidence_ids'))
    if phase in ('blocked', 'failed', 'format_blocked'):
        return (state or {}).get('status') in ('blocked', 'failed', 'pausing', 'cancelling')
    if phase in ('ready', 'static_only'):
        return bool(event.get('evidence_ids'))
    if phase == 'replaced':
        return True
    return False


def _event_owner(event, agents, *, by_work=None, member_names=None):
    from plumb.cli.research_members import member_name

    work_order_id = event.get('work_order_id')
    if by_work is not None:
        matches = by_work.get(work_order_id, ()) if work_order_id is not None else ()
    else:
        matches = [(agent, work) for agent in agents for work in agent.get('work_orders', ())
                   if work['work_order_id'] == work_order_id]
    delivery_owners = [agent for agent, work in matches
                       if work.get('delivery_agent_id') == agent['agent_id']]
    owners = [agent for agent, _work in matches if agent['agent_id'] == event.get('agent_id')]
    if event['phase'] == 'accepted':
        owners = delivery_owners or owners
    if not owners and len(matches) == 1:
        owners = [matches[0][0]]
    if owners:
        owner = owners[0]
        if member_names is not None:
            agent_id = owner['agent_id']
            if agent_id not in member_names:
                member_names[agent_id] = member_name(owner, agents)
            return member_names[agent_id]
        return member_name(owner, agents)
    name = short_expert_title(event.get('expert_id') or 'conductor')
    return name + (f' · {work_order_id}' if work_order_id else '')


def activity_text(entries):
    tools = [entry for entry in entries if entry.kind == 'tool']
    if not tools:
        return ''
    active = [entry for entry in tools if entry.streaming]
    current = (active or tools)[-1]
    count = sum(not entry.streaming for entry in tools)
    own_count = sum(not entry.streaming and (entry.agent_id or entry.label) ==
                    (current.agent_id or current.label) for entry in tools)
    action = tr('正在', 'running') if active else tr('最近返回', 'last returned')
    command = tool_action(current)
    return tr(
        f'{expert_title(current.label)} {action}：{command[:80]} · '
        f'本专家累计 {own_count} 次，本轮全部专家累计 {count} 次工具调用',
        f'{expert_title(current.label)} {action}: {command[:80]} · '
        f'{own_count} call(s) by specialist, {count} total tool calls',
    )


def _progress_key(event):
    return (event.get('id'), event.get('work_order_id'),
            event.get('stage'), event['phase'],
            event.get('attempt'),
            event.get('agent_id'), event.get('environment_outcome'), _details(event),
            tuple(event.get('evidence_ids', ())))


def _progress_text(event, expert):
    if event.get('cleanup_pending'):
        return cleanup_text(event)
    if event['phase'] == 'plan_decided':
        return event['text']
    stage = stage_name(event.get('stage'))
    phase = event['phase']
    if phase == 'running':
        started = tr('曾启动', 'previously started') if event.get('historical') else tr('已启动', 'started')
        title = tr(f'宿主{started} **{expert}** 的{stage}工单。', f'Host {started} {stage} WorkOrder for **{expert}**.')
        if event.get('source') == 'environment_progress':
            started_op = tr('曾开始', 'previously started') if event.get('historical') else tr('已开始', 'started')
            title = tr(f'{stage}：操作{started_op}。负责人：**{expert}**。', f'{stage}: operation {started_op}. Owner: **{expert}**.')
    elif phase == 'planned':
        title = tr(f'接下来进行{stage}，由 **{expert}** 负责。', f'Next stage {stage}, assigned to **{expert}**.')
    elif phase == 'waiting':
        title = tr(f'**{expert}** 的{stage}正在等待前置条件。', f'**{expert}** ({stage}) is waiting on prerequisites.')
    elif phase == 'external_input':
        title = tr(
            f'**{expert}** 需要你补充外部条件，相关工单已停止自动重试。',
            f'**{expert}** requires external input; automatic retries paused.',
        )
    elif phase == 'reviewing':
        title = tr(f'**{expert}** 已结束本轮执行，正在核验产物与准出条件。', f'**{expert}** finished execution; verifying artifacts & exit gate.')
    elif phase == 'rework':
        title = tr(f'**{expert}** 的交付需要补充，已安排返工。', f'**{expert}** delivery needs rework; scheduled follow-up.')
    elif phase == 'startup_retry':
        title = tr(f'**{expert}** 启动未成功，正在等待重试；其他独立工作继续。', f'**{expert}** startup failed; awaiting retry while independent work continues.')
    elif phase == 'provider_retry':
        title = tr(f'**{expert}** 遇到服务商限流，正在等待冷却后恢复本次工作。', f'**{expert}** hit provider rate limit; waiting for cooldown.')
    elif phase == 'accepted':
        title = _accepted_text(event, expert, stage)
    else:
        phase_label = (
            tr('本次操作失败', 'Operation failed')
            if event.get('stage') == 'execution' and phase == 'failed'
            else _phase_label(event)
        )
        title = tr(f'{stage}：{phase_label}。负责人：**{expert}**。', f'{stage}: {phase_label}. Owner: **{expert}**.')
    details = _details(event)
    if event.get('evidence_ids'):
        sep = tr('、', ', ')
        details += ('\n' if details else '') + tr('证据：', 'Evidence: ') + sep.join(event['evidence_ids'][:3])
    return title + ('\n\n' + details if details else '')


def _accepted_text(event, expert, stage):
    outcome = event.get('environment_outcome')
    endings_zh = {'blocked': '阻塞报告已接纳，服务未就绪。',
                  'repair_recorded': '依赖检查或修复记录已接纳，尚待部署与就绪验证。',
                  'awaiting_readiness': '部署记录已接纳，服务尚未通过实际就绪验证。',
                  'ready': '实际就绪验证通过。',
                  'recorded': '阶段记录已接纳，服务就绪仍以实际验证为准。'}
    endings_en = {'blocked': 'Blocked report accepted; service not ready.',
                  'repair_recorded': 'Repair record accepted; deployment & readiness verification pending.',
                  'awaiting_readiness': 'Deployment recorded; live readiness verification still pending.',
                  'ready': 'Live readiness verification passed.',
                  'recorded': 'Stage record accepted; readiness requires live verification.'}
    endings = endings_en if is_en() else endings_zh
    if outcome in endings:
        return tr(f'**{expert}** 的{stage}：', f'**{expert}** ({stage}): ') + endings[outcome]
    if event.get('stage') == 'research':
        return tr('研究观察 · 交付已接纳。', 'Research observation · delivery accepted.')
    return tr(
        f'**{expert}** 已提交{stage}结果，工单交付已接纳。',
        f'**{expert}** submitted {stage} results; delivery accepted.',
    )
