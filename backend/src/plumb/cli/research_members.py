"""Member names, public research facts and dependency handoffs for terminal views."""

from functools import lru_cache
import json
from pathlib import Path
import unicodedata

from plumb.cli.i18n import is_en, tr
from plumb.cli.terminal_render import public_message, status_label
from plumb.cli.usage_display import usage_text


_NAMES = {
    'api_extractor': '接口分析',
    'auth_auditor': '加固绕过方案',
    'auth_rce_expert': '认证RCE',
    'binary_exploit_architect': '二进制利用链',
    'binary_symbol_resolver': '符号地址规划',
    'bypass_tester': '加固绕过实测',
    'chain_analyst': '攻击链构造',
    'code_restorer': '代码还原',
    'conductor': 'Leader',
    'cred_config_hunter': '凭据配置',
    'deployment_engineer': '部署',
    'dynamic_prober': '动态验证',
    'env_doctor': '环境诊断',
    'env_restorer': '环境清理交接',
    'extractor': '材料提取',
    'heap_layout_planner': '堆布局规划',
    'poc_author': 'PoC 固化',
    'predeploy_planner': '安装规划',
    'remote_oracle_planner': '远程原语规划',
    'report_compliance': '合规审查',
    'report_writer': '报告撰写',
    'review_attack_validator': '机器触发验证',
    'review_falsifier': '结论证伪',
    'review_merge_auditor': '根因合并审计',
    'review_oracle': '异构第二意见',
    'review_reanalyst': '独立复核',
    'runtime_object_forger': '对象伪造规划',
    'sca_analyst': '供应链分析',
    'surface_mapper': '攻击面',
    'unauth_identity_harvester': '未授权身份收割',
    'vuln_admin_surface': '管理调试面',
    'vuln_authz_horizontal': '水平越权',
    'vuln_authz_vertical': '垂直越权',
    'vuln_business_logic': '业务逻辑竞态',
    'vuln_code_exec': '代码命令执行',
    'vuln_crypto_misuse': '加密误用',
    'vuln_deserialization': '反序列化',
    'vuln_file_access': '文件读写包含',
    'vuln_http_protocol': 'HTTP协议路由',
    'vuln_mem_primitive': '内存读写原语',
    'vuln_object_injection': '对象注入派发',
    'vuln_protocol_auth': '协议认证握手',
    'vuln_rop_chain': 'ROP利用链',
    'vuln_route_bypass': '路由绕过',
    'vuln_sandbox_app': '应用沙箱逃逸',
    'vuln_sandbox_runtime': '运行时沙箱逃逸',
    'vuln_server_injection': '服务端注入',
    'vuln_sqli': 'SQL 注入',
    'vuln_ssrf': 'SSRF 请求伪造',
    'vuln_xxe_xml': 'XML/XXE 处理',
}


@lru_cache(maxsize=1)
def _roster_names() -> dict[str, str]:
    roster_path = (Path(__file__).resolve().parents[1]
                   / 'modules' / 'knowledge' / 'content' / 'experts' / 'roster.json')
    try:
        payload = json.loads(roster_path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError):
        return {}
    experts = payload.get('experts')
    if not isinstance(experts, dict):
        return {}
    return {
        str(expert_id): str(meta['name'])
        for expert_id, meta in experts.items()
        if isinstance(meta, dict) and meta.get('name')
    }
_PHASES = {
    'accepted': '交付已接纳', 'completed': '工单已完成', 'reviewing': '等待独审',
    'review_running': '独审中',
    'planned': '等待调度', 'rework': '补充交付', 'startup_retry': '等待重启',
    'provider_retry': '等待服务恢复', 'format_repair': '等待交付纠正',
    'format_repair_running': '正在纠正交付',
    'format_blocked': '交付格式阻塞', 'running': '研究中', 'idle': '等待工作',
    'stage_recorded': '前置已取得，报告待验收', 'replaced': '已有替代工单',
    'cleanup_pending': '清理待确认',
}
_PHASES_EN = {
    'accepted': 'Accepted', 'completed': 'Completed', 'reviewing': 'Awaiting Review',
    'review_running': 'Reviewing',
    'planned': 'Planned', 'rework': 'Needs Rework', 'startup_retry': 'Startup Retry',
    'provider_retry': 'Rate-Limit Retry', 'format_repair': 'Format Repair',
    'format_repair_running': 'Repairing Format',
    'format_blocked': 'Format Blocked', 'running': 'Running', 'idle': 'Idle',
    'stage_recorded': 'Stage Recorded', 'replaced': 'Superseded',
    'cleanup_pending': 'Awaiting Cleanup',
    '规划中': 'Planning', '等待评估建议': 'Awaiting Assessment',
}


def member_name(agent, agents=()):
    name = _base_name(agent)
    peers = [row for row in agents if _base_name(row) == name]
    if len(peers) < 2:
        return name
    identifier = agent.get('agent_id', '')
    suffix = identifier.removeprefix('agent-')
    return f'{name}·{suffix}'


def _base_name(agent):
    if agent.get('role') == 'lead':
        return 'Leader'
    expert_id = agent.get('expert_id')
    if is_en():
        from plumb.cli.expert_projection import _EN_EXPERT_NAMES

        if expert_id in _EN_EXPERT_NAMES:
            return _EN_EXPERT_NAMES[expert_id]
        label = str(agent.get('label') or '').strip()
        if label and all(ord(ch) < 0x4E00 or ord(ch) > 0x9FFF for ch in label):
            return label
        if expert_id:
            return str(expert_id).replace('_', ' ').title()
        return 'Specialist'
    if expert_id in _NAMES:
        return _NAMES[expert_id]
    roster = _roster_names()
    if expert_id in roster:
        return roster[expert_id]
    return agent.get('label') or expert_id or '研究员'


def member_status(agent, state=None):
    phase = member_phase(agent, state)
    phases = _PHASES_EN if is_en() else _PHASES
    return phases.get(phase, status_label(phase))


def member_phase(agent, state=None):
    """Keep task controls and current work facts shared by every member view."""
    state = {'status': agent.get('task_status'), **(state or {})}
    work = _current_work(agent)
    phase = _owned_phase(agent, work)
    task_status = state.get('status')
    stopped = task_status in ('paused', 'pausing', 'cancelled', 'cancelling', 'blocked', 'failed')
    if stopped and phase not in ('accepted', 'completed', 'replaced', 'cancelled', 'skipped'):
        phase = task_status
        cleanup = state.get('cleanup_pending') or {}
        owned_cleanup = cleanup.get('blocked') and not cleanup.get('dependency_only')
        if agent.get('task_cleanup_blocked') or owned_cleanup:
            return 'cleanup_pending'
    if phase == 'running' and work.get('exit_review_for'):
        phase = 'review_running'
    if agent.get('role') == 'lead':
        if phase in ('format_repair', 'format_repair_running', 'cleanup_pending', 'review_running', 'reviewing'):
            return phase
        planning = agent.get('current_session_id') and task_status == 'running'
        phase = 'idle' if phase == 'running' and not agent.get('current_session_id') else phase
        phase = '规划中' if planning else _lead_state(state, phase)
    return phase


def _owned_phase(agent, work):
    # A formatter and author can share a work record without sharing its live Session
    # or accepted delivery. Keep that work's audit state, but count each actual owner.
    if agent.get('current_session_id'):
        if work.get('phase') in ('format_repair_running', 'cleanup_pending', 'format_repair'):
            return work['phase']
        return 'review_running' if work.get('exit_review_for') else 'running'
    phase = work.get('phase') or agent.get('status', 'idle')
    if phase in ('accepted', 'completed'):
        return phase if work.get('delivery_agent_id') == agent.get('agent_id') else 'idle'
    if phase in ('running', 'review_running', 'format_repair_running'):
        return 'idle'
    if 'latest_session_agent_id' in work and work['latest_session_agent_id'] != agent.get('agent_id'):
        return 'idle'
    return phase


def member_category(phase):
    """Count each member once; completion is a work fact, never target acceptance."""
    if phase in ('running', '规划中', 'format_repair_running'):
        return 'running'
    if phase in ('reviewing', 'review_running'):
        return 'reviewing'
    if phase in ('accepted', 'completed'):
        return 'completed'
    if phase in ('paused', 'pausing', 'cancelling', 'cleanup_pending'):
        return 'paused'
    if phase in ('blocked', 'failed', 'format_blocked'):
        return 'blocked'
    if phase in ('pending', 'planned', 'waiting', 'runtime_prerequisite', 'external_input', 'host_control',
                 'research_input', 'rework', 'startup_retry', 'provider_retry',
                 'format_repair', 'stage_recorded', '等待评估建议'):
        return 'waiting'
    return 'other'


def _lead_state(state, phase):
    if state.get('status') in ('paused', 'pausing', 'blocked', 'cancelled', 'cancelling', 'completed', 'failed'):
        return state['status']
    if any(row.get('status') == 'queued' for row in state.get('leader_inputs', [])):
        return '等待评估建议'
    return phase


def _current_work(agent):
    works = agent.get('work_orders', [])
    return next((row for row in works if row['work_order_id'] == agent.get('current_work_id')),
                works[-1] if works else {})


def _wait_reason(work, state):
    if work.get('wait_reason'):
        return work['wait_reason']
    if work.get('blockers'):
        return tr('；', '; ').join(work['blockers'])
    if work.get('phase') in ('blocked', 'failed', 'format_blocked') and work.get('text'):
        return work['text']
    waiting = state.get('scheduling', {}).get('waiting', [])
    return next((row.get('reason', '') for row in waiting
                 if row.get('work_order_id') == work.get('work_order_id')), '')


def member_detail(agent, entries=()):
    current = _current_work(agent)
    goal = current.get('goal') or agent.get('task_goal') or tr('尚无关联工单', 'No linked work order')
    rows = [
        tr('当前任务：', 'Current focus: ') + _clip(goal, 160),
        tr(f'职责：{member_name(agent)} · {member_status(agent)}', f'Role: {member_name(agent)} · {member_status(agent)}'),
    ]
    if agent.get('task_status'):
        rows.append(
            tr('任务状态：', 'Task status: ')
            + status_label(agent['task_status'])
            + tr('；以下工单状态来自持久记录。', '; work order states below are from durable records.')
        )
    rows.append(usage_text(agent.get('usage')))
    rows.extend(_public_entries(agent, entries))
    if current:
        rows.extend(_work_detail(current)[2:])
    rows.extend([
        tr('\n身份与工单记录', '\nIdentity & Work Orders'),
        tr(
            f'成员：{agent.get("agent_id", "")} · {agent.get("expert_id", "conductor")}',
            f'Member: {agent.get("agent_id", "")} · {agent.get("expert_id", "conductor")}',
        ),
    ])
    if agent.get('current_session_id'):
        rows.append(tr('执行会话：', 'Active session: ') + agent['current_session_id'])
    for work in reversed(agent.get('work_orders', [])):
        rows.extend(_work_detail(work))
    return '\n'.join(rows)


def _work_detail(work):
    phase = work.get('phase') or work.get('status', '')
    phases = _PHASES_EN if is_en() else _PHASES
    rows = [
        tr(
            f'\n工单 {work["work_order_id"]} · {phases.get(phase, status_label(phase))}',
            f'\nWorkOrder {work["work_order_id"]} · {phases.get(phase, status_label(phase))}',
        ),
        tr('研究目标：', 'Objective: ') + work.get('goal', ''),
    ]
    if work.get('wait_reason'):
        rows.append(tr('等待原因：', 'Wait reason: ') + work['wait_reason'])
    if work.get('depends_on'):
        rows.append(tr('依赖工单：', 'Depends on: ') + tr('、', ', ').join(work['depends_on']))
    if work.get('blockers'):
        rows.append(tr('已接纳报告中的未决问题：', 'Open items in accepted report: ') + tr('；', '; ').join(work['blockers']))
    if work.get('observations'):
        rows.append(tr('已接纳研究记录（结论范围以引用证据为准）：', 'Accepted findings (bounded by cited evidence):'))
        rows.extend('  ' + value for value in work['observations'])
    if work.get('evidence_ids'):
        rows.append(tr('证据：', 'Evidence: ') + tr('、', ', ').join(work['evidence_ids']))
    for artifact in work.get('artifacts', []):
        rows.append(tr(
            f'已接纳产物：{artifact["relative_path"]} · {artifact.get("artifact_ref", "")}',
            f'Accepted artifact: {artifact["relative_path"]} · {artifact.get("artifact_ref", "")}',
        ))
    return rows


def _public_entries(agent, entries):
    replies = [entry for entry in entries if entry.agent_id == agent.get('agent_id')
               and entry.role == 'assistant' and entry.kind == 'message']
    if not replies:
        return [tr('最新公开进展：暂无公开回复；工具记录可在工具页查看。', 'Latest update: no public reply yet; see tool log.')]
    latest = max(replies, key=lambda entry: entry.created_at)
    excerpt = _clip(public_message(latest.text, streaming=latest.streaming), 240)
    return [tr('最新公开进展（过程回复不代表验收；全文见公开回复页）：', 'Latest public update (does not imply acceptance):'), excerpt]


def research_questions(agents, state):
    rows = [tr(
        '待验证问题（来自工单目标和公开阻塞，不代表已发现问题）：',
        'Open research questions (from work order goals & blockers, not confirmed findings):',
    )]
    works = _question_work(agents, state)
    for identifier, work, owner in works:
        phase = work.get('phase') or work.get('status', '')
        if phase in ('cancelled', 'replaced', 'skipped'):
            continue
        completed = phase in ('accepted', 'completed')
        if completed and not work.get('blockers'):
            continue
        name = member_name(owner, agents) if owner else tr('尚未关联成员', 'Unassigned')
        question = _question_text(work, completed)
        rows.append(tr(
            f'- {question}（来源：{identifier}；负责：{name}）',
            f'- {question} (source: {identifier}; owner: {name})',
        ))
        wait = _wait_reason(work, state)
        if wait and not completed:
            rows.append(tr('  未决条件：', '  Pending condition: ') + wait)
        if work.get('evidence_ids'):
            rows.append(tr('  已接纳证据：', '  Accepted evidence: ') + tr('、', ', ').join(work['evidence_ids']))
    return '\n'.join(rows if len(rows) > 1 else [*rows, tr('暂无可列出的未完成工单或公开阻塞。', 'No open work orders or public blockers.')])


def _question_text(work, completed):
    if completed:
        return tr('；', '; ').join(work['blockers'])
    if work.get('phase') == 'stage_recorded':
        return tr('前置事实已取得，专家报告仍待原准出验收', 'Stage facts recorded; specialist report still awaits exit verification')
    return work.get('goal') or tr('等待处理公开阻塞', 'Awaiting blocker resolution')


def _question_work(agents, state):
    indexed = {row['work_order_id']: (row, None) for row in state.get('progress', [])
               if row.get('work_order_id') and row.get('phase') != 'checkpoint_recovered'}
    indexed.update({key: (work, agent) for key, (agent, work) in _work_owners(agents).items()})
    return [(identifier, work, owner) for identifier, (work, owner) in indexed.items()]


def research_handoffs(agents, state):
    owners = _work_owners(agents)
    rows = []
    for agent in agents:
        for work in agent.get('work_orders', []):
            rows.extend(_work_handoffs(agent, work, agents, owners))
    return rows


def _work_owners(agents):
    owners = {}
    for agent in agents:
        for work in agent.get('work_orders', []):
            identifier = work['work_order_id']
            previous = owners.get(identifier)
            if previous is None or _ownership_rank(agent, work) > _ownership_rank(*previous):
                owners[identifier] = (agent, work)
    return owners


def _ownership_rank(agent, work):
    accepted = work.get('delivery_agent_id') == agent['agent_id']
    active = bool(agent.get('current_session_id') and agent.get('current_work_id') == work['work_order_id'])
    return accepted, active


def _work_handoffs(agent, work, agents, owners):
    if not work.get('started'):
        return []
    rows = []
    for identifier in work.get('depends_on', []):
        source = owners.get(identifier)
        if source is None or source[1].get('status') != 'completed':
            continue
        if source[1].get('delivery_agent_id') != source[0]['agent_id']:
            continue
        producer = member_name(source[0], agents)
        consumer = member_name(agent, agents)
        goal = _clip(work.get('goal', ''), 120)
        rows.append({'key': f'handoff:{identifier}:{work["work_order_id"]}:{agent["agent_id"]}',
                     'text': tr(
                         f'{producer} → {consumer}：上游工单 {identifier} 已完成；'
                         f'依赖它的工单 {work["work_order_id"]} 已开始执行，目标：{goal}。',
                         f'{producer} → {consumer}: upstream {identifier} completed; '
                         f'dependent {work["work_order_id"]} started, goal: {goal}.',
                     )})
    return rows


def _clip(text, width):
    text = ' '.join(text.split())
    if _display_width(text) <= width:
        return text
    result, used = [], 0
    for char in text:
        cells = _cell_width(char)
        if used + cells > max(0, width - 1):
            break
        result.append(char)
        used += cells
    return ''.join(result) + ('…' if width > 0 else '')


def _display_width(text):
    return sum(_cell_width(char) for char in text)


def _cell_width(char):
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ('W', 'F') else 1
