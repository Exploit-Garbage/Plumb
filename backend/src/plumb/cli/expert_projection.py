"""One read-only expert overview for the Inspector Drawer and 4-slot Swarm HUD."""

from collections import defaultdict

from plumb.cli.i18n import is_en, tr
from plumb.cli.research_members import member_category, member_name, member_phase, member_status
from plumb.cli.terminal_render import tool_action

_EN_EXPERT_NAMES = {
    'api_extractor': 'API Mapper',
    'auth_auditor': 'Auth Auditor',
    'auth_rce_expert': 'Auth RCE',
    'binary_exploit_architect': 'Binary Exploit',
    'binary_symbol_resolver': 'Symbol Resolver',
    'bypass_tester': 'Bypass Tester',
    'chain_analyst': 'Chain Analyst',
    'code_restorer': 'Code Restorer',
    'conductor': 'Leader',
    'cred_config_hunter': 'Cred & Config',
    'deployment_engineer': 'Lab Deployer',
    'dynamic_prober': 'Live Prober',
    'env_doctor': 'Env Doctor',
    'env_restorer': 'Env Cleanup',
    'extractor': 'Extractor',
    'free_auditor': 'Free Auditor',
    'heap_layout_planner': 'Heap Planner',
    'poc_author': 'PoC Author',
    'predeploy_planner': 'Setup Planner',
    'remote_oracle_planner': 'Oracle Planner',
    'report_compliance': 'Compliance',
    'report_writer': 'Report Writer',
    'review_attack_validator': 'Attack Validator',
    'review_falsifier': 'Falsifier',
    'review_merge_auditor': 'Merge Auditor',
    'review_oracle': 'Review Oracle',
    'review_reanalyst': 'Re-Analyst',
    'runtime_object_forger': 'Object Forger',
    'sca_analyst': 'SCA Analyst',
    'surface_mapper': 'Surface Mapper',
    'unauth_identity_harvester': 'Auth Harvester',
    'vuln_admin_surface': 'Admin Surface',
    'vuln_authz_horizontal': 'IDOR / AuthZ-H',
    'vuln_authz_vertical': 'PrivEsc / AuthZ-V',
    'vuln_business_logic': 'Logic & Race',
    'vuln_code_exec': 'Code & Cmd Exec',
    'vuln_crypto_misuse': 'Crypto Misuse',
    'vuln_deserialization': 'Deserialization',
    'vuln_file_access': 'File Access',
    'vuln_http_protocol': 'HTTP Protocol',
    'vuln_mem_primitive': 'Mem Primitive',
    'vuln_object_injection': 'Object Injection',
    'vuln_protocol_auth': 'Protocol Auth',
    'vuln_rop_chain': 'ROP Chain',
    'vuln_route_bypass': 'Route Bypass',
    'vuln_sandbox_app': 'App Sandbox',
    'vuln_sandbox_runtime': 'Runtime Sandbox',
    'vuln_server_injection': 'Server Injection',
    'vuln_sqli': 'SQLi Audit',
    'vuln_ssrf': 'SSRF Audit',
    'vuln_xxe_xml': 'XML / XXE',
}

_EN_PHASE_LABELS = {
    'accepted': 'Accepted',
    'completed': 'Completed',
    'reviewing': 'Awaiting Review',
    'review_running': 'Reviewing',
    'planned': 'Planned',
    'rework': 'Needs Rework',
    'startup_retry': 'Startup Retry',
    'provider_retry': 'Rate-Limit Retry',
    'format_repair': 'Format Repair',
    'format_repair_running': 'Repairing Format',
    'format_blocked': 'Format Blocked',
    'running': 'Running',
    'idle': 'Idle',
    'stage_recorded': 'Stage Recorded',
    'replaced': 'Superseded',
    'cleanup_pending': 'Awaiting Cleanup',
    'waiting': 'Waiting',
    'external_input': 'Input Needed',
    'blocked': 'Blocked',
    'failed': 'Failed',
    'paused': 'Paused',
    'cancelled': 'Cancelled',
}


def _en_base_name(agent: dict) -> str:
    if agent.get('role') == 'lead':
        return 'Leader'
    eid = str(agent.get('expert_id') or '').strip()
    if eid in _EN_EXPERT_NAMES:
        return _EN_EXPERT_NAMES[eid]
    label = str(agent.get('label') or '').strip()
    if label and all(ord(ch) < 0x4E00 or ord(ch) > 0x9FFF for ch in label):
        return label
    if eid:
        return eid.replace('_', ' ').title()
    return 'Specialist'


def _localized_member_name(agent: dict, peers: list[dict]) -> str:
    if not is_en():
        return member_name(agent, peers)
    base = _en_base_name(agent)
    same = [row for row in peers if _en_base_name(row) == base]
    if len(same) < 2:
        return base
    suffix = str(agent.get('agent_id') or '').removeprefix('agent-')
    return f'{base}·{suffix}'


def _localized_member_status(agent: dict, state: dict, phase: str) -> str:
    if not is_en():
        return member_status(agent, state)
    return _EN_PHASE_LABELS.get(phase, phase or 'Idle')


def current_work(agent):
    works = agent.get('work_orders', ())
    return next(
        (row for row in works if row['work_order_id'] == agent.get('current_work_id')),
        works[-1] if works else {},
    )


def expert_rows(agents, entries=(), state=None, *, include_progress=False, transcript=None):
    del include_progress  # Kept for signature compatibility; progress summaries live in timeline_blocks.
    unique = {agent['agent_id']: agent for agent in agents if agent.get('role') != 'lead'}
    peers = list(unique.values())
    state = state or {}
    by_agent = defaultdict(list)
    if entries:
        for entry in entries:
            if entry.agent_id is not None:
                by_agent[entry.agent_id].append(entry)
    waiting_by_work = {}
    for row in state.get('scheduling', {}).get('waiting', ()):
        work_id = row.get('work_order_id')
        if work_id is not None and work_id not in waiting_by_work:
            waiting_by_work[work_id] = row.get('reason', '')
    return [
        _row(
            agent,
            peers,
            by_agent.get(agent['agent_id'], ()),
            state,
            waiting_by_work=waiting_by_work,
            transcript=transcript,
        )
        for agent in peers
    ]


def _row(agent, peers, own, state, *, waiting_by_work=None, transcript=None):
    work = current_work(agent)
    phase = member_phase(agent, state)
    category = member_category(phase)
    owns_wait = work.get('latest_session_agent_id', agent['agent_id']) == agent['agent_id']
    waiting = category in ('waiting', 'blocked', 'reviewing', 'paused') and phase != 'review_running'
    wait = _wait_reason(work, state, waiting_by_work=waiting_by_work) if owns_wait and waiting else ''
    goal_raw = str(work.get('goal') or agent.get('task_goal') or '').strip()
    act_raw, act_display = _action_pair(agent, own, phase, transcript=transcript)
    return {
        'agent_id': agent['agent_id'],
        'expert_id': agent.get('expert_id', ''),
        'name': _localized_member_name(agent, peers),
        'role': _role(agent, work),
        'status': phase,
        'category': category,
        'status_label': _localized_member_status(agent, state, phase),
        'work_order_id': work.get('work_order_id'),
        'question': goal_raw or tr('尚无关联研究问题', 'No linked research objective yet'),
        'has_goal': bool(goal_raw),
        'action': act_display,
        'has_activity': bool(act_raw),
        'progress': '',
        'wait_reason': wait,
        'attempts': work.get('attempts'),
        'session_count': len({
            session
            for row in agent.get('work_orders', ())
            for session in row.get('session_ids', ())
        }),
    }


def _role(agent, work):
    if work.get('exit_review_for'):
        return tr('独立准出复核', 'Independent Exit Review')
    if agent['role'] == 'experiment':
        return tr('实验研究', 'Experimental Probe')
    return tr('研究专家', 'Research Specialist')


def _wait_reason(work, state, *, waiting_by_work=None):
    if work.get('wait_reason'):
        return work['wait_reason']
    work_id = work.get('work_order_id')
    if waiting_by_work is not None:
        return waiting_by_work.get(work_id, '') if work_id is not None else ''
    waiting = state.get('scheduling', {}).get('waiting', ())
    return next((row.get('reason', '') for row in waiting if row.get('work_order_id') == work_id), '')


def _action_pair(agent, entries, phase, *, transcript=None) -> tuple[str, str]:
    session = agent.get('current_session_id')
    if phase not in ('running', 'review_running') or not session:
        return '', ''
    fallback = tr('执行中，等待新的公开进展', 'Running, awaiting next observable action')
    if not entries and transcript is not None and hasattr(transcript, 'latest_active_tool_for_session'):
        latest_tool = transcript.latest_active_tool_for_session(session)
        if latest_tool is not None:
            act = tool_action(latest_tool)
            return act, act
        return '', fallback
    tools = [
        entry for entry in entries
        if entry.kind == 'tool' and entry.streaming and entry.key.startswith(session + ':')
    ]
    if tools:
        act = tool_action(max(tools, key=lambda entry: entry.created_at))
        return act, act
    return '', fallback
