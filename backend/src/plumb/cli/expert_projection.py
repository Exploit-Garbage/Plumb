"""One read-only expert overview for the full reader and the optional main sidebar."""

from collections import OrderedDict, defaultdict
import threading

from plumb.cli.research_members import member_category, member_name, member_phase, member_status
from plumb.cli.terminal_render import public_message, tool_action

_PROGRESS_TEXT_LOCK = threading.Lock()
_PROGRESS_TEXT_CACHE: OrderedDict[tuple[str, int, bool, int, int], str] = OrderedDict()
_MAX_PROGRESS_TEXT_CACHE = 1024


def current_work(agent):
    works = agent.get('work_orders', ())
    return next((row for row in works if row['work_order_id'] == agent.get('current_work_id')),
                works[-1] if works else {})


def expert_rows(agents, entries=(), state=None):
    unique = {agent['agent_id']: agent for agent in agents if agent.get('role') != 'lead'}
    peers = list(unique.values())
    state = state or {}
    by_agent = defaultdict(list)
    for entry in entries:
        if entry.agent_id is not None:
            by_agent[entry.agent_id].append(entry)
    waiting_by_work = {}
    for row in state.get('scheduling', {}).get('waiting', ()):
        work_id = row.get('work_order_id')
        if work_id is not None and work_id not in waiting_by_work:
            waiting_by_work[work_id] = row.get('reason', '')
    return [_row(agent, peers, by_agent.get(agent['agent_id'], ()), state,
                 waiting_by_work=waiting_by_work) for agent in peers]


def _row(agent, peers, own, state, *, waiting_by_work=None):
    work = current_work(agent)
    phase = member_phase(agent, state)
    category = member_category(phase)
    owns_wait = work.get('latest_session_agent_id', agent['agent_id']) == agent['agent_id']
    waiting = category in ('waiting', 'blocked', 'reviewing', 'paused') and phase != 'review_running'
    wait = _wait_reason(work, state, waiting_by_work=waiting_by_work) if owns_wait and waiting else ''
    return {'agent_id': agent['agent_id'], 'name': member_name(agent, peers),
            'role': _role(agent, work), 'status': phase, 'category': category,
            'status_label': member_status(agent, state), 'work_order_id': work.get('work_order_id'),
            'question': work.get('goal') or agent.get('task_goal') or '尚无关联研究问题',
            'action': _action(agent, own, phase), 'progress': _progress(work, own),
            'wait_reason': wait, 'attempts': work.get('attempts'),
            'session_count': len({session for row in agent.get('work_orders', ())
                                  for session in row.get('session_ids', ())})}


def _role(agent, work):
    if work.get('exit_review_for'):
        return '独立准出复核'
    if agent['role'] == 'experiment':
        return '实验研究'
    return '研究专家'


def _wait_reason(work, state, *, waiting_by_work=None):
    if work.get('wait_reason'):
        return work['wait_reason']
    work_id = work.get('work_order_id')
    if waiting_by_work is not None:
        return waiting_by_work.get(work_id, '') if work_id is not None else ''
    waiting = state.get('scheduling', {}).get('waiting', ())
    return next((row.get('reason', '') for row in waiting
                 if row.get('work_order_id') == work_id), '')


def _action(agent, entries, phase):
    session = agent.get('current_session_id')
    if phase not in ('running', 'review_running') or not session:
        return ''
    tools = [entry for entry in entries if entry.kind == 'tool' and entry.streaming
             and entry.key.startswith(session + ':')]
    return tool_action(max(tools, key=lambda entry: entry.created_at)) if tools else '执行中，等待新的公开进展'


def _progress(work, entries):
    if work.get('observations'):
        return '已接纳：' + '；'.join(work['observations'])
    replies = [entry for entry in entries if entry.role == 'assistant'
               and entry.kind == 'message' and entry.text.strip()]
    if replies:
        latest = max(replies, key=lambda entry: entry.created_at)
        if latest.content_format == 'plain_text':
            text = latest.text
        else:
            cache_key = (
                latest.key,
                getattr(latest, 'version', 0),
                bool(latest.streaming),
                len(latest.text),
                hash(latest.text),
            )
            with _PROGRESS_TEXT_LOCK:
                cached = _PROGRESS_TEXT_CACHE.get(cache_key)
                if cached is not None:
                    _PROGRESS_TEXT_CACHE.move_to_end(cache_key)
                    return '公开进展：' + cached
            text = public_message(latest.text, streaming=latest.streaming)
            with _PROGRESS_TEXT_LOCK:
                _PROGRESS_TEXT_CACHE[cache_key] = text
                _PROGRESS_TEXT_CACHE.move_to_end(cache_key)
                while len(_PROGRESS_TEXT_CACHE) > _MAX_PROGRESS_TEXT_CACHE:
                    _PROGRESS_TEXT_CACHE.popitem(last=False)
        return '公开进展：' + text
    return '尚无公开研究进展；执行状态不代表已有研究结论'
