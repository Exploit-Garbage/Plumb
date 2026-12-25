"""Read-only member views joined through actual session ownership."""

from collections import OrderedDict, defaultdict
import threading

from plumb.kernel.agents import AGENTS
from plumb.kernel.research_admission import work_admission
from plumb.workflow.conductor.impact import admission_read_scope
from plumb.metering import MeteringStore, roll_up
from plumb.service.progress import delivery_observations
from plumb.service.work_status import current_delivery, helper_facts_available, work_phase
from plumb.service.work_execution import effective_work_status, work_execution_context
from plumb.service.work_links import linked_work_status
from plumb.service.usage_diagnostics import diagnostic_summary
from plumb.service.member_history import task_work_history
from plumb.service.member_evidence import task_evidence_references

_EXECUTED_CACHE_LOCK = threading.Lock()
_EXECUTED_SESSION_CACHE: OrderedDict[tuple[str, str, str], bool] = OrderedDict()
_MAX_EXECUTED_CACHE = 8192


def _executed_cache_get(key):
    with _EXECUTED_CACHE_LOCK:
        if key in _EXECUTED_SESSION_CACHE:
            _EXECUTED_SESSION_CACHE.move_to_end(key)
            return True, _EXECUTED_SESSION_CACHE[key]
    return False, False


def _executed_cache_put(key, value: bool):
    with _EXECUTED_CACHE_LOCK:
        _EXECUTED_SESSION_CACHE[key] = value
        _EXECUTED_SESSION_CACHE.move_to_end(key)
        while len(_EXECUTED_SESSION_CACHE) > _MAX_EXECUTED_CACHE:
            _EXECUTED_SESSION_CACHE.popitem(last=False)


def _refusal_context(store, task_id, task, works, sessions_by_id, agents_by_id, now):
    from plumb.kernel.execution import execution_block_reason
    from plumb.kernel.host_refusals import RECORDED, authority_basis
    from plumb.kernel.store import list_task_events

    if not any(work.status == 'running' for work in works.values()):
        return None
    if execution_block_reason(store, task_id):
        return None
    recorded = list_task_events(store, task_id, kinds=(RECORDED,))
    if not recorded:
        return None
    return {
        'events': list_task_events(store, task_id, kinds=(RECORDED, 'host_tool')),
        'basis': authority_basis(store, task_id, task=task),
        'works': works,
        'sessions': sessions_by_id,
        'agents': agents_by_id,
        'now': now,
    }


def research_members(store, task_id, evidence=None, *, execution=None):
    agents = [body for _, body, _ in store._repo.list_collection(AGENTS, task_id=task_id)]
    sessions = (
        store.list_sessions_for_task(task_id)
        if hasattr(store, 'list_sessions_for_task')
        else [body for _, body, _ in store._repo.list_collection('sessions', task_id=task_id)]
    )
    sessions.sort(key=lambda row: _sequence(row['session_id']))
    owners = {row['session_id']: row.get('agent_id') for row in sessions}
    sessions_by_id = {row['session_id']: row for row in sessions}
    agents_by_id = {row['agent_id']: row for row in agents}
    latest_owners = {row['work_order_id']: row.get('agent_id') for row in sessions}
    grouped = defaultdict(list)
    for session in sessions:
        grouped[session.get('agent_id')].append(session)
    works = {item.record.work_order_id: item.record for item in store.list_work_orders(task_id)}
    records = (
        [row for _, row in store.list_deliveries_for_task(task_id)]
        if hasattr(store, 'list_deliveries_for_task')
        else [row for _, row, _ in store._repo.list_collection('deliveries', work_order_task_id=task_id)]
    )
    deliveries, delivered = _delivery_facts(records)
    deliveries = {key: current_delivery(work, deliveries.get(key)) for key, work in works.items()}
    successors = {work.replacement_of: key for key, work in works.items() if work.replacement_of}
    history = task_work_history(store, task_id, works, sessions, records, owners=owners)
    calls = [row for _, row, _ in store._repo.list_collection('host_tool_calls', task_id=task_id)]
    references = task_evidence_references(sessions, works, records, calls, owners=owners)
    execution = work_execution_context(store, task_id) if execution is None else execution
    task = execution['task']
    refusal_ctx = _refusal_context(store, task_id, task, works, sessions_by_id, agents_by_id, execution['now'])
    with admission_read_scope(store, task_id, now=execution['now']):
        views = {key: {**_work_view(store, work, deliveries.get(key), successors.get(key), execution,
                                    refusal_ctx=refusal_ctx),
                       **history.get(key, {'delivery_history': [], 'history_events': []}),
                       'latest_session_agent_id': latest_owners.get(key)}
                 for key, work in works.items()}
    executed = _executed_sessions(sessions, evidence, already_executed=delivered) | delivered
    cleanup = execution['cleanup']
    usage = MeteringStore(store._repo).by_session(task_id)
    members = [_member(agent, grouped[agent['agent_id']], views, deliveries, owners, executed, task, cleanup, usage)
               for agent in sorted(agents, key=lambda row: _sequence(row['agent_id']))]
    for member in members:
        member['evidence_references'] = references.get(member['agent_id'], [])
        owned_usage = {row['session_id']: usage[row['session_id']]
                       for row in grouped[member['agent_id']] if row['session_id'] in usage}
        member['usage']['diagnostics'] = diagnostic_summary(
            store, evidence, task_id, owned_usage, sessions=sessions_by_id)
    return members


def _sequence(identifier):
    suffix = identifier.rsplit('-', 1)[-1]
    return (0, int(suffix), identifier) if suffix.isdigit() else (1, 0, identifier)


def _executed_sessions(sessions, evidence, *, already_executed=()):
    # Allocating an Agent/session precedes model startup. Only an actual turn, input
    # receipt or model delivery proves a consumer began work.
    executed = {row['session_id'] for row in sessions if row.get('turn_id')}
    if evidence is None:
        return executed
    evidence_root = getattr(evidence, 'root', None)
    root_key = str(evidence_root) if evidence_root is not None else None
    for row in sessions:
        session_id = row['session_id']
        if session_id in executed or session_id in already_executed:
            continue
        settled = row.get('status') != 'running'
        cache_key = (root_key, row['task_id'], session_id) if root_key is not None else None
        if cache_key is not None:
            hit, cached = _executed_cache_get(cache_key)
            if hit and (cached or settled):
                if cached:
                    executed.add(session_id)
                continue
        exists = evidence.exists(row['task_id'], f'{session_id}-process-input_submitted')
        if exists:
            executed.add(session_id)
        if cache_key is not None and (exists or settled):
            _executed_cache_put(cache_key, exists)
    return executed


def _delivery_facts(records):
    latest, executed = {}, set()
    for delivery in records:
        work_id = delivery['work_order_id']
        sequence = (delivery.get('attempt', 0), _sequence(delivery['delivery_id']))
        if work_id not in latest or sequence > latest[work_id][0]:
            latest[work_id] = (sequence, delivery)
        if delivery.get('output') is not None and not delivery.get('deferred'):
            executed.add(delivery['session_id'])
    return {key: value[1] for key, value in latest.items()}, executed


def _member(agent, sessions, works, deliveries, owners, executed, task, cleanup, usage):
    grouped = defaultdict(list)
    for session in sessions:
        if session['work_order_id'] in works:
            grouped[session['work_order_id']].append(session)
    active = next((row for row in sessions
                   if row['session_id'] == agent.get('active_session_id') and row['status'] == 'running'), None)
    current = active or (sessions[-1] if sessions else None)
    work_id = current['work_order_id'] if current else None
    return {**agent, 'task_goal': task.goal, 'task_status': task.status,
            'task_cleanup_blocked': bool(cleanup and cleanup['blocked'] and not cleanup.get('dependency_only')),
            'current_work_id': work_id if work_id in works else None,
            'current_session_id': active['session_id'] if active else None,
            'usage': _member_usage(sessions, usage),
            'work_orders': [_member_work(works[key], rows, deliveries.get(key), owners,
                                         executed, agent['agent_id']) for key, rows in grouped.items()]}


def _member_usage(sessions, usage):
    records = [usage[row['session_id']] for row in sessions if row['session_id'] in usage]
    # A running or allocated session may have no settled receipt. Count the gap
    # separately; a placeholder would look like a persisted measurement.
    return {**roll_up(records).as_dict(), 'missing_receipt_sessions': len(sessions) - len(records)}


def _member_work(work, sessions, delivery, owners, executed, agent_id):
    owner = owners.get(delivery.get('session_id')) if delivery else None
    accepted = bool(delivery and delivery.get('disposition') == 'accepted' and owner == agent_id)
    observed = delivery_observations(delivery) if accepted else {}
    return {**work, 'observations': observed.get('observations', []),
            'evidence_ids': observed.get('evidence_ids', []),
            'blockers': delivery['output'].get('open_items', []) if accepted else [],
            'artifacts': delivery.get('artifacts', []) if accepted else [],
            'session_ids': [row['session_id'] for row in sessions],
            'started': any(row['session_id'] in executed for row in sessions),
            'delivery_agent_id': owner if delivery and delivery.get('disposition') == 'accepted' else None}


_UNSET = object()


def _work_view(store, work, delivery, successor, execution, *, refusal_ctx=_UNSET):
    from plumb.kernel.host_refusals import current_refusals

    phase, reason = work_phase(work, delivery), work.wait_reason
    admission = work_admission(store, work)
    if admission:
        phase = 'paused' if work.status == 'paused' else 'research_input'
        reason = admission['reason']
    if phase == 'reviewing':
        reason = '机械检查已通过，等待独立审核。'
    if phase != 'accepted' and work.status != 'completed' and helper_facts_available(store, work):
        phase, reason = 'stage_recorded', '前置事实已取得；本专家报告仍按原准出验收。'
    linked = linked_work_status(store, work, phase, reason, execution, successor=successor)
    effective = {**linked, **effective_work_status(execution, work, linked['phase'],
                                                  linked['wait_reason'], admission=admission)}
    if refusal_ctx is _UNSET:
        refusals = current_refusals(store, work.task_id, work_order_id=work.work_order_id)
    elif refusal_ctx is None or work.status != 'running':
        refusals = []
    else:
        refusals = current_refusals(
            store, work.task_id, work_order_id=work.work_order_id,
            now=refusal_ctx['now'], events=refusal_ctx['events'],
            basis=refusal_ctx['basis'], works=refusal_ctx['works'],
            sessions=refusal_ctx['sessions'], agents=refusal_ctx['agents'],
            execution_blocked=False,
        )
    return {'work_order_id': work.work_order_id, 'goal': work.goal, 'status': work.status,
            **effective, 'depends_on': list(work.depends_on), 'admission': admission,
            'host_refusals': refusals,
            'superseded_by': successor, **_work_contract(work), **_review_receipt(delivery)}


def _work_contract(work):
    # These are the frozen work's fields, not an attempt count inferred from Sessions.
    return {'attempts': work.attempts, 'acceptance': list(work.acceptance),
            'research_stage': work.research_stage, 'expert_exit_gate': work.expert_exit_gate,
            'exit_review_for': work.exit_review_for, 'exit_review_attempt': work.exit_review_attempt,
            'exit_review_delivery': work.exit_review_delivery, 'replacement_of': work.replacement_of}


def _review_receipt(delivery):
    if not delivery:
        return {}
    return {'delivery_id': delivery['delivery_id'], 'delivery_disposition': delivery['disposition'],
            'delivery_reason': delivery.get('reason', ''),
            **{key: delivery[key] for key in ('source_delivery_id', 'review_work_order_id',
                                             'review_delivery_id') if key in delivery}}
