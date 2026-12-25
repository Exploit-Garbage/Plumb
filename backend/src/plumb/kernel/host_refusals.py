"""Immutable preexecution refusals, separate from executed host observations."""

import json

from plumb.kernel.store import list_task_events

COLLECTION = 'host_tool_refusals'
RECORDED = 'host_tool_refused'
SUPPORTED = frozenset(('shared_environment_hold', 'consumer_cleanup_pending', 'planning_input_pending'))


def contract_basis(work):
    from plumb.kernel.impact_basis import work_basis

    return {key: value for key, value in work_basis(work).items() if key != 'attempts'}


def _list_events(store, task_id, kinds):
    return list_task_events(store, task_id, kinds=kinds)


def _field(obj, name):
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name)


def authority_basis(store, task_id, *, task=None):
    task = store.load_task(task_id).record if task is None else task
    grant = store._repo.load('task_capabilities', task_id)
    return {
        'authorization': {
            'scope': task.scope,
            'mode': task.mode,
            'read_roots': list(task.read_roots),
        },
        'capabilities': grant[0] if grant else None,
    }


def refusal_reply(row):
    reply = {'status': 'blocked', 'error': row['reason'], 'refusal_id': row['refusal_id'],
            'reason_code': row['code'], 'responsibility_owner': row['owner'],
            'retryable': row['retryable'], 'remote_call_started': False,
            'cleanup_confirmed': True, 'billing_status': 'not_started',
            'evidence_ids': [row['refusal_id']]}
    if validation := row['condition_refs'].get('validation'):
        reply['validation'] = validation
    return reply


def replay_refusal(store, session_id, name, args, call_id):
    prior = store._repo.load(COLLECTION, session_id + '/' + call_id)
    if prior is None:
        return None
    row = prior[0]
    if row['tool'] != name or row['arguments'] != args:
        raise ValueError('A refused call ID cannot be reused for different arguments.')
    return refusal_reply(row)


def record_refusal(store, evidence, ids, work, session, name, args, call_id, cause):
    """Call in the admission transaction; no executed-operation record is manufactured."""
    if prior := replay_refusal(store, session.session_id, name, args, call_id):
        return prior
    identifier = ids.mint('host-refusal')
    claim = next((item for item in reversed(_list_events(store, work.task_id, ('research_work_claimed',)))
                  if item.get('kind') == 'research_work_claimed'
                  and item['session_id'] == session.session_id), {})
    permit = claim.get('action_permit', {'kind': 'unproven'})
    if permit['kind'] in ('recheck', 'unproven'):
        cause = {**cause, 'retryable': False}
    row = {**cause, 'kind': RECORDED, 'refusal_id': identifier,
           'task_id': work.task_id, 'work_order_id': work.work_order_id,
           'session_id': session.session_id, 'attempt': work.attempts,
           'lease_owner': session.lease_owner, 'agent_id': session.agent_id,
           'logical_delivery_id': session.logical_delivery_id,
           'delivery_round': session.delivery_round, 'call_id': call_id,
           'tool': name, 'arguments': args, 'remote_call_started': False,
           'contract': contract_basis(work), 'authority': authority_basis(store, work.task_id),
           'source_permit': permit,
           'simulation': True}
    evidence.put(work.task_id, identifier, json.dumps(row, ensure_ascii=False).encode(),
                 kind='host-tool-refusal')
    store._repo.save(COLLECTION, session.session_id + '/' + call_id, row, 0)
    store.append_event(ids.mint('evt'), projection(row))
    return refusal_reply(row)


def projection(row):
    # The general status/Lead projection needs identity and cause, never command arguments.
    fields = ('kind', 'refusal_id', 'task_id', 'work_order_id', 'session_id', 'attempt',
              'call_id', 'tool', 'code', 'owner', 'reason', 'retryable', 'condition_refs',
              'remote_call_started', 'simulation')
    return {key: row[key] for key in fields}


def refusal_for(store, task_id, refusal_id):
    event = next((row for row in store.list_events(task_id, kinds=(RECORDED,))
                  if row['refusal_id'] == refusal_id), None)
    if event is None:
        return None
    return store._repo.load(COLLECTION, event['session_id'] + '/' + event['call_id'])[0]


def condition_resolved(store, row):
    refs, code = row['condition_refs'], row['code']
    if code in ('shared_environment_hold', 'consumer_cleanup_pending'):
        return _hold_condition_resolved(store, refs, code)
    if code == 'planning_input_pending':
        from plumb.kernel.impact_basis import impact_allows, pending_inputs

        required = frozenset(tuple(item) for item in refs.get('input_ids', ()))
        if not required:
            return False
        work = store.load_work_order(row['work_order_id']).record
        return (not required.intersection(pending_inputs(store, row['task_id']))
                or impact_allows(store, work, required))
    return False


def _hold_condition_resolved(store, refs, code):
    from plumb.kernel.orchestration_ports import HELD, RELEASED, get_orchestration_ports

    identifier = refs.get('hold_id')
    events = [row for _, row, _ in store._repo.list_collection('events', kinds=(HELD, RELEASED))
              if row.get('hold_id') == identifier]
    hold = next((row for row in events if row['kind'] == HELD), None)
    if hold is None or get_orchestration_ports().consumer_cleanup_reason(store, hold):
        return False
    return code == 'consumer_cleanup_pending' or any(row['kind'] == RELEASED for row in events)


def current_refusals(store, task_id, *, work_order_id=None, now=None, events=None, basis=None,
                     works=None, sessions=None, agents=None, execution_blocked=None):
    from plumb.kernel.clock import SystemClock
    from plumb.kernel.execution import execution_block_reason

    blocked = execution_block_reason(store, task_id) if execution_blocked is None else execution_blocked
    if blocked:
        return []
    if events is None:
        recorded = _list_events(store, task_id, (RECORDED,))
        if not any(not work_order_id or event.get('work_order_id') == work_order_id for event in recorded):
            return []
        events = _list_events(store, task_id, (RECORDED, 'host_tool'))
    elif not any(event.get('kind') == RECORDED
                 and (not work_order_id or event.get('work_order_id') == work_order_id)
                 for event in events):
        return []
    now = SystemClock().now() if now is None else now
    authority = authority_basis(store, task_id) if basis is None else basis
    current = []
    for index, event in enumerate(events):
        if event.get('kind') != RECORDED:
            continue
        if work_order_id and event['work_order_id'] != work_order_id:
            continue
        row = None
        if event.get('session_id') and event.get('call_id'):
            stored_refusal = store._repo.load(COLLECTION, event['session_id'] + '/' + event['call_id'])
            if stored_refusal is not None:
                row = stored_refusal[0]
        if row is None:
            row = refusal_for(store, task_id, event['refusal_id'])
        if row is None:
            continue
        work = works.get(row['work_order_id']) if works is not None else None
        if work is None:
            work = store.load_work_order(row['work_order_id']).record
        session = sessions.get(row['session_id']) if sessions is not None else None
        if session is None:
            session = store.load_session(row['session_id']).record
        lease_expires_at = _field(session, 'lease_expires_at')
        if (work.status != 'running' or _field(session, 'status') != 'running'
                or work.attempts != row['attempt'] or contract_basis(work) != row['contract']
                or _field(session, 'lease_owner') != row['lease_owner']
                or lease_expires_at is None or lease_expires_at <= now
                or authority != row['authority']):
            continue
        if row['agent_id']:
            agent = agents.get(row['agent_id']) if agents is not None else None
            if agent is None:
                agent = store._repo.load('agents', row['agent_id'])[0]
            if agent.get('active_session_id') != _field(session, 'session_id'):
                continue
        if condition_resolved(store, row) or _later_success(events[index + 1:], row):
            continue
        current.append(projection(row))
    return current


def _later_success(events, refusal):
    return any(row.get('kind') == 'host_tool' and row.get('session_id') == refusal['session_id']
               and row.get('tool') == refusal['tool'] and row.get('arguments') == refusal['arguments']
               and row.get('status') in ('succeeded', 'completed') for row in events)
