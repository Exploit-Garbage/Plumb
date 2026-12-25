"""Task-owned expert identities; execution attempts remain separate audit records."""

from dataclasses import replace
from pathlib import Path

from plumb.kernel import statuses
from plumb.kernel.session_context import shares_history
from plumb.kernel.store import Stored

AGENTS = 'agents'
LEAD_THREAD_MAX_TURNS = 1
MAX_CONSECUTIVE_CANCELLATIONS = 4


def agent_lane(work, store):
    if getattr(work, 'replacement_of', ''):
        return work.work_order_id
    # Parallel DAG work orders (especially dag:*:auto_verify batches) must keep independent
    # per-work-order agent lanes so concurrent siblings never collapse onto one thread/lane.
    if (getattr(work, 'research_stage', '') or '').startswith('dag:'):
        return work.work_order_id
    return work.expert_id if shares_history(work, store) else work.work_order_id


def lane_busy(store, task_id, lane):
    return any(body['task_id'] == task_id and body['lane'] == lane
               and (body.get('active_session_id') is not None or body.get('active_dialogue_turn_id') is not None)
               for _, body, _ in store._repo.list_collection(AGENTS))


def prepare_agent(store, ids, session_id, expert_id):
    with store.transaction() as transaction:
        session = transaction.load_session(session_id)
        record = session.record
        if record.agent_id is not None:
            return transaction._repo.load(AGENTS, record.agent_id)[0]
        task = transaction.load_task(record.task_id).record
        work = transaction.load_work_order(record.work_order_id)
        correction = (transaction._repo.load('delivery_formats', record.logical_delivery_id)
                      if record.repair_of_session_id else None)
        correction_mode = correction[0].get('mode') if correction else None
        is_substantive = correction_mode == 'substantive_finalization'
        owner = correction_mode in ('author_correction', 'substantive_finalization')
        source_agent_id = correction[0].get('source_agent_id') if (is_substantive and correction) else None
        loaded_source = (transaction._repo.load(AGENTS, source_agent_id)
                         if source_agent_id else None)
        if loaded_source and loaded_source[0].get('task_id') == task.task_id:
            agent, revision = loaded_source
            if agent.get('active_session_id') is not None or agent.get('active_dialogue_turn_id') is not None:
                raise ValueError('This Agent already owns an active session.')
        else:
            lane = ('format:' + record.logical_delivery_id if record.repair_of_session_id and not owner
                    else agent_lane(work.record, transaction) if work else expert_id)
            candidates = [(body, revision) for _, body, revision
                          in transaction._repo.list_collection(AGENTS)
                          if body['task_id'] == task.task_id and body['lane'] == lane]
            if candidates:
                agent, revision = candidates[0]
                if agent.get('active_session_id') is not None or agent.get('active_dialogue_turn_id') is not None:
                    raise ValueError('This Agent already owns an active session.')
            else:
                identifier = ids.mint('agent')
                root = store.sessions_root.with_suffix('.agents')
                directory = root / task.product_id / task.task_id / identifier
                agent, revision = {
                    'agent_id': identifier, 'task_id': task.task_id, 'expert_id': expert_id,
                    'role': record.role, 'lane': lane, 'agent_dir': str(directory.resolve()),
                    'thread_id': None,
                }, 0
        agent = _route_thread(agent, record, preserve_thread=is_substantive)
        agent = {**agent, 'status': 'running', 'active_session_id': session_id}
        transaction._repo.save(AGENTS, agent['agent_id'], agent, revision)
        updated = replace(record, agent_id=agent['agent_id'], thread_id=agent['thread_id'])
        transaction.save_session(Stored(updated, session.revision))
    Path(agent['agent_dir']).mkdir(parents=True, exist_ok=True)
    return agent


def _route_thread(agent, session, *, preserve_thread=False):
    version = session.delivery_contract_version
    changed = agent.get('tool_contract_version', 1) != version
    is_lead = session.role == 'lead' or agent.get('role') == 'lead'
    previous = agent.get('thread_id')
    history = list(agent.get('prior_threads', []))

    if preserve_thread:
        return {**agent, 'repair_of_session_id': session.repair_of_session_id}

    if is_lead and not changed and not session.repair_of_session_id:
        turns = int(agent.get('thread_turns', 0))
        if previous:
            effective_turns = max(turns, 1)
            if effective_turns >= LEAD_THREAD_MAX_TURNS:
                history.append({
                    'thread_id': previous,
                    'before_session_id': session.session_id,
                    'tool_contract_version': agent.get('tool_contract_version', 1),
                    'reason': 'lead_thread_rotation',
                })
                return {
                    **agent,
                    'thread_id': None,
                    'thread_turns': 1,
                    'prior_threads': history,
                    'tool_contract_version': version,
                    'repair_of_session_id': session.repair_of_session_id,
                }
            return {**agent, 'thread_turns': effective_turns + 1}
        return {**agent, 'thread_turns': 1}

    if not changed and not session.repair_of_session_id:
        return agent
    if previous:
        history.append({'thread_id': previous, 'before_session_id': session.session_id,
                        'tool_contract_version': agent.get('tool_contract_version', 1)})
    updated = {**agent, 'thread_id': None, 'prior_threads': history, 'tool_contract_version': version,
               'repair_of_session_id': session.repair_of_session_id}
    if is_lead:
        updated['thread_turns'] = 1
    return updated


def bind_runtime(store, session_id, event):
    if not (event.get('thread_id') or event.get('turn_id')):
        return
    with store.transaction() as transaction:
        session = transaction.load_session(session_id)
        if session.record.agent_id is None:
            return
        agent, revision = transaction._repo.load(AGENTS, session.record.agent_id)
        # A delayed callback may describe an old attempt, but must never retarget its successor.
        if agent['active_session_id'] != session_id:
            return
        fields = {name: event[name] for name in ('thread_id', 'turn_id') if event.get(name)}
        transaction.save_session(Stored(replace(session.record, **fields), session.revision))
        if 'thread_id' in fields:
            history = list(agent.get('prior_threads', []))
            previous = agent.get('thread_id')
            if previous and previous != fields['thread_id']:
                history.append({'thread_id': previous, 'before_session_id': session_id,
                                'tool_contract': agent.get('tool_contract')})
            transaction._repo.save(AGENTS, agent['agent_id'],
                {**agent, 'thread_id': fields['thread_id'], 'prior_threads': history,
                 'tool_contract': event.get('tool_contract', agent.get('tool_contract'))}, revision)


def finish_agent(store, session_id):
    session = store.load_session(session_id).record
    if session.agent_id is None:
        return
    agent, revision = store._repo.load(AGENTS, session.agent_id)
    if agent['active_session_id'] != session_id:
        return
    task = store.load_task(session.task_id).record
    state = 'paused' if task.status in (statuses.PAUSING, statuses.PAUSED) else 'idle'
    if session.status == statuses.SESSION_BLOCKED and state != 'paused':
        state = 'blocked'
    store._repo.save(AGENTS, agent['agent_id'],
                     {**agent, 'status': state, 'active_session_id': None}, revision)


def attempt_failures(store, work):
    # Interruptions and validated prerequisite waits retain attempt ids without spending rework,
    # unless a work order hits MAX_CONSECUTIVE_CANCELLATIONS in a row (circuit breaker).
    from plumb.kernel.store import list_task_events

    deliveries = store.list_deliveries_for_work_order(work.work_order_id)
    events = list_task_events(store, work.task_id, has_attempt=True)
    paused = {row['attempt'] for row in deliveries
              if row.get('paused') or row.get('interrupted') or row.get('stop_reason') == 'cancelled'}
    paused.update(row['attempt'] for row in events
                  if row.get('kind') in ('session_paused', 'session_deferred', 'session_execution_failed',
                                         'session_interrupted', 'external_input_requested',
                                         'runtime_prerequisite_gap_recorded', 'host_control_wait_requested')
                  and row.get('work_order_id') == work.work_order_id)

    cancelled_attempts = {
        row['attempt'] for row in deliveries
        if (row.get('interrupted') or row.get('stop_reason') == 'cancelled')
        and not row.get('paused')
        and 'attempt' in row
    }
    cancelled_attempts.update(
        row['attempt'] for row in events
        if row.get('kind') == 'session_interrupted'
        and row.get('work_order_id') == work.work_order_id
        and 'attempt' in row
    )
    observed_attempts = sorted(
        {row['attempt'] for row in deliveries if 'attempt' in row}
        | cancelled_attempts
        | {
            row['attempt'] for row in events
            if row.get('work_order_id') == work.work_order_id and 'attempt' in row
        }
    )
    consecutive_cancels = 0
    for attempt_no in reversed(observed_attempts):
        if attempt_no in cancelled_attempts:
            consecutive_cancels += 1
        else:
            break

    modern = [row for row in deliveries if row.get('logical_delivery_id')]
    if not modern:
        base_failures = work.attempts - len(paused)
    else:
        modern_attempts = {row['attempt'] for row in modern}
        # Protocol revisions share one substantive round; unaccepted formatting never spends it.
        failures = {row['logical_delivery_id'] for row in modern
                    if row['attempt'] not in paused and not row.get('format_invalid')
                    and row['disposition'] not in ('accepted', 'review_required')
                    and not row.get('deferred') and not row.get('prerequisite_terminal')}
        legacy = {row['attempt'] for row in deliveries if row['attempt'] not in modern_attempts
                  and row['attempt'] not in paused and row['disposition'] not in ('accepted', 'review_required')
                  and not row.get('deferred')}
        base_failures = len(failures) + len(legacy)

    if consecutive_cancels >= MAX_CONSECUTIVE_CANCELLATIONS:
        return max(base_failures, consecutive_cancels)
    return base_failures
