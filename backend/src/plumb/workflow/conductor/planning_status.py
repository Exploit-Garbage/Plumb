"""Keep a blocked planner visible while independent experts finish their admitted work."""

from plumb.kernel import statuses
from plumb.workflow.conductor.lead_format import latest_lead_format
from plumb.workflow.conductor.plan_correction import correction_pending
from plumb.workflow.conductor.planning_inputs import input_snapshot, observed_inputs

COLLECTION = 'planning_status'


def record_problem(store, ids, task_id, session_id, reason, now, *, kind='planning_rejected'):
    if store.load_task(task_id).record.status != statuses.RUNNING:
        return
    loaded = store._repo.load(COLLECTION, task_id)
    previous, revision = loaded if loaded else ({}, 0)
    if (previous.get('state'), previous.get('session_id'), previous.get('reason')) == (
            'blocked', session_id, reason):
        return
    inputs = observed_inputs(store, task_id, session_id)
    body = {'task_id': task_id, 'session_id': session_id, 'state': 'blocked',
            'reason': reason, 'failure_kind': kind, 'recorded_at': now,
            'retry_requested': False, 'retry_inputs': [list(row) for row in sorted(inputs, key=repr)]}
    store._repo.save(COLLECTION, task_id, body, revision)
    store.append_event(ids.mint('evt'), {**body, 'kind': 'planning_blocked', 'simulation': True})


def remember_outcome(store, ids, task_id, outcome, now, *, review_only=False):
    snapshot = input_snapshot(store, outcome.lead_session_id) or {}
    if outcome.waiting or outcome.interrupted or review_only or snapshot.get('review_only'):
        return
    if outcome.execution_failed or outcome.plan_rejected or outcome.rejected or outcome.action_errors:
        repair = latest_lead_format(store, task_id)
        # Never swallow a terminal Lead execution failure behind a pending/running semantic
        # correction record; otherwise planning_status remains null and /continue loses visibility.
        if not outcome.execution_failed and (
            correction_pending(store, task_id) or repair and repair['state'] in ('pending', 'running')
        ):
            return
        from plumb.workflow.conductor.tool_protocol_recovery import protocol_failure

        if getattr(outcome, 'empty_model_output', False):
            kind = 'empty_model_output'
        elif getattr(outcome, 'malformed_model_output', False):
            kind = 'malformed_model_output'
        else:
            kind = 'execution_failed' if outcome.execution_failed else 'planning_rejected'
            if outcome.execution_failed and protocol_failure(store, task_id):
                kind = 'tool_protocol_failed'
        record_problem(store, ids, task_id, outcome.lead_session_id, outcome.reason, now, kind=kind)


def clear_problem(store, ids, task_id, now, *, reason):
    loaded = store._repo.load(COLLECTION, task_id)
    if not loaded or loaded[0]['state'] != 'blocked':
        return
    body, revision = loaded
    store._repo.save(COLLECTION, task_id, {**body, 'state': 'resolved', 'resolved_at': now,
                                          'resolution': reason}, revision)
    store.append_event(ids.mint('evt'), {'task_id': task_id, 'kind': 'planning_resumed',
        'session_id': body['session_id'], 'recorded_at': now, 'reason': reason, 'simulation': True})


def continue_planning(store, ids, task_id, now, *, reason='Operator explicitly continued planning.',
                      supersede_corrections=True):
    if not blocked_problem(store, task_id):
        return
    if any(row['role'] == 'lead' for _, row, _ in store._repo.list_collection(
            'sessions', task_id=task_id, status=statuses.SESSION_RUNNING)):
        return
    # Explicit continuation starts a new planning attempt. Historical repair calls stay counted
    # on their original record; they are never rewritten into successful plans or deliveries.
    repair = latest_lead_format(store, task_id)
    if (supersede_corrections and repair
            and repair['state'] in ('exhausted', 'content_rejected', 'contract_rejected')):
        _supersede(store, 'delivery_formats', repair['logical_delivery_id'])
    correction = store._repo.load('planning_corrections', task_id)
    if supersede_corrections and correction:
        corr_state = correction[0].get('state')
        if corr_state == 'exhausted':
            _supersede(store, 'planning_corrections', task_id)
        elif corr_state == 'running':
            from plumb.workflow.conductor.plan_correction import release_running_correction

            release_running_correction(store, task_id, only_dead_session=True)
    clear_problem(store, ids, task_id, now, reason=reason)
    body, revision = store._repo.load(COLLECTION, task_id)
    store._repo.save(COLLECTION, task_id, {**body, 'retry_requested': True}, revision)


def _supersede(store, collection, key):
    body, revision = store._repo.load(collection, key)
    store._repo.save(collection, key, {**body, 'state': 'superseded',
        'superseded_by': 'operator_continue'}, revision)


def blocked_problem(store, task_id):
    loaded = store._repo.load(COLLECTION, task_id)
    return loaded[0] if loaded and loaded[0]['state'] == 'blocked' else None


def retry_requested(store, task_id):
    loaded = store._repo.load(COLLECTION, task_id)
    return bool(loaded and loaded[0].get('retry_requested'))


def consume_retry(store, task_id, session_id, *, review_only=False):
    session = store.load_session(session_id).record
    repair = latest_lead_format(store, task_id) if session.repair_of_session_id else None
    if review_only or repair and repair.get('review_only'):
        return
    loaded = store._repo.load(COLLECTION, task_id)
    if loaded and loaded[0].get('retry_requested'):
        body, revision = loaded
        store._repo.save(COLLECTION, task_id, {**body, 'retry_requested': False,
                                             'retry_session_id': session_id}, revision)


def planning_status(store, task_id):
    problem = blocked_problem(store, task_id)
    if not problem:
        return None
    if store.load_task(task_id).record.status == statuses.COMPLETED:
        return None
    active = [row for _, row, _ in store._repo.list_collection(
        'sessions', task_id=task_id, status=statuses.SESSION_RUNNING) if row['role'] != 'lead']
    return {**problem, 'experts_active': bool(active),
            'active_expert_count': len({row.get('agent_id') or row['session_id'] for row in active}),
            'active_expert_sessions': [row['session_id'] for row in active]}


def historical_planning_faults(store, task_id) -> list[dict]:
    """Return resolved historical planning faults with timestamps without mixing into active blockers."""
    entries: list[dict] = []
    open_by_session: dict[str, dict] = {}
    for event in store.list_events(task_id, kinds=('planning_blocked', 'planning_resumed')):
        kind = event.get('kind')
        sid = str(event.get('session_id') or '')
        if kind == 'planning_blocked':
            row = {
                'session_id': sid,
                'failure_kind': event.get('failure_kind', 'planning_rejected'),
                'reason': event.get('reason', ''),
                'state': 'blocked',
                'recorded_at': event.get('recorded_at'),
                'resolved_at': None,
                'resolution': None,
            }
            entries.append(row)
            if sid:
                open_by_session[sid] = row
        elif kind == 'planning_resumed':
            target = open_by_session.pop(sid, None)
            if target is None:
                target = next((row for row in reversed(entries) if row['state'] == 'blocked'), None)
            if target is not None:
                target['state'] = 'resolved'
                target['resolved_at'] = event.get('recorded_at')
                target['resolution'] = event.get('reason', '')
    resolved = [row for row in entries if row['state'] == 'resolved']
    loaded = store._repo.load(COLLECTION, task_id) if hasattr(store, '_repo') else None
    if loaded and isinstance(loaded[0], dict) and loaded[0].get('state') == 'resolved':
        body = loaded[0]
        sid = str(body.get('session_id') or '')
        if not any(r['session_id'] == sid and r.get('recorded_at') == body.get('recorded_at') for r in resolved):
            resolved.append({
                'session_id': sid,
                'failure_kind': body.get('failure_kind', 'planning_rejected'),
                'reason': body.get('reason', ''),
                'state': 'resolved',
                'recorded_at': body.get('recorded_at'),
                'resolved_at': body.get('resolved_at'),
                'resolution': body.get('resolution', ''),
            })
    return resolved
