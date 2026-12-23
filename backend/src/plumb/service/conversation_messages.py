"""Durable operator messages and their delivery receipts, independent of the terminal."""

from plumb.kernel import statuses
from plumb.persistence.conversation_messages import MESSAGES, deliver_messages, pending_messages
from plumb.persistence.leader_inputs import leader_input_recording_reason, list_leader_inputs
from plumb.persistence.dialogue_state import frozen_task, task_accepts_advice


def messages_for_conversation(store, conversation_id):
    try:
        rows = [body for _identifier, body, _revision in store._repo.list_collection(
            MESSAGES, conversation_id=conversation_id)
            if body.get('conversation_id') == conversation_id]
    except TypeError:
        rows = [body for _identifier, body, _revision in store._repo.list_collection(MESSAGES)
                if body['conversation_id'] == conversation_id]
    tasks = {row['task_id'] for row in rows if row.get('audience') == 'lead' and row['task_id']}
    inputs = {item['input_id']: item for task_id in tasks for item in list_leader_inputs(store, task_id)}
    rows = [{**row, **inputs.get(row['message_id'], {})} for row in rows]
    return sorted(rows, key=lambda row: int(row['message_id'].rsplit('-', 1)[1]))


def append_message(service, store, conversation, text, role, kind, agent_id, *, leader_recipient=False,
                   submission_id=None):
    task_id = conversation['task_id']
    message_id = service._ids.mint('msg')
    dialogue = role == 'user' and (agent_id is None or leader_recipient)
    queued = role == 'user' and not dialogue and _can_queue(store, task_id)
    body = {'message_id': message_id, 'conversation_id': conversation['conversation_id'],
            'task_id': task_id, 'agent_id': agent_id, 'role': role, 'kind': kind,
            'text': text, 'status': 'queued' if queued else 'recorded',
            'created_at': service._kernel._clock.now()}
    if submission_id is not None:
        body['submission_id'] = submission_id
    if dialogue:
        body.update(audience='lead', input_id=message_id, routing_state='received',
                    reply_status='queued', dialogue_turn_id=None,
                    **frozen_task(store, task_id))
    store._repo.save(MESSAGES, message_id, body, 0)
    return body


def append_note(service, store, message):
    if any(row.get('input_id') == message['message_id']
           for row in store.list_decisions(message['task_id'])):
        return
    store.append_decision(service._ids.mint('op'), {
        'by': 'operator', 'task_id': message['task_id'], 'disposition': 'note',
        'note': message['text'], 'message_id': message['message_id'],
        'audience': 'lead', 'input_id': message['message_id'], 'input_status': message['status'],
    })


def bind_messages(service, store, conversation_id, task_id):
    """Only migrate an old initial goal; new dialogue keeps its original owner forever."""
    try:
        raw = store._repo.list_collection(MESSAGES, conversation_id=conversation_id)
    except TypeError:
        raw = store._repo.list_collection(MESSAGES)
    rows = sorted(raw, key=lambda row: int(row[0].rsplit('-', 1)[1]))
    goal = store.load_task(task_id).record.goal
    for identifier, body, revision in rows:
        if body['conversation_id'] != conversation_id or body['task_id'] is not None:
            continue
        if 'routing_state' in body or body['role'] != 'user' or body['text'] != goal:
            continue
        bound = {**body, 'task_id': task_id, 'kind': 'goal', 'status': 'recorded'}
        store._repo.save(MESSAGES, identifier, bound, revision)
        return


def route_supplement(service, store, message):
    task_id = message['task_id']
    reason = (leader_input_recording_reason(store, task_id) if task_id else
              '尚未关联研究任务；补充保留在本会话中。')
    queued = task_accepts_advice(store, task_id) and not reason
    updated = {**message, 'status': 'queued' if queued else 'recorded'}
    if not queued:
        updated['reason'] = reason or '研究已结束或授权已停止；补充仅保留为原任务的对话上下文。'
    if task_id:
        append_note(service, store, updated)
    return updated


def _can_queue(store, task_id):
    if task_id is None:
        return False
    state = store.load_task(task_id).record.status
    stopped = any(row.get('by') == 'operator' and row.get('disposition') == 'stopped'
                  for row in store.list_decisions(task_id))
    return not stopped and state in (statuses.RUNNING, statuses.PAUSING, statuses.PAUSED, statuses.BLOCKED)
