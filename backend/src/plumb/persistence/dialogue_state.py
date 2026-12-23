"""Conversation input ownership is independent of research admission and acceptance."""

from plumb.persistence.conversation_messages import MESSAGES

TURNS = 'conversation_turns'
FINISHED_TASKS = frozenset({'completed', 'cancelled', 'failed', 'budget_exhausted'})
UNRESOLVED = frozenset({'received', 'classifying', 'needs_clarification', 'reply_failed'})


def task_accepts_advice(store, task_id):
    if task_id is None:
        return False
    task = store.load_task(task_id).record
    stopped = any(row.get('by') == 'operator' and row.get('disposition') == 'stopped'
                  for row in store.list_decisions(task_id, author='operator'))
    return task.status not in FINISHED_TASKS and not stopped


def unresolved_input(message):
    return (message.get('routing_state') in UNRESOLVED
            or message.get('routing_state') == 'action_proposal'
            and message.get('action_status') in ('proposed', 'applying', 'needs_authorization'))


def pending_dialogue_inputs(store, task_id):
    if not task_accepts_advice(store, task_id):
        return []
    return [body for _, body, _ in store._repo.list_collection(MESSAGES, task_id=task_id)
            if body['role'] == 'user' and unresolved_input(body)]


def dialogue_input_token(store, task_id):
    if not task_accepts_advice(store, task_id):
        return ()
    return tuple((identifier, revision, body.get('routing_state'), body.get('action_status'))
                 for identifier, body, revision in store._repo.list_collection(MESSAGES, task_id=task_id)
                 if body['role'] == 'user' and unresolved_input(body))


def conversation_messages(store, conversation_id):
    try:
        rows = [(identifier, body, revision)
                for identifier, body, revision in store._repo.list_collection(
                    MESSAGES, conversation_id=conversation_id)
                if body.get('conversation_id') == conversation_id]
    except TypeError:
        rows = [(identifier, body, revision)
                for identifier, body, revision in store._repo.list_collection(MESSAGES)
                if body['conversation_id'] == conversation_id]
    return sorted(rows, key=lambda row: int(row[0].rsplit('-', 1)[1]))


def conversation_turns(store, conversation_id):
    try:
        rows = [body for _, body, _ in store._repo.list_collection(
            TURNS, conversation_id=conversation_id)
            if body.get('conversation_id') == conversation_id]
    except TypeError:
        rows = [body for _, body, _ in store._repo.list_collection(TURNS)
                if body['conversation_id'] == conversation_id]
    return sorted(rows, key=lambda row: int(row['turn_id'].rsplit('-', 1)[1]))


def active_turn(store, conversation_id):
    return next((row for row in reversed(conversation_turns(store, conversation_id))
                 if turn_owns_execution(row)), None)


def turn_owns_execution(turn):
    # Offline copies retain cleanup facts about the original process without owning it.
    return turn['status'] != 'restored' and (
        turn['status'] in ('claimed', 'waiting', 'running') or turn.get('cleanup_confirmed') is False)


def frozen_task(store, task_id):
    if task_id is None:
        return {'frozen_task_id': None, 'frozen_task_revision': None, 'frozen_goal_epoch': None}
    task = store.load_task(task_id)
    try:
        epoch_events = store.list_events(task_id, has_epoch=True)
    except TypeError:
        epoch_events = store.list_events(task_id)
    epochs = [row['epoch'] for row in epoch_events if 'epoch' in row]
    return {'frozen_task_id': task_id, 'frozen_task_revision': task.revision,
            'frozen_goal_epoch': epochs[-1] if epochs else None}


def response_state(store, conversation_id):
    turn = active_turn(store, conversation_id)
    messages = [body for _, body, _ in conversation_messages(store, conversation_id)]
    pending = any(row.get('reply_status') == 'queued' for row in messages)
    if turn:
        state = 'waiting' if turn['status'] == 'waiting' else 'answering'
        if turn.get('cleanup_confirmed') is False:
            state = 'failed'
        return {'pending_reply': pending or state in ('waiting', 'answering'),
                'response_status': state, 'active_turn_id': turn['turn_id'],
                'active_turn_owner_id': turn.get('owner_id'), 'response_reason': turn.get('error')}
    unresolved = [row for row in messages if row.get('routing_state') in ('reply_failed', 'needs_clarification')]
    state = 'queued' if pending else 'idle'
    if not pending and unresolved:
        state = 'failed' if unresolved[-1]['routing_state'] == 'reply_failed' else 'needs_clarification'
    return {'pending_reply': pending, 'response_status': state, 'active_turn_id': None,
            'active_turn_owner_id': None, 'response_reason': None}


def claim_turn(service, conversation_id, owner_id, *, recover_unstarted=False, cancelled=None):
    with service._store.transaction() as store:
        if cancelled and cancelled():
            return None, False
        conversation, _ = service._conversation(conversation_id, store=store)
        if applying_action(store, conversation['conversation_id']):
            return None, False
        existing = active_turn(store, conversation['conversation_id'])
        if existing:
            return _reclaim_waiting(store, existing, owner_id, service._kernel._clock.now(),
                                    recover_unstarted=recover_unstarted)
        inputs = _input_batch(store, conversation['conversation_id'])
        if not inputs:
            return None, False
        task_id = inputs[0]['task_id']
        now = service._kernel._clock.now()
        turn = {'turn_id': service._ids.mint('dialogue'), 'conversation_id': conversation['conversation_id'],
                'product_id': conversation['product_id'], 'task_id': task_id,
                'message_ids': [row['message_id'] for row in inputs],
                'task_revision': inputs[0]['frozen_task_revision'],
                'goal_epoch': inputs[0]['frozen_goal_epoch'], 'status': 'claimed',
                'created_at': now, 'updated_at': now, 'reply_id': service._ids.mint('msg'),
                'output': None, 'error': None, 'cleanup_confirmed': None,
                'owner_id': owner_id, 'cancel_requested': False}
        store._repo.save(TURNS, turn['turn_id'], turn, 0)
        _claim_messages(store, turn)
        return turn, True


def _input_batch(store, conversation_id):
    messages = [row for _, row, _ in conversation_messages(store, conversation_id)]
    received = [row for row in messages
                if row.get('reply_status') == 'queued' and row.get('routing_state') == 'received']
    if not received:
        return []
    task_id = received[0]['task_id']
    received_ids = {row['message_id'] for row in received}
    # A new natural answer can resolve the old question; failed replies still need explicit retry.
    return [row for row in messages if row['task_id'] == task_id and (
        row['message_id'] in received_ids or row.get('routing_state') == 'needs_clarification'
        and row.get('action_status') != 'uncertain')]


def queued_input(message):
    return (message.get('role') == 'user' and message.get('audience') == 'lead'
            and message.get('reply_status') == 'queued' and message.get('routing_state') == 'received'
            and message.get('dialogue_turn_id') is None and not message.get('queue_action'))


def _reclaim_waiting(store, turn, owner_id, now, *, recover_unstarted):
    runtime = store._repo.load('dialogue_runtimes', turn['turn_id'])
    if runtime and runtime[0]['status'] in ('completed', 'failed'):
        return turn, True  # Replay the saved result after a crash between runtime and reply commits.
    unstarted = recover_unstarted and runtime is None and turn['status'] == 'claimed'
    if not (turn['status'] == 'waiting' or unstarted) or turn.get('cancel_requested'):
        return turn, False
    body, revision = store._repo.load(TURNS, turn['turn_id'])
    claimed = {**body, 'status': 'claimed', 'owner_id': owner_id, 'updated_at': now}
    store._repo.save(TURNS, turn['turn_id'], claimed, revision)
    _claim_messages(store, claimed)
    return claimed, True


def _claim_messages(store, turn):
    for identifier in turn['message_ids']:
        message, revision = store._repo.load(MESSAGES, identifier)
        if message.get('routing_state') == 'dismissed':
            continue
        store._repo.save(MESSAGES, identifier, {
            **message, 'routing_state': 'classifying', 'reply_status': 'answering',
            'dialogue_turn_id': turn['turn_id'],
        }, revision)


def load_message(store, conversation_id, message_id):
    row = store._repo.load(MESSAGES, message_id)
    if row is None or row[0]['conversation_id'] != conversation_id or row[0]['role'] != 'user':
        raise ValueError('Message does not belong to this conversation.')
    return row


def change_turn(store, turn_id, now, **changes):
    body, revision = store._repo.load(TURNS, turn_id)
    updated = {**body, **changes, 'updated_at': now}
    store._repo.save(TURNS, turn_id, updated, revision)
    return updated


def applying_action(store, conversation_id, except_action=None):
    try:
        rows = store._repo.list_collection(
            'conversation_actions', conversation_id=conversation_id, status='applying',
        )
    except TypeError:
        rows = store._repo.list_collection('conversation_actions')
    return any(identifier != except_action and row['conversation_id'] == conversation_id
               and row['status'] == 'applying'
               for identifier, row, _ in rows)
