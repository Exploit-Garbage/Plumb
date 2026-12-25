"""Commit an answer and its routing atomically, without admitting research actions."""

from plumb.contracts.card_copy import localize_dialogue_error_text, translate_system_text
from plumb.contracts.dialogue import validate_dialogue_output
from plumb.contracts.i18n import tr
from plumb.contracts.ui_stream import NATIVE_TEXT_FORMATS
from plumb.persistence.conversation_messages import MESSAGES
from plumb.persistence.dialogue_state import TURNS, change_turn
from plumb.service.conversation_messages import route_supplement


def settle_reply(service, turn, result):
    output = validate_dialogue_output(result['output'], turn['message_ids'])
    with service._store.transaction() as store:
        current = store._repo.load(TURNS, turn['turn_id'])[0]
        if current['status'] in ('completed', 'failed'):
            return reply_result(store, current)
        if current['cancel_requested']:
            cancel_reason = tr(
                '回答已取消；原消息仍可重试或忽略。',
                'Reply cancelled; the original message can still be retried or skipped.',
            )
            return _fail(service, store, current, cancel_reason, result)
        classifications = {row['message_id']: row for row in output['inputs']}
        for identifier in turn['message_ids']:
            message, revision = store._repo.load(MESSAGES, identifier)
            if message.get('routing_state') == 'dismissed':
                continue
            updated = _route(service, store, message, classifications[identifier])
            store._repo.save(MESSAGES, identifier, updated, revision)
        _reply_message(service, store, turn, output['reply'], 'dialogue_reply', result=result)
        completed = change_turn(store, turn['turn_id'], service._kernel._clock.now(),
                                status='completed', output=output, error=None,
                                cleanup_confirmed=result.get('cleanup_confirmed', True),
                                response_format=result.get('response_format', 'legacy_json_v1'))
        return reply_result(store, completed)


def _route(service, store, message, classification):
    intent = classification['intent']
    reply_state = 'needs_clarification' if intent == 'needs_clarification' else 'answered'
    # Earlier proposal generations remain in conversation_actions, not as current UI state.
    current = {key: value for key, value in message.items()
               if not key.startswith('action_') and key != 'origin_message_id'}
    updated = {**current, 'routing_state': intent, 'reply_status': reply_state,
               'routing_reason': classification['reason']}
    updated.pop('reply_error', None)
    updated.pop('reason', None)
    if intent == 'supplement':
        return route_supplement(service, store, updated)
    if intent == 'action_proposal':
        updated.update(action_proposal=classification['proposal'], action_status='proposed',
                       origin_message_id=message['message_id'])
    return updated


def _reply_message(service, store, turn, text, kind, *, result=None, extra=None):
    body = {'message_id': turn['reply_id'], 'conversation_id': turn['conversation_id'],
            'task_id': turn['task_id'], 'agent_id': None, 'role': 'assistant', 'kind': kind,
            'text': text, 'status': 'recorded', 'created_at': service._kernel._clock.now(),
            'reply_to': list(turn['message_ids']), 'dialogue_turn_id': turn['turn_id'],
            'frozen_task_id': turn['task_id'], 'frozen_task_revision': turn['task_revision']}
    if isinstance(extra, dict):
        body.update(extra)
    response_format = (result or {}).get('response_format')
    if response_format in NATIVE_TEXT_FORMATS:
        body.update(content_format='plain_text', response_format=response_format)
    store._repo.save(MESSAGES, turn['reply_id'], body, 0)


def fail_reply(service, turn, reason, result):
    with service._store.transaction() as store:
        current = store._repo.load(TURNS, turn['turn_id'])[0]
        if current['status'] in ('completed', 'failed'):
            return reply_result(store, current)
        return _fail(service, store, current, reason, result)


def _fail(service, store, turn, reason, result):
    localized_reason = translate_system_text(reason)
    for identifier in turn['message_ids']:
        message, revision = store._repo.load(MESSAGES, identifier)
        if message.get('routing_state') == 'dismissed':
            continue
        store._repo.save(MESSAGES, identifier, {
            **message, 'routing_state': 'reply_failed', 'reply_status': 'failed',
            'reply_error': localized_reason, 'reason': localized_reason,
        }, revision)
    partial = result.get('reply_text', '')
    text = localize_dialogue_error_text(
        '',
        partial_reply_text=partial,
        error_reason=localized_reason,
    )
    _reply_message(
        service,
        store,
        turn,
        text,
        'dialogue_error',
        result=result,
        extra={'partial_reply_text': partial, 'error_reason': localized_reason},
    )
    failed = change_turn(store, turn['turn_id'], service._kernel._clock.now(),
                         status='failed', error=localized_reason,
                         cleanup_confirmed=result.get('cleanup_confirmed', False),
                         response_format=result.get('response_format', 'legacy_json_v1'))
    return reply_result(store, failed)


def wait_reply(service, turn, result):
    with service._store.transaction() as store:
        current = store._repo.load(TURNS, turn['turn_id'])[0]
        if current['status'] in ('completed', 'failed'):
            return reply_result(store, current)
        raw_wait = result.get('reason')
        localized_wait = translate_system_text(raw_wait) if raw_wait is not None else None
        waiting = change_turn(store, turn['turn_id'], service._kernel._clock.now(),
                              status='waiting', error=localized_wait)
        for identifier in turn['message_ids']:
            message, revision = store._repo.load(MESSAGES, identifier)
            if message.get('routing_state') == 'dismissed':
                continue
            store._repo.save(MESSAGES, identifier, {
                **message, 'reply_status': 'waiting', 'reason': localized_wait or '',
            }, revision)
        return reply_result(store, waiting)


def reply_result(store, turn):
    actions = []
    for identifier in turn['message_ids']:
        message = store._repo.load(MESSAGES, identifier)[0]
        if message.get('action_status') != 'proposed':
            continue
        proposal = message['action_proposal']
        actions.append({'action': proposal['action'], 'text': proposal['goal'],
                        'goal_criteria': proposal['acceptance'], 'reason': proposal['reason'],
                        'message_id': identifier, 'proposal_turn_id': message['dialogue_turn_id']})
    status = {'completed': 'responded', 'failed': 'failed'}.get(turn['status'], 'waiting')
    return {'status': status, 'turn_id': turn['turn_id'], 'reply_id': turn['reply_id'],
            'task_id': turn['task_id'], 'reason': turn.get('error'), 'action_proposals': actions,
            'cleanup_confirmed': turn.get('cleanup_confirmed'), 'owner_id': turn.get('owner_id')}
