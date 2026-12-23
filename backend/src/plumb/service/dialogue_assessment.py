"""Conversation tools stage intent receipts; only terminal settlement applies them."""

import json

from plumb.contracts.dialogue import validate_dialogue_assessment
from plumb.contracts.tool_errors import ToolArgumentError
from plumb.contracts.ui_stream import NATIVE_TEXT_FORMATS

ASSESSMENTS = 'dialogue_assessments'


def assessment_callback(service, turn, runtime):
    return lambda name, arguments, call_id: stage_assessment(service, turn, runtime, name, arguments, call_id)


def stage_assessment(service, turn, runtime, name, arguments, call_id):
    if name != 'plumb_dialogue_assess' or not isinstance(call_id, str) or not call_id:
        raise ValueError('Invalid conversation assessment tool or call identity.')
    try:
        validate_dialogue_assessment(arguments, turn['message_ids'])
    except ValueError as error:
        raise ToolArgumentError(str(error), field='inputs', expected='each frozen input exactly once') from error
    with service._store.transaction() as store:
        current, revision = _require_owner(store, turn, runtime)
        previous = next((body for _, body, _ in store._repo.list_collection(ASSESSMENTS)
                         if body['turn_id'] == turn['turn_id'] and body['call_id'] == call_id), None)
        if previous:
            if previous['arguments'] != arguments:
                raise ValueError('A conversation tool call ID cannot be reused with different arguments.')
            return previous['response']
        identifier = service._ids.mint('assessment')
        response = {'status': 'completed', 'assessment_id': identifier, 'staged': True,
                    'message_ids': list(turn['message_ids'])}
        body = {'assessment_id': identifier, 'turn_id': turn['turn_id'], 'call_id': call_id,
                'conversation_id': turn['conversation_id'], 'task_id': turn['task_id'],
                'arguments': arguments, 'response': response,
                'created_at': service._kernel._clock.now()}
        # The untrusted provider call ID is data, never a filesystem component.
        reference = service._evidence.put_conversation(turn['conversation_id'], identifier,
            json.dumps(body, ensure_ascii=False).encode(), kind='dialogue_assessment')
        store._repo.save(ASSESSMENTS, identifier, {**body, 'evidence': reference}, 0)
        store._repo.save('dialogue_runtimes', turn['turn_id'],
                         {**current, 'assessment_id': identifier}, revision)
        return response


def _require_owner(store, turn, runtime):
    current, revision = store._repo.load('dialogue_runtimes', turn['turn_id'])
    claimed = store._repo.load('conversation_turns', turn['turn_id'])[0]
    if (current['status'] != 'running' or claimed['status'] not in ('claimed', 'running')
            or claimed.get('cancel_requested') or claimed.get('owner_id') != turn.get('owner_id')
            or current.get('response_format') not in NATIVE_TEXT_FORMATS):
        raise ValueError('Conversation assessment is outside its active native reply.')
    for key in ('conversation_id', 'task_id', 'message_ids'):
        if current[key] != turn[key] or claimed[key] != turn[key]:
            raise ValueError('Conversation assessment ownership changed.')
    agent = store._repo.load(current['agent_collection'], current['agent_id'])[0]
    if current['agent_id'] != runtime['agent_id'] or agent.get('active_dialogue_turn_id') != turn['turn_id']:
        raise ValueError('Conversation assessment no longer owns the Lead.')
    for identifier in turn['message_ids']:
        message = store._repo.load('conversation_messages', identifier)[0]
        if (message['conversation_id'] != turn['conversation_id'] or message['task_id'] != turn['task_id']
                or message.get('dialogue_turn_id') != turn['turn_id']):
            raise ValueError('An assessment input no longer belongs to this reply.')
    return current, revision


def assessed_inputs(service, turn):
    current = service._store._repo.load('dialogue_runtimes', turn['turn_id'])[0]
    if not current.get('assessment_id'):
        raise ValueError('回答已输出，但尚未记录完整输入评估；可重试或忽略原消息。')
    receipt = service._store._repo.load(ASSESSMENTS, current['assessment_id'])[0]
    if receipt['turn_id'] != turn['turn_id'] or receipt['conversation_id'] != turn['conversation_id']:
        raise ValueError('Conversation assessment receipt belongs to another reply.')
    return validate_dialogue_assessment(receipt['arguments'], turn['message_ids'])['inputs']
