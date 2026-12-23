"""Finish a recorded clean outcome after its coordinator stopped before the database commit."""

import json

from plumb.contracts.dialogue import validate_dialogue_output
from plumb.contracts.executor import UsageRecord
from plumb.persistence.conversation_messages import MESSAGES
from plumb.persistence.dialogue_runtime import DialogueRuntime, RUNTIMES, settle_runtime
from plumb.persistence.dialogue_state import TURNS, change_turn, conversation_turns
from plumb.persistence.session_runtime import _group_receipt
from plumb.persistence.source_runtime import RuntimeBusy

_RESULT_FIELDS = frozenset({'status', 'cleanup_confirmed', 'usage', 'thread_id',
                            'native_turn_id', 'session_id', 'elapsed_s'})
_USAGE_FIELDS = frozenset({'provider', 'response_id', 'input_tokens', 'cached_input_tokens',
                          'output_tokens', 'total_tokens', 'complete', 'cost_usd'})


def reconcile_dialogue_runtime(service, conversation_id):
    """The caller holds the conversation coordinator lock; children retain the runtime lock."""
    try:
        rows = service._store._repo.list_collection(RUNTIMES, conversation_id=conversation_id)
    except TypeError:
        rows = service._store._repo.list_collection(RUNTIMES)
    for _, runtime, _ in rows:
        if runtime['conversation_id'] != conversation_id:
            continue
        turn = service._store._repo.load(TURNS, runtime['turn_id'])[0]
        if not _needs_recovery(runtime, turn):
            continue
        receipts = DialogueRuntime(service._evidence, runtime, service._store)
        try:
            with receipts.lock():
                if 'result' in runtime:
                    if (runtime.get('cleanup_confirmed') is True
                            or _clean_result(service._evidence, runtime) is not None
                            or _dialogue_cleanup_receipt(service._evidence, runtime)['cleanup_confirmed']):
                        _confirm_settled_cleanup(service, runtime)
                        _release_failed_turn(service, turn['turn_id'])
                    continue
                result = (
                    _clean_result(service._evidence, runtime)
                    or _unstarted_result(service, runtime, receipts)
                    or _interrupted_clean_result(service._evidence, runtime, receipts)
                )
                if result:
                    settle_runtime(service, runtime, result)
                    _release_failed_turn(service, turn['turn_id'])
        except RuntimeBusy:
            continue  # A receipt does not release a lock still held by the original owner or child.
    _reconcile_unstarted_claimed_turns(service, conversation_id)


def _reconcile_unstarted_claimed_turns(service, conversation_id):
    """Settle turns left in 'claimed' with no runtime record after a coordinator crash."""
    reason = '对话协调器在执行启动前中断，本轮未启动；可明确重试原消息。'
    for turn in conversation_turns(service._store, conversation_id):
        if turn.get('status') != 'claimed':
            continue
        if service._store._repo.load(RUNTIMES, turn['turn_id']) is not None:
            continue
        with service._store.transaction() as store:
            fresh_turn = store._repo.load(TURNS, turn['turn_id'])
            if fresh_turn is None or fresh_turn[0].get('status') != 'claimed':
                continue
            if store._repo.load(RUNTIMES, turn['turn_id']) is not None:
                continue
            now = service._kernel._clock.now()
            change_turn(store, turn['turn_id'], now, status='failed', cleanup_confirmed=True,
                        error=reason)
            for msg_id in fresh_turn[0].get('message_ids', ()):
                loaded_msg = store._repo.load(MESSAGES, msg_id)
                if loaded_msg is None or loaded_msg[0].get('routing_state') == 'dismissed':
                    continue
                store._repo.save(MESSAGES, msg_id, {
                    **loaded_msg[0],
                    'routing_state': 'reply_failed',
                    'reply_status': 'failed',
                    'reply_error': reason,
                    'reason': reason,
                }, loaded_msg[1])


def _needs_recovery(runtime, turn):
    return (runtime['status'] in ('running', 'cleanup_pending')
            or runtime.get('cleanup_confirmed') is False
            or (turn['status'] == 'failed' and turn.get('cleanup_confirmed') is False))


def _dialogue_cleanup_receipt(evidence, runtime):
    directory = evidence.conversation_path(runtime['conversation_id'], runtime['turn_id']).parent
    turn_id = runtime['turn_id']
    conversation_id = runtime['conversation_id']

    def _read_json(stem):
        try:
            return json.loads(evidence.read_conversation(conversation_id, stem))
        except (FileNotFoundError, OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None

    for path in sorted(directory.glob(f'{turn_id}-process-finished*.blob')):
        body = _read_json(path.stem)
        if isinstance(body, dict) and body.get('cleanup_confirmed') is True:
            return {'cleanup_confirmed': True,
                    'reason': 'Recorded dialogue execution receipt confirmed process cleanup.'}

    result = _read_json(f'{turn_id}-process-result')
    if isinstance(result, dict) and result.get('cleanup_confirmed') is True:
        return {'cleanup_confirmed': True,
                'reason': 'Recorded dialogue result receipt confirmed process cleanup.'}

    groups = {}
    for pattern in (f'{turn_id}-process-spawned*.blob', f'{turn_id}-process-child-*.blob'):
        for path in sorted(directory.glob(pattern)):
            body = _read_json(path.stem)
            if isinstance(body, dict) and isinstance(body.get('process_group'), int):
                group = body['process_group']
                groups[group] = body.get('process_identity') or groups.get(group)

    if groups:
        group_receipts = [_group_receipt(group, groups[group]) for group in sorted(groups)]
        return {'cleanup_confirmed': all(row['cleanup_confirmed'] for row in group_receipts),
                'reason': 'Recorded dialogue execution groups were inspected.',
                'process_groups': group_receipts}

    registered = _read_json(f'{turn_id}-process-registered')
    if isinstance(registered, dict) and registered.get('protocol') in ('codex-handshake/v1', 'bounded_parser/v1'):
        return {'cleanup_confirmed': True,
                'reason': 'Absent launch handshake under held runtime lock confirms cleanup.'}

    return {'cleanup_confirmed': False,
            'reason': 'Dialogue execution cleanup is not confirmed by the available receipts.'}


def _interrupted_clean_result(evidence, runtime, receipts):
    cleanup = _dialogue_cleanup_receipt(evidence, runtime)
    if not cleanup['cleanup_confirmed']:
        return None
    identifier = runtime['turn_id'] + '-process-result'
    prior = None
    try:
        prior = json.loads(evidence.read_conversation(runtime['conversation_id'], identifier))
    except (FileNotFoundError, OSError, json.JSONDecodeError, UnicodeDecodeError):
        prior = None
    reason = (prior.get('reason') if isinstance(prior, dict) and isinstance(prior.get('reason'), str)
              else '对话协调器在执行中断后已确认子进程退出；可明确重试原消息。')
    usage = (prior['usage'] if isinstance(prior, dict) and isinstance(prior.get('usage'), dict)
             and _USAGE_FIELDS <= prior['usage'].keys() else UsageRecord().as_dict())
    result = {
        'status': 'failed',
        'cleanup_confirmed': True,
        'reason': reason,
        'usage': usage,
        'thread_id': (prior.get('thread_id') if isinstance(prior, dict) else None) or runtime.get('thread_id'),
        'native_turn_id': prior.get('native_turn_id') if isinstance(prior, dict) else None,
        'session_id': runtime['turn_id'],
        'elapsed_s': prior.get('elapsed_s') if isinstance(prior, dict) else None,
        'diagnostics': {
            **(prior.get('diagnostics') if isinstance(prior, dict) and isinstance(prior.get('diagnostics'), dict) else {}),
            'recovery': 'confirmed_process_cleanup',
        },
    }
    if isinstance(prior, dict):
        for key in ('response_format', 'reply_text', 'usage_diagnostics'):
            if key in prior:
                result[key] = prior[key]
    if prior is None:
        receipts.publish({'phase': 'result', **result})
    return result


def _confirm_settled_cleanup(service, runtime):
    with service._store.transaction() as store:
        body, revision = store._repo.load(RUNTIMES, runtime['turn_id'])
        prior_result = dict(body.get('result') or {})
        prior_result['cleanup_confirmed'] = True
        status = prior_result.get('status', 'failed') if body['status'] == 'cleanup_pending' else body['status']
        updated = {**body, 'status': status, 'cleanup_confirmed': True, 'result': prior_result}
        store._repo.save(RUNTIMES, runtime['turn_id'], updated, revision)
        agent_row = store._repo.load(body['agent_collection'], body['agent_id'])
        if agent_row is not None:
            agent, agent_revision = agent_row
            if agent.get('active_dialogue_turn_id') == runtime['turn_id']:
                store._repo.save(body['agent_collection'], body['agent_id'],
                                 {**agent, 'active_dialogue_turn_id': None}, agent_revision)


def _unstarted_result(service, runtime, receipts):
    directory = service._evidence.conversation_path(runtime['conversation_id'], runtime['turn_id']).parent
    # Registration is persisted before executor entry. Both ownership locks are held here;
    # any process event (including a legacy launch without registration) defeats this proof.
    if any(directory.glob(runtime['turn_id'] + '-process-*.blob')):
        return None
    result = {'status': 'failed', 'cleanup_confirmed': True,
              'reason': '对话协调器在执行注册前中断，本轮未启动；可明确重试原消息。',
              'usage': UsageRecord().as_dict(), 'thread_id': runtime.get('thread_id'),
              'native_turn_id': None, 'session_id': runtime['turn_id'], 'elapsed_s': None,
              'diagnostics': {'process_started': False, 'recovery': 'unregistered_runtime'}}
    receipts.publish({'phase': 'result', **result})
    return result


def _clean_result(evidence, runtime):
    identifier = runtime['turn_id'] + '-process-result'
    try:
        result = json.loads(evidence.read_conversation(runtime['conversation_id'], identifier))
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(result, dict) or not _RESULT_FIELDS <= result.keys():
        return None
    owner = (result.get('conversation_id'), result.get('dialogue_turn_id'), result['session_id'], result.get('task_id'))
    expected = (runtime['conversation_id'], runtime['turn_id'], runtime['turn_id'], runtime['task_id'])
    if owner != expected or result['cleanup_confirmed'] is not True or not isinstance(result['usage'], dict):
        return None
    if not _USAGE_FIELDS <= result['usage'].keys():
        return None
    if result['status'] not in ('completed', 'failed'):
        return None
    if result['status'] == 'completed' and not isinstance(result.get('output'), dict):
        return None
    if result['status'] == 'completed':
        try:
            validate_dialogue_output(result['output'], runtime['message_ids'])
        except ValueError:
            return None
    if result['status'] == 'failed' and not isinstance(result.get('reason'), str):
        return None
    if 'reply_text' in result and not isinstance(result['reply_text'], str):
        return None
    return {key: result[key] for key in (*_RESULT_FIELDS, 'output', 'reason', 'diagnostics',
                                        'response_format', 'reply_text', 'usage_diagnostics') if key in result}


def _release_failed_turn(service, identifier):
    with service._store.transaction() as store:
        turn = store._repo.load(TURNS, identifier)[0]
        if turn['status'] == 'failed' and turn.get('cleanup_confirmed') is False:
            # Keep the failure already shown to the user; cleanup confirmation only enables explicit retry.
            change_turn(store, identifier, service._kernel._clock.now(), cleanup_confirmed=True)
