"""Replace only unclaimed input, retaining its original text and Task ownership."""

from plumb.contracts.i18n import tr
from plumb.persistence.conversation_messages import MESSAGES
from plumb.persistence.dialogue_state import load_message, queued_input
from plumb.persistence.message_submissions import record_submission, submitted_message, validate_submission_id
from plumb.persistence.provider_cooldown import clear_quota_circuit


def edit_message(service, conversation_id, message_id, text, *, submission_id):
    if not isinstance(text, str) or not text.strip():
        raise ValueError(tr('编辑后的消息不能为空。', 'Edited message cannot be empty.'))
    validate_submission_id(submission_id)
    with service._store.transaction() as store:
        conversation, revision = service._conversation(conversation_id, store=store)
        original, message_revision = load_message(store, conversation['conversation_id'], message_id)
        prior = submitted_message(store, conversation['conversation_id'], submission_id, text, original['agent_id'])
        if prior is not None:
            if prior.get('replaces_message_id') != message_id:
                raise ValueError(tr(
                    '此提交标识已用于另一条消息，不能重复编辑不同输入。',
                    'This submission ID was already used for another message.',
                ))
            return prior
        _require_queued(original)
        now = service._kernel._clock.now()
        replacement = _replacement(service, original, text, now, submission_id)
        store._repo.save(MESSAGES, replacement['message_id'], replacement, 0)
        record_submission(store, replacement, submission_id)
        updated = {**original, 'routing_state': 'dismissed', 'reply_status': 'dismissed',
                   'queue_action': 'edited', 'queue_action_at': now,
                   'replacement_message_id': replacement['message_id'],
                   'reason': '用户在认领前编辑了消息；原文保留，由明确的新消息取代。'}
        store._repo.save(MESSAGES, message_id, updated, message_revision)
        _touch_conversation(store, conversation, revision, now)
        provider_id = getattr(getattr(service._kernel, 'scheduling', None), 'provider_id', None) or 'default'
        clear_quota_circuit(store, provider_id)
        return replacement


def withdraw_message(service, conversation_id, message_id):
    with service._store.transaction() as store:
        conversation, revision = service._conversation(conversation_id, store=store)
        message, message_revision = load_message(store, conversation['conversation_id'], message_id)
        if message.get('queue_action') == 'withdrawn':
            return message
        _require_queued(message)
        now = service._kernel._clock.now()
        updated = {**message, 'routing_state': 'dismissed', 'reply_status': 'dismissed',
                   'queue_action': 'withdrawn', 'queue_action_at': now,
                   'reason': '用户在认领前撤回了消息；原文保留，未对研究生效。'}
        store._repo.save(MESSAGES, message_id, updated, message_revision)
        _touch_conversation(store, conversation, revision, now)
        return updated


def _require_queued(message):
    # claim_turn changes this same row in its transaction. Once it wins, an editor
    # cannot rewrite the exact text already assigned to a dialogue or researcher.
    if not queued_input(message):
        raise ValueError(tr(
            '这条消息已被认领或处理，不能编辑或撤回；请发送新的补充说明。',
            'This message has already been claimed or processed and cannot be edited or withdrawn; send a new follow-up instead.',
        ))


def _replacement(service, original, text, now, submission_id):
    message = {**original, 'message_id': service._ids.mint('msg'), 'text': text,
               'created_at': now, 'replaces_message_id': original['message_id']}
    message['input_id'] = message['message_id']
    message.pop('submission_id', None)
    if submission_id is not None:
        message['submission_id'] = submission_id
    return message


def _touch_conversation(store, conversation, revision, now):
    store._repo.save('conversations', conversation['conversation_id'],
                     {**conversation, 'updated_at': now}, revision)
