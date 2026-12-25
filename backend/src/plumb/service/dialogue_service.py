"""Answer durable conversation input without entering the research execution loop."""

from plumb.contracts.i18n import tr
from plumb.persistence.conversation_messages import MESSAGES
from plumb.persistence.dialogue_state import (
    TURNS, active_turn, applying_action, change_turn, claim_turn, load_message,
)
from plumb.persistence.provider_cooldown import clear_quota_circuit
from plumb.service.conversation_messages import messages_for_conversation
from plumb.service.dialogue_settlement import fail_reply, reply_result, settle_reply, wait_reply
from plumb.persistence.session_runtime import execution_lock
from plumb.persistence.source_runtime import RuntimeBusy


class DialogueOperations:
    def respond_conversation(self, conversation_id, *, owner_id=None, cancelled=None):
        if owner_id is not None and not isinstance(owner_id, str):
            raise ValueError('Dialogue owner must be text.')
        conversation_id = self._conversation(conversation_id)[0]['conversation_id']
        try:
            with _coordinator_lock(self, conversation_id):
                return self._respond_locked(conversation_id, owner_id, cancelled=cancelled)
        except RuntimeBusy:
            turn = active_turn(self._store, conversation_id)
            return reply_result(self._store, turn) if turn else {
                'status': 'waiting', 'reason': '本会话的回复协调器仍在处理输入。', 'action_proposals': []}

    def _respond_locked(self, conversation_id, owner_id, *, cancelled=None):
        from plumb.service.dialogue_action_ownership import reconcile_action_claims
        from plumb.service.dialogue_recovery import reconcile_dialogue_runtime

        reconcile_action_claims(self, conversation_id)
        reconcile_dialogue_runtime(self, conversation_id)
        # Holding this OS lock proves no previous coordinator can still start an unclaimed runtime.
        turn, claimed = claim_turn(self, conversation_id, owner_id, recover_unstarted=True,
                                   cancelled=cancelled)
        if turn is None:
            if cancelled and cancelled():
                return {'status': 'cancelled', 'action_proposals': [],
                        'execution_not_started': True, 'cleanup_confirmed': None}
            conversation, _ = self._conversation(conversation_id)
            if applying_action(self._store, conversation['conversation_id']):
                return {'status': 'waiting', 'reason': '正在处理本会话明确请求的研究动作。',
                        'action_proposals': []}
            return {'status': 'idle', 'action_proposals': []}
        if not claimed:
            return reply_result(self._store, turn)
        return self._answer_turn(turn)

    def _answer_turn(self, turn):
        from plumb.service.dialogue_runtime import run_dialogue

        started = False
        try:
            context = self._dialogue_snapshot(turn)
            started = True
            result = run_dialogue(self, turn, context)
        except Exception as error:
            # The boundary owns an unfinished reply even when the executor cannot return one.
            return fail_reply(self, turn, str(error), {'cleanup_confirmed': not started})
        if result['status'] == 'waiting':
            return wait_reply(self, turn, result)
        if result['status'] == 'failed' or result.get('cleanup_confirmed') is False:
            return fail_reply(self, turn, result.get('reason') or '回答执行清理尚未确认。', result)
        try:
            return settle_reply(self, turn, result)
        except ValueError as error:
            return fail_reply(self, turn, str(error), result)

    def _dialogue_snapshot(self, turn):
        from plumb.service.dialogue_context import research_progress_snapshot

        conversation, _ = self._conversation(turn['conversation_id'])
        messages = messages_for_conversation(self._store, turn['conversation_id'])
        inputs = [row for row in messages if row['message_id'] in turn['message_ids']]
        task = self.status(turn['task_id']) if turn['task_id'] else None
        research = (research_progress_snapshot(self._store, turn['task_id'], task_snapshot=task)
                    if turn['task_id'] else None)
        return {'conversation': self._conversation_summary(conversation), 'messages': messages,
                'inputs': inputs, 'task_snapshot': task, 'research_progress': research,
                'snapshot_at': self._kernel._clock.now()}

    def conversation_stream(self, conversation_id, cursors=None):
        from plumb.service.dialogue_runtime import stream_dialogue

        conversation, _ = self._conversation(conversation_id)
        return stream_dialogue(self, conversation['conversation_id'], cursors)

    def fast_forward_dialogue_cursors(self, conversation_id, *, exclude_turn_ids=()):
        from plumb.persistence.dialogue_runtime import fast_forward_dialogue_cursors

        conversation, _ = self._conversation(conversation_id)
        return fast_forward_dialogue_cursors(
            self._evidence, conversation['conversation_id'], exclude_turn_ids=exclude_turn_ids,
        )

    def retry_message(self, conversation_id, message_id):
        from plumb.service.dialogue_recovery import reconcile_dialogue_runtime

        conversation_id = self._conversation(conversation_id)[0]['conversation_id']
        try:
            with _coordinator_lock(self, conversation_id):
                reconcile_dialogue_runtime(self, conversation_id)
                return self._retry_message(conversation_id, message_id)
        except RuntimeBusy:
            raise ValueError('The previous dialogue coordinator has not released its ownership.') from None

    def _retry_message(self, conversation_id, message_id):
        with self._store.transaction() as store:
            conversation, _ = self._conversation(conversation_id, store=store)
            message, revision = load_message(store, conversation['conversation_id'], message_id)
            if message.get('queue_action'):
                raise ValueError(tr(
                    '已编辑或撤回的原消息仅保留为历史；请重试当前消息或发送新输入。',
                    'Edited or withdrawn message is kept as history; retry the current message or send new input.',
                ))
            if message.get('action_status') == 'uncertain':
                raise ValueError('The action outcome is uncertain; inspect it, then dismiss or send a new instruction.')
            if message.get('routing_state') not in ('reply_failed', 'needs_clarification', 'dismissed'):
                raise ValueError('Only a failed, unresolved or dismissed reply can be retried.')
            _require_retry_clean(store, message)
            updated = {**message, 'routing_state': 'received', 'reply_status': 'queued',
                       'dialogue_turn_id': None, 'reply_attempt': message.get('reply_attempt', 0) + 1}
            for key in ('reply_error', 'reason', 'action_proposal', 'action_status'):
                updated.pop(key, None)
            store._repo.save(MESSAGES, message_id, updated, revision)
            provider_id = getattr(getattr(self._kernel, 'scheduling', None), 'provider_id', None) or 'default'
            clear_quota_circuit(store, provider_id)
            return updated

    def dismiss_message(self, conversation_id, message_id):
        with self._store.transaction() as store:
            conversation, _ = self._conversation(conversation_id, store=store)
            message, revision = load_message(store, conversation['conversation_id'], message_id)
            if message.get('action_status') in ('applying', 'applied'):
                raise ValueError('An applied or in-progress action cannot be dismissed as unhandled input.')
            if message.get('routing_state') == 'supplement':
                raise ValueError('Research advice already routed to the Lead cannot be erased by dismissing a reply.')
            if message.get('routing_state') == 'discussion':
                raise ValueError('This discussion has already been answered.')
            updated = {**message, 'routing_state': 'dismissed', 'reply_status': 'dismissed',
                       'reason': '用户明确忽略本条未处理输入。'}
            if message.get('action_status') in ('proposed', 'needs_authorization', 'superseded', 'needs_clarification'):
                updated['action_status'] = 'dismissed'
            store._repo.save(MESSAGES, message_id, updated, revision)
            _cancel_empty_turn(store, updated, self._kernel._clock.now())
            return updated

    def cancel_conversation_response(self, conversation_id, turn_id=None, *, owner_id=None):
        with self._store.transaction() as store:
            conversation, _ = self._conversation(conversation_id, store=store)
            turn = _owned_turn(store, conversation['conversation_id'], turn_id, owner_id)
            if turn is None:
                return {'status': 'idle', 'cancel_requested': False, 'turn_id': None}
            change_turn(store, turn['turn_id'], self._kernel._clock.now(), cancel_requested=True)
            runtime = store._repo.load('dialogue_runtimes', turn['turn_id'])
            if turn['status'] == 'waiting' or runtime is None:
                _cancel_waiting(store, turn, self._kernel._clock.now())
            current = store._repo.load(TURNS, turn['turn_id'])[0]
            return {'status': current['status'], 'cancel_requested': True,
                    'turn_id': turn['turn_id'], 'cleanup_confirmed': current.get('cleanup_confirmed')}

    def conversation_response_receipt(self, conversation_id, turn_id, *, owner_id):
        if not isinstance(turn_id, str) or not turn_id:
            raise ValueError('A specific dialogue turn is required for its cleanup receipt.')
        with self._store.transaction() as store:
            conversation, _ = self._conversation(conversation_id, store=store)
            row = store._repo.load(TURNS, turn_id)
            if row is None or row[0]['conversation_id'] != conversation['conversation_id']:
                raise ValueError('Dialogue turn does not belong to this conversation.')
            turn = row[0]
            if not owner_id or turn.get('owner_id') != owner_id:
                raise ValueError('Dialogue turn belongs to another caller.')
            return {key: turn.get(key) for key in
                    ('turn_id', 'status', 'cancel_requested', 'cleanup_confirmed')}


def _coordinator_lock(service, conversation_id):
    return execution_lock(service._store.sessions_root / '.dialogue-coordinators' / (conversation_id + '.lock'))


def _require_retry_clean(store, message):
    turn_id = message.get('dialogue_turn_id')
    if not turn_id:
        return
    turn = store._repo.load(TURNS, turn_id)[0]
    if turn['status'] in ('claimed', 'running', 'waiting') or turn.get('cleanup_confirmed') is False:
        raise ValueError('The previous dialogue execution has not released its ownership.')


def _owned_turn(store, conversation_id, turn_id, owner_id):
    row = store._repo.load(TURNS, turn_id) if turn_id else None
    turn = row[0] if row else active_turn(store, conversation_id) if turn_id is None else None
    if turn is None:
        return None
    if turn['conversation_id'] != conversation_id:
        raise ValueError('Dialogue turn does not belong to this conversation.')
    if owner_id is not None and turn.get('owner_id') != owner_id:
        raise ValueError('Dialogue turn belongs to another caller.')
    return turn if turn['status'] in ('claimed', 'running', 'waiting') else None


def _cancel_empty_turn(store, message, now):
    if not message.get('dialogue_turn_id'):
        return
    turn = store._repo.load(TURNS, message['dialogue_turn_id'])[0]
    if turn['status'] not in ('claimed', 'waiting', 'running'):
        return
    pending = [store._repo.load(MESSAGES, identifier)[0] for identifier in turn['message_ids']]
    if all(row.get('routing_state') == 'dismissed' for row in pending):
        change_turn(store, turn['turn_id'], now, cancel_requested=True)
        runtime = store._repo.load('dialogue_runtimes', turn['turn_id'])
        if turn['status'] == 'waiting' or runtime is None:
            _cancel_waiting(store, turn, now)


def _cancel_waiting(store, turn, now):
    # Runtime claim checks this cancellation in the same transaction before creating a process.
    change_turn(store, turn['turn_id'], now, status='failed', cleanup_confirmed=True,
                error='回答等待已取消。', cancel_requested=True)
    for identifier in turn['message_ids']:
        message, revision = store._repo.load(MESSAGES, identifier)
        if message.get('routing_state') == 'dismissed':
            continue
        store._repo.save(MESSAGES, identifier, {**message, 'routing_state': 'reply_failed',
            'reply_status': 'failed', 'reply_error': '回答等待已取消。', 'reason': '回答等待已取消。'}, revision)
