"""Own one conversational response without owning the research worker."""

import time
from threading import Event, Thread
from uuid import uuid4

from plumb.cli.i18n import tr


class DialogueController:
    def __init__(self, chat):
        self.chat = chat
        self.owner_id = 'cli-' + uuid4().hex
        self.worker = None
        self.done = Event()
        self.result, self.error = None, None
        self.cursors = {}
        self.next_attempt = 0
        self.cancelled_turns = set()
        self.retry_required = False
        self.attempt_inputs, self.blocked_inputs = set(), set()
        self.stop_signal = Event()
        self.reply_paused = False
        self.stop_requested, self.stop_error, self.stop_cleanup = False, '', None
        self.stop_turn_id = None
        self._waiting_attempts = 0

    @property
    def working(self):
        return self.worker is not None

    @property
    def cleanup_unconfirmed(self):
        view = self.chat.conversation or {}
        return (not self.working and view.get('active_turn_owner_id') == self.owner_id
                and view.get('active_turn_id') is not None and view.get('response_status') == 'failed')

    @property
    def reply_state_text(self):
        view = self.chat.conversation or {}
        owned = view.get('active_turn_id') and view.get('active_turn_owner_id') == self.owner_id
        if self.stop_cleanup is False or owned and view.get('response_status') == 'failed':
            return tr('回复清理未确认', 'Reply cleanup unconfirmed')
        if self.stop_error:
            return tr('回复停止请求未确认', 'Reply stop request unconfirmed')
        if self.stop_requested:
            if owned or self.working and self.stop_turn_id in self.cancelled_turns:
                return tr('正在等待回复退出', 'Waiting for reply exit')
            if self.working:
                return tr('停止回复已请求', 'Stop reply requested')
            if view.get('active_turn_id'):
                return tr('另一终端正在回复或等待', 'Another terminal is replying or waiting')
            if self.stop_cleanup is True:
                return tr('回复已停止', 'Reply stopped')
            return tr('回复停止状态未确认', 'Reply stop status unconfirmed')
        if self.working:
            return tr('Leader 正在回复', 'Leader is replying')
        if view.get('active_turn_id'):
            return (
                tr('回复清理未确认', 'Reply cleanup unconfirmed')
                if view.get('response_status') == 'failed'
                else tr('Leader 正在回复或等待', 'Leader is replying or waiting')
            )
        return ''

    def reset(self, *, pause_pending: bool = False):
        self.cursors = {}
        self.next_attempt = 0
        self.cancelled_turns.clear()
        self.retry_required = False
        self.attempt_inputs, self.blocked_inputs = set(), set()
        self.stop_signal = Event()
        self.reply_paused = bool(pause_pending)
        self.stop_requested, self.stop_error, self.stop_cleanup = False, '', None
        self.stop_turn_id = None
        self._waiting_attempts = 0

    def poll(self, service, *, skip_stream=False):
        view = self.chat.conversation
        if view is None:
            return
        if not skip_stream:
            self._stream(service, view['conversation_id'])
        if self.working and self.done.is_set():
            self.worker.join()
            self.worker = None
            self._settled(service)
        if self.chat.exiting:
            self.cancel_owned(service)
            return
        if self.stop_signal.is_set() and self.working:
            self._retry_stop(service)
        if self.stop_requested and self.stop_turn_id:
            self._refresh_stop_receipt(service)
        if self.reply_paused:
            return
        if self.has_fresh_input(view):
            self.retry_required = False
        if (not self.working and not self.retry_required and view.get('pending_reply')
                and view.get('response_status') not in ('failed', 'needs_clarification')
                and time.monotonic() >= self.next_attempt):
            self._launch(service, view['conversation_id'])

    def has_fresh_input(self, view):
        return any(row.get('reply_status') == 'queued' and row.get('routing_state') == 'received'
                   and row['message_id'] not in self.blocked_inputs for row in view.get('messages', ()))

    def _launch(self, service, identifier):
        self.done = Event()
        self.result, self.error = None, None
        self.stop_signal = Event()
        self.stop_requested, self.stop_error, self.stop_cleanup = False, '', None
        self.stop_turn_id = None
        self.attempt_inputs = {row['message_id'] for row in self.chat.conversation.get('messages', ())}
        self.worker = Thread(target=self._respond, args=(service, identifier, self.stop_signal),
                             name=f'plumb-dialogue-{identifier}', daemon=True)
        self.worker.start()

    def _respond(self, service, identifier, stopped):
        try:
            self.result = service.respond_conversation(identifier, owner_id=self.owner_id,
                                                       cancelled=stopped.is_set)
        except Exception as error:
            self.error = str(error)
        finally:
            self.done.set()

    def _settled(self, service):
        from plumb.contracts.card_copy import translate_system_text

        self.next_attempt = time.monotonic() + 1
        if self.stop_signal.is_set():
            self._waiting_attempts = 0
            self.retry_required = True
            self.blocked_inputs = self.attempt_inputs
            self._settled_stop(service)
            return
        if self.error:
            self._waiting_attempts = 0
            self.retry_required = True
            self.blocked_inputs = self.attempt_inputs
            err_msg = translate_system_text(self.error)
            self.chat.notice(tr(
                f'Plumb 回复未完成：{err_msg}。消息已保留，可在上方待确认卡片按回车重试。',
                f'Plumb reply incomplete: {err_msg}. Message preserved; press Enter on the top card to retry.',
            ))
            return
        if self.result.get('status') == 'waiting':
            self._waiting_attempts += 1
            wait_reason = translate_system_text(self.result.get('reason')) or tr(
                '等待前序会话释放执行归属', 'Waiting for prior turn lease release',
            )
            if not self.chat.working and self._waiting_attempts >= 3:
                self.retry_required = True
                self.reply_paused = True
                self._waiting_attempts = 0
                if '配额已耗尽' in wait_reason or '限流' in wait_reason or 'quota' in wait_reason.lower() or 'rate limit' in wait_reason.lower():
                    continue_hint_zh = '、执行 /continue 恢复任务' if getattr(self.chat, 'task_id', None) else ''
                    continue_hint_en = ', run /continue to resume task' if getattr(self.chat, 'task_id', None) else ''
                    self.chat.notice(tr(
                        f'Plumb 回复暂未启动（{wait_reason}）。待配额恢复、扩容或切换服务商后，'
                        f'可按 Shift+Tab 在上方卡片选择继续回复{continue_hint_zh}，或直接发送新消息。',
                        f'Plumb reply paused ({wait_reason}). After quota recovers or switching provider, '
                        f'press Shift+Tab on the top card to resume{continue_hint_en}, or send a new message.',
                    ))
                elif getattr(self.chat, 'task_id', None):
                    self.chat.notice(tr(
                        f'Plumb 回复暂未启动（{wait_reason}）。若上次会话异常中断，可执行 /continue 核对恢复，'
                        '或按 Shift+Tab 在上方卡片选择继续回复。',
                        f'Plumb reply paused ({wait_reason}). If a prior session stopped abnormally, run /continue '
                        'to reconcile or press Shift+Tab on the top card to resume.',
                    ))
                else:
                    self.chat.notice(tr(
                        f'Plumb 回复暂未启动（{wait_reason}）。条件就绪后可按 Shift+Tab 在上方卡片选择继续回复。',
                        f'Plumb reply paused ({wait_reason}). Press Shift+Tab on the top card to resume when ready.',
                    ))
                return
            backoff = min(8.0, float(2 ** min(self._waiting_attempts - 1, 3)))
            self.next_attempt = time.monotonic() + backoff
            return
        self._waiting_attempts = 0
        if self.result.get('status') == 'failed':
            self.retry_required = True
            # Settled failures are no longer queued. Later inputs still deserve their own reply.
            self.blocked_inputs = set()
            reason = translate_system_text(self.result.get('reason')) or tr('执行失败', 'execution failed')
            self.chat.notice(tr(
                f'Plumb 回复未完成：{reason}。可在上方待确认卡片按回车重试或按 D 跳过。',
                f'Plumb reply incomplete: {reason}. Press Enter on the top card to retry or D to skip.',
            ))
            return
        if self.chat.exiting:
            return
        matched_external = bool(self.attempt_inputs & getattr(self.chat, '_pending_external_resumes', set()))
        if hasattr(self.chat, '_pending_external_resumes'):
            self.chat._pending_external_resumes.difference_update(self.attempt_inputs)
        proposals = self.result.get('action_proposals', ())
        for proposal in proposals:
            try:
                self.chat.apply_action(proposal['action'], text=proposal.get('text', ''),
                    criteria=tuple(proposal.get('goal_criteria', ())), message_id=proposal.get('message_id'),
                    proposal_turn_id=proposal.get('proposal_turn_id'))
            except Exception as error:
                err_txt = translate_system_text(str(error))
                self.chat.action_error = err_txt
                self.chat.notice(tr('回复已保存，执行请求未完成：', 'Reply saved, but action request failed: ') + err_txt)
        if (
            matched_external
            and not any(p.get('action') in ('continue', 'start') for p in proposals)
            and hasattr(self.chat, '_resume_blocked_after_external_input')
        ):
            self.chat._resume_blocked_after_external_input(service)

    def _stream(self, service, identifier):
        try:
            result = service.conversation_stream(identifier, cursors=self.cursors or None)
        except Exception as error:
            if str(error) != self.chat.stream_error:
                self.chat.notice(tr(
                    f'对话实时消息暂不可用：{error}。已保存的消息仍可查看。',
                    f'Live dialogue stream unavailable: {error}. Saved messages remain visible.',
                ))
                self.chat.stream_error = str(error)
            return
        self.chat.transcript.ingest_frames(result['events'])
        self.cursors = result['cursors']

    def cancel_owned(self, service):
        if self.chat.exiting:
            self.stop_signal.set()
            self.stop_requested = True
        view = self.chat.conversation
        if not view:
            return
        turn = view.get('active_turn_id')
        if turn in self.cancelled_turns:
            return
        if self.chat.exiting and turn and view.get('active_turn_owner_id') != self.owner_id:
            return  # Exiting this terminal cannot take over another caller's response.
        try:
            result = service.cancel_conversation_response(view['conversation_id'], turn, owner_id=self.owner_id)
        except Exception as error:
            self.stop_error = str(error)
            raise
        self.stop_error = ''
        if result.get('cancel_requested'):
            self.cancelled_turns.add(result['turn_id'])
            self.stop_turn_id = result['turn_id']
            self.stop_cleanup = result.get('cleanup_confirmed')

    def stop(self, service):
        view = self.chat.conversation
        if view is None:
            return False
        self.chat.conversation = service.open_conversation(view['conversation_id'])
        view = self.chat.conversation
        if view.get('active_turn_id') and view.get('active_turn_owner_id') != self.owner_id:
            raise ValueError(tr(
                '本次回复由另一终端持有；当前终端不能取消它的执行。',
                'This reply is owned by another terminal and cannot be cancelled here.',
            ))
        if not self.working and not view.get('active_turn_id'):
            return False
        self.stop_signal.set()
        self.reply_paused, self.stop_requested = True, True
        self.stop_turn_id = view.get('active_turn_id')
        self.cancel_owned(service)
        if self.stop_turn_id:
            self._refresh_stop_receipt(service)
        return True

    def _retry_stop(self, service):
        previous = self.stop_error
        try:
            self.cancel_owned(service)
        except Exception:
            if self.stop_error != previous:
                self.chat.notice(tr(
                    f'回复停止请求未确认：{self.stop_error}；原执行归属仍保留。',
                    f'Reply stop request unconfirmed: {self.stop_error}; existing turn lease preserved.',
                ))

    def _settled_stop(self, service):
        if self.error:
            self.stop_error = self.error
        result = self.result or {}
        if result.get('owner_id') == self.owner_id and self.stop_turn_id is None:
            self.stop_turn_id = result.get('turn_id')
        if self.stop_turn_id:
            self._refresh_stop_receipt(service)
        try:
            self.chat.conversation = service.open_conversation(self.chat.conversation['conversation_id'])
        except Exception as error:
            self.stop_error = str(error)
        else:
            if self._stop_result_clean():
                self.stop_cleanup, self.stop_error = True, ''
        if not self.chat.exiting:
            detail = (tr('：', ': ') + self.stop_error) if self.stop_error else ''
            self.chat.notice(
                self.reply_state_text + detail + tr(
                    '；原消息保留，已生效内容不会撤销。',
                    '; original message preserved and committed actions are not rolled back.',
                )
            )

    def _stop_result_clean(self):
        view, result = self.chat.conversation or {}, self.result or {}
        if self.error or view.get('active_turn_id'):
            return False
        # A preclaim cancellation proves only this call never started. The fresh
        # conversation must also have no older owned/unclean turn before saying stopped.
        return self.stop_cleanup is True or result.get('execution_not_started') is True and self.stop_turn_id is None

    def _refresh_stop_receipt(self, service):
        try:
            receipt = service.conversation_response_receipt(
                self.chat.conversation['conversation_id'], self.stop_turn_id, owner_id=self.owner_id)
        except Exception as error:
            self.stop_error = str(error)
            return
        clean = receipt['status'] in ('completed', 'failed') and receipt['cleanup_confirmed'] is True
        self.stop_cleanup = True if clean else False if receipt['cleanup_confirmed'] is False else None
        if receipt['cancel_requested'] or clean:
            self.stop_error = ''

    def allow_next_reply(self):
        # Do not clear the current worker's signal: a newly queued input must not
        # resurrect the older reply which the user has just asked to stop.
        self.reply_paused = False
        self.retry_required = False
        self._waiting_attempts = 0
        self.next_attempt = 0

    def retry(self, identifier=''):
        self._message_action('retry_message', identifier)
        self.next_attempt = 0
        self.allow_next_reply()

    def dismiss(self, identifier=''):
        self._message_action('dismiss_message', identifier)
        self.retry_required = False

    def _message_action(self, method, identifier):
        view = self.chat.conversation
        if view is None:
            raise ValueError(tr('当前没有对话消息。', 'No active conversation messages.'))
        if not identifier:
            rows = [row for row in view['messages'] if row.get('reply_status') in ('failed', 'needs_clarification')
                    or method == 'dismiss_message' and row.get('action_status') in ('proposed', 'needs_authorization', 'uncertain')]
            if not rows:
                raise ValueError(tr('请指定要处理的消息 ID。', 'Specify the message ID to act on.'))
            identifier = rows[-1]['message_id']
        result = getattr(self.chat.terminal._service(), method)(view['conversation_id'], identifier)
        self.chat.transcript.message(result)
