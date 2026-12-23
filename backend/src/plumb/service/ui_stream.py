"""Incremental UI event streams, pending interaction cards, and external-input fulfillment."""

import asyncio
import threading

from plumb.contracts.ui_stream import (
    CardAction,
    PendingInteractionCard,
    UiDeltaBatch,
    UpdateCursor,
    normalize_cursors,
)
from plumb.kernel import statuses
from plumb.kernel.external_input import pending_requests
from plumb.persistence.dialogue_state import task_accepts_advice
from plumb.persistence.repository import register_change_listener
from plumb.persistence.session_runtime import register_stream_listener


class UiStreamOperations:
    """Service mixin exposing cursor-based incremental UI updates and card projections."""

    def poll_updates(
        self,
        conversation_id: str,
        cursor: UpdateCursor | None = None,
        *,
        wake_reason: str = 'poll',
    ) -> UiDeltaBatch:
        """Compute one incremental UI delta batch without unnecessary full-state reads."""
        conversation, _ = self._conversation(conversation_id)
        conv_id = conversation['conversation_id']
        task_id = conversation.get('task_id')
        repo = self._store._repo
        repo_version = int(repo.task_version(None))
        same_context = cursor is not None and cursor.conversation_id == conv_id
        repo_changed = not same_context or repo_version != cursor.repo_version
        task_changed = not same_context or cursor.task_id != task_id or (task_id is not None and repo_changed)

        prev_dialogue = cursor.dialogue_map() if same_context else {}
        dialogue_stream = self.conversation_stream(conv_id, cursors=prev_dialogue or None)
        dialogue_frames = tuple(dialogue_stream.get('events') or ())
        next_dialogue = normalize_cursors(dialogue_stream.get('cursors'))

        prev_research = cursor.research_map() if (same_context and cursor.task_id == task_id) else {}
        if task_id:
            research_stream = self.stream(task_id, cursors=prev_research or None)
            research_frames = tuple(research_stream.get('events') or ())
            next_research = normalize_cursors(research_stream.get('cursors'))
        else:
            research_frames = ()
            next_research = ()

        next_cursor = UpdateCursor(
            repo_version=repo_version,
            conversation_id=conv_id,
            task_id=task_id,
            dialogue_cursors=next_dialogue,
            research_cursors=next_research,
        )
        return UiDeltaBatch(
            cursor=next_cursor,
            conversation_changed=repo_changed,
            task_changed=task_changed,
            dialogue_frames=dialogue_frames,
            research_frames=research_frames,
            wake_reason=wake_reason,
        )

    def subscribe_updates(
        self,
        conversation_id: str,
        *,
        cursor: UpdateCursor | None = None,
        poll_fallback_s: float = 0.35,
        stop_event: threading.Event | None = None,
    ):
        """Synchronous generator yielding incremental deltas woken by repo & JSONL writes."""
        stop = stop_event or threading.Event()
        wake = threading.Event()
        reason_box = ['initial']

        def _on_repo(_dirty_tasks):
            reason_box[0] = 'repo_write'
            wake.set()

        def _on_stream(_path):
            reason_box[0] = 'stream_frame'
            wake.set()

        unregisters = self._register_ui_listeners(_on_repo, _on_stream)
        current = cursor
        try:
            wake.clear()
            first = self.poll_updates(conversation_id, current, wake_reason='initial')
            current = first.cursor
            yield first
            while not stop.is_set():
                fired = wake.wait(timeout=max(0.02, poll_fallback_s))
                if stop.is_set():
                    break
                reason = reason_box[0] if fired else 'fallback_check'
                reason_box[0] = 'fallback_check'
                # Clear BEFORE polling so any concurrent write during poll_updates stays armed!
                wake.clear()
                batch = self.poll_updates(conversation_id, current, wake_reason=reason)
                current = batch.cursor
                if batch.has_changes:
                    yield batch
        finally:
            for unregister in unregisters:
                unregister()

    async def async_subscribe_updates(
        self,
        conversation_id: str,
        *,
        cursor: UpdateCursor | None = None,
        poll_fallback_s: float = 0.35,
        stop_event: asyncio.Event | None = None,
    ):
        """Async iterator woken in <1ms on in-process writes and bounded fallback cross-process."""
        loop = asyncio.get_running_loop()
        wake = asyncio.Event()
        reason_box = ['initial']

        def _signal(reason: str):
            reason_box[0] = reason
            try:
                loop.call_soon_threadsafe(wake.set)
            except RuntimeError:
                pass

        unregisters = self._register_ui_listeners(
            lambda _dirty: _signal('repo_write'),
            lambda _path: _signal('stream_frame'),
        )
        current = cursor
        try:
            wake.clear()
            first = await asyncio.to_thread(
                self.poll_updates, conversation_id, current, wake_reason='initial',
            )
            current = first.cursor
            yield first
            while not (stop_event is not None and stop_event.is_set()):
                if not wake.is_set():
                    wake_task = asyncio.create_task(wake.wait())
                    wait_tasks = [wake_task]
                    stop_task = None
                    if stop_event is not None:
                        stop_task = asyncio.create_task(stop_event.wait())
                        wait_tasks.append(stop_task)
                    done, pending = await asyncio.wait(
                        wait_tasks,
                        timeout=max(0.02, poll_fallback_s),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    if stop_event is not None and stop_event.is_set():
                        break
                    reason = reason_box[0] if wake_task in done else 'fallback_check'
                else:
                    reason = reason_box[0]
                if stop_event is not None and stop_event.is_set():
                    break
                # Clear BEFORE poll_updates so writes during to_thread/yield are never lost!
                reason_box[0] = 'fallback_check'
                wake.clear()
                batch = await asyncio.to_thread(
                    self.poll_updates, conversation_id, current, wake_reason=reason,
                )
                current = batch.cursor
                if batch.has_changes:
                    yield batch
        finally:
            for unregister in unregisters:
                unregister()

    def _register_ui_listeners(self, on_repo, on_stream) -> list:
        unregisters = []
        repo = getattr(self._store, '_repo', None)
        resolved_key = getattr(repo, '_resolved_key', None)
        if resolved_key:
            unregisters.append(register_change_listener(resolved_key, on_repo))
        evidence_root = getattr(self._evidence, 'root', None)
        if evidence_root is not None:
            unregisters.append(register_stream_listener(evidence_root, on_stream))
        return unregisters

    def pending_interaction_cards(
        self,
        conversation_id: str,
        *,
        authorization_action: dict | None = None,
        reply_paused: bool = False,
    ) -> tuple[PendingInteractionCard, ...]:
        """Project all actionable operator decisions into structured non-hijacking cards."""
        view = self.open_conversation(conversation_id)
        messages = view.get('messages') or ()
        task_id = view.get('task_id')
        cards: list[PendingInteractionCard] = []
        seen_msg_ids: set[str] = set()

        # 1. Explicit pending authorization (highest priority)
        auth_messages = [row for row in messages if row.get('action_status') == 'needs_authorization']
        for row in auth_messages:
            msg_id = row['message_id']
            seen_msg_ids.add(msg_id)
            proposal = row.get('action_proposal') or {}
            goal_text = proposal.get('goal') or row.get('text') or '开始新的安全研究'
            cards.append(PendingInteractionCard(
                card_id=f'auth:{msg_id}',
                kind='authorization',
                title='需要你授权读取目录',
                summary=f'Plumb 请求开始研究：{goal_text}',
                detail_lines=(
                    '在你同意前不会读取本地代码，也不会启动测试环境；下方仍可先聊天问清楚。',
                ),
                actions=(
                    CardAction('enter', '同意并开始研究', 'authorize_confirm', primary=True),
                    CardAction('e', '修改授权目录', 'authorize_edit'),
                    CardAction('d', '暂不执行', 'dismiss_message', destructive=True),
                ),
                metadata={
                    'action': proposal.get('action', 'start'),
                    'text': goal_text,
                    'criteria': tuple(proposal.get('acceptance', ())),
                    'message_id': msg_id,
                    'proposal_turn_id': row.get('dialogue_turn_id'),
                },
                priority=10,
            ))
        if authorization_action and not auth_messages:
            msg_id = authorization_action.get('message_id') or 'manual'
            goal_text = authorization_action.get('text') or '开始新的安全研究'
            cards.append(PendingInteractionCard(
                card_id=f'auth:{msg_id}',
                kind='authorization',
                title='需要你授权读取目录',
                summary=f'Plumb 请求开始研究：{goal_text}',
                detail_lines=(
                    '在你同意前不会读取本地代码，也不会启动测试环境；下方仍可先聊天问清楚。',
                ),
                actions=(
                    CardAction('enter', '同意并开始研究', 'authorize_confirm', primary=True),
                    CardAction('e', '修改授权目录', 'authorize_edit'),
                    CardAction('d', '暂不执行', 'authorize_cancel', destructive=True),
                ),
                metadata=dict(authorization_action),
                priority=10,
            ))

        # 2. Expert external_input waits (only for live tasks & actively waiting work orders)
        if task_id and task_accepts_advice(self._store, task_id):
            from plumb.persistence.leader_inputs import list_leader_inputs

            leader_inputs_by_id = {
                row['input_id']: row
                for row in list_leader_inputs(self._store, task_id)
                if isinstance(row, dict) and row.get('input_id')
            }
            requests = pending_requests(self._store, task_id)
            for work_order_id, req_bundle in sorted(requests.items()):
                stored_wo = self._store.load_work_order(work_order_id)
                if (
                    stored_wo is None
                    or stored_wo.record.status != statuses.WAITING
                    or stored_wo.record.waiting_for != 'external_input'
                ):
                    continue
                request_id = req_bundle.get('request_id') or work_order_id
                existing_input_ids = set(req_bundle.get('existing_input_ids') or ())
                tag_prefix = f'[补充外部条件 · {work_order_id}/{request_id}]'
                already_submitted = False
                for msg in messages:
                    if msg.get('role') != 'user' or msg['message_id'] in existing_input_ids:
                        continue
                    if msg.get('queue_action') in ('withdrawn', 'edited'):
                        continue
                    if msg.get('routing_state') == 'dismissed' or msg.get('reply_status') in ('dismissed', 'failed'):
                        continue
                    if str(msg.get('text') or '').startswith(tag_prefix):
                        li = leader_inputs_by_id.get(msg['message_id'])
                        if li is None or li.get('status') == 'queued':
                            already_submitted = True
                            break
                if already_submitted:
                    continue
                expert_id = req_bundle.get('expert_id') or stored_wo.record.expert_id or '专家'
                items = [row for row in (req_bundle.get('requests') or ()) if isinstance(row, dict)]
                req_texts = [str(row.get('required_input')).strip() for row in items if row.get('required_input')]
                reason_texts = [str(row.get('reason')).strip() for row in items if row.get('reason')]
                required_input = '；'.join(req_texts) if req_texts else '需要你补充外部环境或凭据信息'
                reason = '；'.join(reason_texts) if reason_texts else '当前检查缺少必要外部条件，已暂停重试等待补充。'
                cards.append(PendingInteractionCard(
                    card_id=f'ext:{work_order_id}:{request_id}',
                    kind='external_input',
                    title=f'专家需要你补充信息（{expert_id}）',
                    summary=required_input,
                    detail_lines=(f'原因：{reason}', '填写后将提交给 Plumb 统一评估并安排复查。'),
                    actions=(
                        CardAction('enter', '填写补充信息', 'external_input_fill', primary=True),
                    ),
                    metadata={
                        'task_id': task_id,
                        'work_order_id': work_order_id,
                        'request_id': request_id,
                        'expert_id': expert_id,
                        'required_input': required_input,
                        'reason': reason,
                    },
                    priority=20,
                ))

        # 3. Proposed actions awaiting explicit operator approval
        for row in messages:
            msg_id = row['message_id']
            if msg_id in seen_msg_ids or row.get('role') != 'user':
                continue
            action_status = row.get('action_status')
            if action_status == 'proposed':
                proposal = row.get('action_proposal') or {}
                action_name = proposal.get('action', 'start')
                action_zh = {'start': '启动研究', 'continue': '继续研究', 'pause': '暂停研究', 'stop': '停止任务'}.get(
                    action_name, action_name,
                )
                cards.append(PendingInteractionCard(
                    card_id=f'prop:{msg_id}',
                    kind='proposal',
                    title=f'等待你确认：{action_zh}',
                    summary=proposal.get('goal') or row.get('text') or action_zh,
                    detail_lines=(proposal.get('reason') or '确认后才会执行该操作；下方仍可继续聊天。',),
                    actions=(
                        CardAction('enter', f'确认{action_zh}', 'proposal_apply', primary=True),
                        CardAction('d', '暂不执行', 'dismiss_message', destructive=True),
                    ),
                    metadata={
                        'action': action_name,
                        'text': proposal.get('goal', ''),
                        'criteria': tuple(proposal.get('acceptance', ())),
                        'message_id': msg_id,
                        'proposal_turn_id': row.get('dialogue_turn_id'),
                    },
                    priority=30,
                ))
            elif row.get('reply_status') in ('failed', 'needs_clarification') and not row.get('queue_action'):
                is_failed = row.get('reply_status') == 'failed'
                reason = row.get('reply_error') or row.get('reason') or (
                    '本次回复未能完成' if is_failed else '需要补充更明确的意图'
                )
                cards.append(PendingInteractionCard(
                    card_id=f'reply:{msg_id}',
                    kind='reply_failure' if is_failed else 'clarification',
                    title='上一条消息回复中断' if is_failed else '这条请求需要再明确一下',
                    summary=row.get('text', '')[:120],
                    detail_lines=(reason,),
                    actions=(
                        CardAction('enter', '重试回复', 'retry_message', primary=True),
                        CardAction('d', '跳过这条', 'dismiss_message', destructive=True),
                    ),
                    metadata={'message_id': msg_id, 'reason': reason},
                    priority=40 if is_failed else 45,
                ))
            elif (
                reply_paused
                and row.get('reply_status') in ('queued', 'answering', 'waiting')
                and not row.get('queue_action')
            ):
                if row.get('reply_status') == 'waiting':
                    wait_reason = str(row.get('reason') or '').strip()
                    title = '待回复消息已暂停等待'
                    detail_lines = (
                        *((wait_reason,) if wait_reason else ()),
                        '配额恢复、扩容或条件就绪后，按回车继续生成回复。',
                    )
                else:
                    title = '检测到历史会话未完成的待回复消息'
                    detail_lines = ('恢复历史会话时默认只读打开，不会自动触发模型回复；确认后继续回答。',)
                cards.append(PendingInteractionCard(
                    card_id=f'resume_reply:{msg_id}',
                    kind='reply_resume',
                    title=title,
                    summary=row.get('text', '')[:120],
                    detail_lines=detail_lines,
                    actions=(
                        CardAction('enter', '继续生成回复', 'resume_pending_reply', primary=True),
                        CardAction('d', '跳过这条', 'dismiss_message', destructive=True),
                    ),
                    metadata={'message_id': msg_id},
                    priority=38,
                ))

        cards.sort(key=lambda item: (item.priority, item.card_id))
        return tuple(cards)

    def fulfill_external_input(
        self,
        conversation_id: str,
        work_order_id: str,
        request_id: str,
        text: str,
        *,
        submission_id: str | None = None,
    ) -> dict:
        """Record durable operator input bound to a pending external_input wait for Lead assessment.

        Strictly preserves kernel authority: this records durable evidence/advice for Lead to
        evaluate via input_resolutions and never self-certifies or bypasses admission gates.
        """
        if not isinstance(text, str) or not text.strip():
            raise ValueError('补充信息不能为空。')
        conversation, _ = self._conversation(conversation_id)
        task_id = conversation.get('task_id')
        if not task_id:
            raise ValueError('当前会话尚未关联研究任务。')
        if not task_accepts_advice(self._store, task_id):
            raise ValueError('当前研究任务已停止或结束，无法再补充外部条件。')
        stored_wo = self._store.load_work_order(work_order_id)
        if (
            stored_wo is None
            or stored_wo.record.status != statuses.WAITING
            or stored_wo.record.waiting_for != 'external_input'
        ):
            raise ValueError('该专家已不再等待外部信息，无需重复补充。')
        requests = pending_requests(self._store, task_id)
        bundle = requests.get(work_order_id)
        if bundle is None:
            raise ValueError('该专家已不再等待外部信息，无需重复补充。')
        expected_req_id = bundle.get('request_id')
        if expected_req_id and request_id and expected_req_id != request_id:
            raise ValueError('该外部条件请求已更新，请刷新卡片后再补充。')
        formatted = f'[补充外部条件 · {work_order_id}/{request_id}] {text.strip()}'
        message = self.post_message(
            conversation['conversation_id'],
            formatted,
            agent_id=None,
            submission_id=submission_id,
        )
        return {
            'status': 'recorded',
            'task_id': task_id,
            'work_order_id': work_order_id,
            'request_id': request_id,
            'message': message,
        }
