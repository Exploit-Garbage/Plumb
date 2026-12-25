"""Incremental UI event streams, pending interaction cards, and external-input fulfillment."""

import asyncio
import threading

from plumb.contracts.card_copy import (
    build_authorization_card,
    build_external_input_card,
    build_proposal_card,
    build_reply_issue_card,
    build_reply_resume_card,
)
from plumb.contracts.i18n import tr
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
            goal_text = proposal.get('goal') or row.get('text') or tr('开始新的安全研究', 'Start new security research')
            cards.append(build_authorization_card(
                card_id=f'auth:{msg_id}',
                goal_text=goal_text,
                cancel_action_id='dismiss_message',
                metadata={
                    'action': proposal.get('action', 'start'),
                    'text': goal_text,
                    'criteria': tuple(proposal.get('acceptance', ())),
                    'message_id': msg_id,
                    'proposal_turn_id': row.get('dialogue_turn_id'),
                },
            ))
        if authorization_action and not auth_messages:
            msg_id = authorization_action.get('message_id') or 'manual'
            goal_text = authorization_action.get('text') or tr('开始新的安全研究', 'Start new security research')
            cards.append(build_authorization_card(
                card_id=f'auth:{msg_id}',
                goal_text=goal_text,
                cancel_action_id='authorize_cancel',
                metadata=dict(authorization_action),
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
                tag_prefixes = (
                    f'[补充外部条件 · {work_order_id}/{request_id}]',
                    f'[External Prerequisite · {work_order_id}/{request_id}]',
                )
                already_submitted = False
                for msg in messages:
                    if msg.get('role') != 'user' or msg['message_id'] in existing_input_ids:
                        continue
                    if msg.get('queue_action') in ('withdrawn', 'edited'):
                        continue
                    if msg.get('routing_state') == 'dismissed' or msg.get('reply_status') in ('dismissed', 'failed'):
                        continue
                    if str(msg.get('text') or '').startswith(tag_prefixes):
                        li = leader_inputs_by_id.get(msg['message_id'])
                        if li is None or li.get('status') == 'queued':
                            already_submitted = True
                            break
                if already_submitted:
                    continue
                expert_id = req_bundle.get('expert_id') or stored_wo.record.expert_id or tr('专家', 'specialist')
                items = [row for row in (req_bundle.get('requests') or ()) if isinstance(row, dict)]
                req_texts = tuple(str(row.get('required_input')).strip() for row in items if row.get('required_input'))
                reason_texts = tuple(str(row.get('reason')).strip() for row in items if row.get('reason'))
                cards.append(build_external_input_card(
                    card_id=f'ext:{work_order_id}:{request_id}',
                    expert_id=str(expert_id),
                    req_texts=req_texts,
                    reason_texts=reason_texts,
                    metadata={
                        'task_id': task_id,
                        'work_order_id': work_order_id,
                        'request_id': request_id,
                    },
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
                cards.append(build_proposal_card(
                    card_id=f'prop:{msg_id}',
                    action_name=str(action_name),
                    summary_text=str(proposal.get('goal') or row.get('text') or ''),
                    proposal_reason=str(proposal.get('reason') or ''),
                    metadata={
                        'action': action_name,
                        'text': proposal.get('goal', ''),
                        'proposal_reason': proposal.get('reason', ''),
                        'criteria': tuple(proposal.get('acceptance', ())),
                        'message_id': msg_id,
                        'proposal_turn_id': row.get('dialogue_turn_id'),
                    },
                ))
            elif row.get('reply_status') in ('failed', 'needs_clarification') and not row.get('queue_action'):
                is_failed = row.get('reply_status') == 'failed'
                raw_reason = row.get('reply_error') or row.get('reason') or ''
                fallback_reason = (
                    tr('本次回复未能完成', 'Reply interrupted before completion')
                    if is_failed
                    else tr('需要补充更明确的意图', 'Please clarify your intent')
                )
                card = build_reply_issue_card(
                    card_id=f'reply:{msg_id}',
                    is_failed=is_failed,
                    summary=row.get('text', '')[:120],
                    reason=raw_reason or fallback_reason,
                    metadata={'message_id': msg_id, 'reason': raw_reason or fallback_reason},
                )
                cards.append(card)
            elif (
                reply_paused
                and row.get('reply_status') in ('queued', 'answering', 'waiting')
                and not row.get('queue_action')
            ):
                wait_reason = str(row.get('reason') or '').strip()
                cards.append(build_reply_resume_card(
                    card_id=f'resume_reply:{msg_id}',
                    summary=row.get('text', '')[:120],
                    is_waiting=(row.get('reply_status') == 'waiting'),
                    wait_reason=wait_reason,
                    metadata={
                        'message_id': msg_id,
                        'reply_status': row.get('reply_status', ''),
                        'wait_reason': wait_reason,
                    },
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
            raise ValueError(tr('补充信息不能为空。', 'External prerequisite input must not be empty.'))
        conversation, _ = self._conversation(conversation_id)
        task_id = conversation.get('task_id')
        if not task_id:
            raise ValueError(tr('当前会话尚未关联研究任务。', 'This conversation is not linked to a research task yet.'))
        if not task_accepts_advice(self._store, task_id):
            raise ValueError(tr(
                '当前研究任务已停止或结束，无法再补充外部条件。',
                'Current research task has stopped or finished and can no longer accept external prerequisites.',
            ))
        stored_wo = self._store.load_work_order(work_order_id)
        if (
            stored_wo is None
            or stored_wo.record.status != statuses.WAITING
            or stored_wo.record.waiting_for != 'external_input'
        ):
            raise ValueError(tr(
                '该专家已不再等待外部信息，无需重复补充。',
                'This specialist is no longer waiting for external input.',
            ))
        requests = pending_requests(self._store, task_id)
        bundle = requests.get(work_order_id)
        if bundle is None:
            raise ValueError(tr(
                '该专家已不再等待外部信息，无需重复补充。',
                'This specialist is no longer waiting for external input.',
            ))
        expected_req_id = bundle.get('request_id')
        if expected_req_id and request_id and expected_req_id != request_id:
            raise ValueError(tr(
                '该外部条件请求已更新，请刷新卡片后再补充。',
                'This external prerequisite request has changed; refresh the card and retry.',
            ))
        formatted = tr(
            f'[补充外部条件 · {work_order_id}/{request_id}] {text.strip()}',
            f'[External Prerequisite · {work_order_id}/{request_id}] {text.strip()}',
        )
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
