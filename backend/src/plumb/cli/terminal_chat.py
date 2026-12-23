"""Interactive conversation controls over the shared service, with one owned run at a time."""

import io
import time
from pathlib import Path
from threading import Event, RLock, Thread
from uuid import uuid4

from plumb.cli.dialogue_controller import DialogueController
from plumb.cli.delivery_display import publication_text
from plumb.cli.chat_commands import known_command
from plumb.cli.conversation_receipts import action_for_message, pending_authorization, project_dialogue_receipts
from plumb.cli.leader_inputs import project_leader_inputs
from plumb.cli.research_members import member_name, research_handoffs, research_questions
from plumb.cli.terminal_render import (
    Transcript, conversation_reply, extract_zero_day_findings, report_text, status_label, status_text,
)
from plumb.cli.terminal_runner import _save_report
from plumb.cli.terminal_settings import configure
from plumb.cli.usage_display import dialogue_usage_text
from plumb.cli.trace_display import trace_text


HELP = (
    '随时和 Plumb 讨论方案或提出要求；后台正在排查的专家会继续运行。\n'
    '核心命令：/new /resume /goal /inspect /report /config /continue /stop /exit\n'
    '快捷键：Ctrl+T 展开/折叠专家动态 · Ctrl+O/Ctrl+G 详细检视台 · Shift+Tab 操作上方卡片\n'
    '空框按 ↑ 修改排队消息 · Esc 关闭面板或停止本次回复 · Ctrl+C 暂停研究或清理退出 · ? 快捷键提示'
)
_SETTLED = {'paused', 'blocked', 'completed', 'cancelled', 'failed', 'budget_exhausted'}


class ChatController:
    def __init__(self, terminal, *, diagnostics=None):
        self.terminal = terminal
        self.diagnostics = diagnostics
        self.conversation = None
        self.transcript = Transcript()
        self.state, self.agents, self.cursors = {}, [], {}
        self.worker, self.done, self.run_error = None, Event(), None
        self.publication_worker = None
        self.run_task_id, self.run_conversation_id, self.requested_run = None, None, None
        self.dialogue = DialogueController(self)
        self.agent_id = None
        self.expanded = False
        self.details_request = None
        self.exiting = False
        self.interrupted = False
        self._interrupt_until = 0
        self.pending = None
        self.pending_message_id = None
        self.pending_proposal_turn_id = None
        self.authorization_action = None
        self.action_error = None
        self.resume_candidates = []
        self.stream_error = None
        self._last_status, self.state_since = None, None
        self.message_submissions = {}
        self.message_edits = {}
        self.message_ack_count = 0
        self._io_lock = RLock()
        self.poll_version = 0
        self._last_task_version = None
        self._last_task_version_id = None
        self._cached_zero_days = []
        self._pending_external_resumes = set()
        self._conversation_generation = 0
        self.force_detached_exit = False
        self._synced_repo_version = 0
        self._synced_conv_id = None
        self._cards_version = 0
        self._cached_pending_cards = ()
        self._pending_cards_cache_key = None
        self._exit_cleanup_inflight = False
        self._unhydrated_agent_sessions: dict[str, set[str]] = {}

    @property
    def task_id(self):
        return self.conversation['task_id'] if self.conversation else None

    @property
    def working(self):
        return self.worker is not None

    @property
    def ctrl_c_armed(self):
        return time.monotonic() < self._interrupt_until

    def disarm_interrupt(self):
        self._interrupt_until = 0

    @property
    def selected_agent(self):
        return next((agent for agent in self.agents if agent['agent_id'] == self.agent_id), None)

    @property
    def cleanup_unconfirmed(self):
        # Returning from the owned worker does not prove its executor process group was cleaned.
        return not self.working and self.state.get('status') in ('pausing', 'cancelling')

    @property
    def exit_code(self):
        if self.force_detached_exit and (
            self.working
            or self.dialogue.working
            or self.cleanup_unconfirmed
            or self.dialogue.cleanup_unconfirmed
            or (self.task_id and self.state.get('status') not in _SETTLED)
        ):
            return 1
        return 1 if self.cleanup_unconfirmed or self.dialogue.cleanup_unconfirmed else 0

    @property
    def exit_message(self):
        if self.force_detached_exit:
            ops = [
                row.get('operation_id')
                for row in ((self.state.get('cleanup_pending') or {}).get('operations') or ())
                if isinstance(row, dict) and not row.get('cleanup_confirmed') and row.get('operation_id')
            ]
            op_suffix = f'（未确认操作：{", ".join(ops[:5])}）' if ops else ''
            if self.task_id:
                return (
                    f'已按你的指令先行退出本地终端；任务 {self.task_id} 的清理回执尚未确认{op_suffix}，'
                    f'数据库仍如实保留 {self.state.get("status") or "pausing"} 与 cleanup_confirmed=False，'
                    '未伪造任何清理完成状态。稍后可用 /resume 与 /continue 重新核对清理。'
                )
            return '已按你的指令先行退出本地终端；后台对话回复清理尚未确认，原占用记录已如实保留。'
        if self.dialogue.cleanup_unconfirmed:
            return ('本次交互已结束，但本次 Leader 回复的执行清理未确认；原消息和占用记录已保留，'
                    '没有重新发起回答或研究。')
        return (f'本次交互已结束，但任务 {self.task_id} 的执行清理未确认；'
                f'任务仍保持 {self.state.get("status")}，没有释放执行槽或恢复任务。'
                '可能仍有残留进程，请先处理清理失败。')

    @property
    def ready_to_exit(self):
        if not self.exiting:
            return False
        if self.force_detached_exit:
            return True
        if self.working or self.dialogue.working:
            return False
        if self.publication_worker is not None and self.publication_worker.is_alive():
            return False
        return not self.task_id or self.state.get('status') in _SETTLED or self.cleanup_unconfirmed

    def detach_local_exit(self):
        """Honest local detach on repeated Ctrl-C in cleanup gate: never fabricates cleanup_confirmed=True."""
        self.exiting = True
        self.force_detached_exit = True
        self.dialogue.stop_signal.set()
        self.dialogue.stop_requested = True
        if self.task_id and self.state.get('status') == 'running':
            self.state = {**self.state, 'status': 'pausing'}
        service = self.terminal._service()
        store = getattr(service, '_store', None)
        if self.task_id and store is not None and hasattr(store, 'transaction'):
            try:
                from plumb.kernel import statuses
                from plumb.kernel.pause import pause_request
                from plumb.kernel.store import Stored
                from plumb.persistence.environment_state import invalidate
                from plumb.service.environment_changes import should_invalidate_environment_on_control

                try:
                    tx_cm = store.transaction(timeout_s=0.15)
                except TypeError:
                    tx_cm = store.transaction()
                with tx_cm as tx:
                    loaded = tx.load_task(self.task_id)
                    if loaded is not None and loaded.record.status in (statuses.RUNNING, statuses.PAUSING):
                        if getattr(service, '_ids', None) is not None and should_invalidate_environment_on_control(
                            tx, self.task_id, include_uncleaned_ops=True,
                        ):
                            invalidate(
                                tx,
                                service._ids,
                                self.task_id,
                                '本地强制脱离退出；恢复动态研究前需重新检查服务就绪。',
                            )
                        loaded = tx.load_task(self.task_id) or loaded
                        if loaded.record.status == statuses.RUNNING:
                            now = getattr(getattr(service, '_kernel', None), '_clock', None)
                            ts = now.now() if now is not None else time.time()
                            tx.append_decision(service._ids.mint('op'), pause_request(
                                self.task_id, 'keyboard_interrupt', ts,
                            ))
                            tx.save_task(Stored(loaded.record.with_status(statuses.PAUSING), loaded.revision))
                        self.state = {**self.state, 'status': statuses.PAUSING}
            except Exception:
                pass
        self.poll_version += 1

    def synced_repo_version_for(self, conversation_id: str) -> int:
        if self._synced_conv_id == conversation_id and self._synced_repo_version > 0:
            return self._synced_repo_version
        return 0

    def notice(self, text):
        self.transcript.notice(text, time.time())
        self.poll_version += 1

    def try_fast_ui_command(self, stripped: str, *, allow_switch: bool = True) -> bool:
        """Handle pure in-memory UI drawer/form commands without acquiring _io_lock on the asyncio loop."""
        if self.exiting:
            return True
        if stripped == '/report':
            self.disarm_interrupt()
            self.open_report_inspector()
            self.poll_version += 1
            return True
        if stripped == '/inspect':
            self.disarm_interrupt()
            self.open_inspector('')
            self.poll_version += 1
            return True
        if not allow_switch:
            return False
        if stripped == '/goal':
            self.disarm_interrupt()
            self.goal('')
            self.poll_version += 1
            return True
        if stripped == '/config':
            self.disarm_interrupt()
            self.request_configuration()
            self.poll_version += 1
            return True
        return False

    def cancel_authorization(self) -> None:
        self.authorization_action = None
        self._cached_pending_cards = tuple(
            c for c in self._cached_pending_cards if getattr(c, 'kind', None) != 'authorization'
        )
        if self.conversation is not None:
            self._pending_cards_cache_key = self._current_cards_key()

    def submit(self, text):
        with self._io_lock:
            if self.exiting:
                return
            self.disarm_interrupt()
            if known_command(text):
                self.command(text)
                self.poll_version += 1
                self._bump_cards_locked()
                return
            if text.strip():
                self.post(text.strip())
                self.poll_version += 1
                self._bump_cards_locked()

    def post(self, text, criteria=()):
        service = self.terminal._service()
        if self.conversation is None:
            self._open(service.new_conversation())
        if criteria:
            self.apply_action('start', text=text, criteria=criteria)
            return
        key = (self.conversation['conversation_id'], text)
        submission_id = self.message_submissions.setdefault(key, str(uuid4()))
        message = service.post_message(key[0], text, agent_id=None, submission_id=submission_id)
        self.message_ack_count += 1
        del self.message_submissions[key]
        self.transcript.message(message)
        self.dialogue.allow_next_reply()
        self._messages(service)
        self.dialogue.poll(service)

    def apply_action(self, action, *, text='', criteria=(), message_id=None, proposal_turn_id=None):
        settings = self.terminal.settings.as_dict() if self.terminal.settings else None
        result = self.terminal._service().request_conversation_action(
            self.conversation['conversation_id'], action=action, text=text, settings=settings,
            goal_criteria=criteria, message_id=message_id, proposal_turn_id=proposal_turn_id)
        self.conversation = result['conversation']
        self.terminal.task_id = self.task_id
        self._last_task_version = None
        self.action_error = result.get('reason') if result['status'] in ('rejected', 'uncertain') else None
        if result['status'] == 'needs_authorization':
            self.authorization_action = {'action': action, 'text': text, 'criteria': criteria,
                                         'message_id': result.get('message_id', message_id),
                                         'proposal_turn_id': result.get('proposal_turn_id', proposal_turn_id)}
            return
        self.authorization_action = None
        if result.get('reason'):
            self.notice(result['reason'])
        if result.get('run_required') or result.get('resume_dispatch'):
            self.terminal._service().enqueue_conversation_action(result['action_id'])
            self.requested_run = (result['task_id'], result['action_id'])
            self._launch_requested()

    def apply_delta_batch(self, batch):
        """Apply one incremental UiDeltaBatch from PlumbService.subscribe_updates without full polling."""
        with self._io_lock:
            if self.diagnostics is not None:
                for notice in self.diagnostics.take_notices():
                    self.notice(notice)
            if self.conversation is None:
                return
            if batch.cursor.conversation_id != self.conversation.get('conversation_id'):
                return
            generation = self._conversation_generation
            service = self.terminal._service()
            self.transcript.ingest_frames(batch.dialogue_frames)
            self.transcript.ingest_frames(batch.research_frames)
            self.dialogue.cursors = batch.cursor.dialogue_map()
            for sid, seq in batch.cursor.research_map().items():
                if seq > self.cursors.get(sid, 0):
                    self.cursors[sid] = seq
            if batch.conversation_changed:
                self._messages(service)
                if self._conversation_generation != generation:
                    return
            if self.task_id and (batch.task_changed or (self.worker is not None and self.done.is_set())):
                self._poll_research(service, skip_stream=True)
            dialogue_settled = bool(self.dialogue.working and self.dialogue.done.is_set())
            self.dialogue.poll(service, skip_stream=True)
            self._launch_requested()
            self.poll_version += 1
            if batch.conversation_changed or batch.task_changed or dialogue_settled:
                self._bump_cards_locked(service)

    def _current_cards_key(self):
        if self.conversation is None:
            return None
        return (
            self.conversation['conversation_id'],
            self._cards_version,
            repr(self.authorization_action),
            bool(self.dialogue.reply_paused),
        )

    def _bump_cards_locked(self, service=None):
        self._cards_version += 1
        return self._refresh_pending_cards_locked(service)

    def _refresh_pending_cards_locked(self, service=None):
        if self.conversation is None:
            self._cached_pending_cards = ()
            self._pending_cards_cache_key = None
            return ()
        conv_id = self.conversation['conversation_id']
        service = service or self.terminal._service()
        fn = getattr(service, 'pending_interaction_cards', None)
        if not callable(fn):
            self._cached_pending_cards = ()
            self._pending_cards_cache_key = self._current_cards_key()
            return ()
        key = self._current_cards_key()
        if key == self._pending_cards_cache_key:
            return self._cached_pending_cards
        try:
            try:
                cards = tuple(fn(
                    conv_id,
                    authorization_action=self.authorization_action,
                    reply_paused=bool(self.dialogue.reply_paused),
                ))
            except TypeError:
                cards = tuple(fn(conv_id, authorization_action=self.authorization_action))
        except Exception:
            cards = ()
        self._cached_pending_cards = cards
        self._pending_cards_cache_key = key
        return cards

    def pending_cards_stale(self) -> bool:
        if self.conversation is None:
            return False
        return self._current_cards_key() != self._pending_cards_cache_key

    def refresh_pending_cards(self) -> tuple:
        if not self._io_lock.acquire(blocking=False):
            return self._cached_pending_cards
        try:
            return self._refresh_pending_cards_locked()
        finally:
            self._io_lock.release()

    def pending_cards(self, *, allow_io: bool | None = None):
        if self.conversation is None:
            return ()
        key = self._current_cards_key()
        if key == self._pending_cards_cache_key:
            return self._cached_pending_cards
        if allow_io is None:
            try:
                import asyncio

                asyncio.get_running_loop()
                allow_io = False
            except RuntimeError:
                allow_io = True
        if not allow_io:
            return self._cached_pending_cards
        with self._io_lock:
            return self._refresh_pending_cards_locked()

    def resume_pending_reply(self):
        with self._io_lock:
            self.dialogue.allow_next_reply()
            if self.conversation is not None:
                service = self.terminal._service()
                reset_fn = getattr(service, 'reset_provider_quota_circuit', None)
                if callable(reset_fn):
                    reset_fn()
                self.dialogue.poll(service, skip_stream=True)
            self.poll_version += 1
            self._bump_cards_locked()

    def fulfill_external_input(self, work_order_id, request_id, text):
        with self._io_lock:
            if self.conversation is None:
                raise ValueError('当前没有打开的会话。')
            service = self.terminal._service()
            result = service.fulfill_external_input(
                self.conversation['conversation_id'], work_order_id, request_id, text,
            )
            msg_id = (result.get('message') or {}).get('message_id') if isinstance(result, dict) else None
            if msg_id:
                self._pending_external_resumes.add(msg_id)
            self._messages(service)
            self.dialogue.allow_next_reply()
            self.dialogue.poll(service)
            if (
                msg_id
                and not self.dialogue.working
                and not (self.conversation or {}).get('pending_reply')
                and not (self.conversation or {}).get('active_turn_id')
            ):
                self._pending_external_resumes.discard(msg_id)
                self._resume_blocked_after_external_input(service)
            self.poll_version += 1
            self._bump_cards_locked(service)
            return result

    def _resume_blocked_after_external_input(self, service):
        if not self.task_id or self.working or self.exiting:
            return
        try:
            current_status = (service.status(self.task_id) or {}).get('status')
        except Exception:
            current_status = (self.state or {}).get('status')
        if current_status == 'blocked':
            try:
                self.continue_run()
            except Exception as error:
                self.notice('外部条件已保存，尝试自动恢复执行时未成功：' + str(error))

    def save_configuration_roots(self, text, *, action_metadata=None):
        with self._io_lock:
            output = io.StringIO()
            self.terminal.settings = configure(
                self.terminal.profile, ask=lambda _: text, out=output, current=self.terminal.settings,
            )
            roots_str = '、'.join(self.terminal.settings.read_roots) or '（无本地目录，仅远端实验环境）'
            self.notice(f'已保存授权读取目录：{roots_str}')
            meta = action_metadata or self.authorization_action or {}
            prompt = meta.get('text', '')
            criteria = tuple(meta.get('criteria', ()))
            if prompt or meta.get('action'):
                self.apply_action(
                    meta.get('action', 'start'),
                    text=prompt,
                    criteria=criteria,
                    message_id=meta.get('message_id'),
                    proposal_turn_id=meta.get('proposal_turn_id'),
                )
            self.poll_version += 1
            self._bump_cards_locked()

    def dismiss_pending_message(self, message_id):
        with self._io_lock:
            self.dialogue.dismiss(message_id)
            if self.authorization_action and self.authorization_action.get('message_id') == message_id:
                self.authorization_action = None
            self.poll_version += 1
            self._bump_cards_locked()

    def retry_pending_message(self, message_id):
        with self._io_lock:
            self.dialogue.retry(message_id)
            self.poll_version += 1
            self._bump_cards_locked()

    def _launch_requested(self):
        if self.requested_run and not self.working and not self.exiting:
            task_id, action_id = self.requested_run
            self.requested_run = None
            self._launch(task_id, action_id=action_id)

    def _launch(self, task_id=None, *, action_id=None):
        self.done = Event()
        self.run_error = None
        self.interrupted = False
        self.disarm_interrupt()
        self.run_task_id = task_id or self.task_id
        self.run_conversation_id = self.conversation['conversation_id']
        self.worker = Thread(target=self._run, args=(self.run_task_id, action_id),
                             name=f'plumb-chat-{self.run_task_id}', daemon=True)
        self.worker.start()

    def _run(self, task_id, action_id=None):
        try:
            if action_id:
                result = self.terminal._service().run_conversation_action(action_id)
                self.run_error = result.get('error')
            else:
                self.terminal._service().run(task_id)
        except Exception as error:
            self.run_error = str(error)
        finally:
            self.done.set()

    def try_poll(self) -> bool:
        if not self._io_lock.acquire(blocking=False):
            return False
        try:
            self.poll()
            return True
        finally:
            self._io_lock.release()

    def poll(self):
        with self._io_lock:
            if self.diagnostics is not None:
                for notice in self.diagnostics.take_notices():
                    self.notice(notice)
            if self.conversation is None:
                return
            generation = self._conversation_generation
            service = self.terminal._service()
            self._messages(service)
            if self._conversation_generation != generation:
                return
            if self.task_id:
                self._poll_research(service)
            self.dialogue.poll(service)
            self._launch_requested()
            self.poll_version += 1
            self._bump_cards_locked(service)

    def _task_version(self, service):
        repo = getattr(getattr(service, '_store', None), '_repo', None)
        version_fn = getattr(repo, 'task_version', None)
        if not callable(version_fn):
            return None
        try:
            return version_fn(self.task_id)
        except TypeError:
            try:
                return version_fn()
            except Exception:
                return None
        except Exception:
            return None

    def _refresh_zero_days(self, service, state):
        if not isinstance(state, dict) or not state.get('task_id'):
            self._cached_zero_days = []
            return
        if any(key in state for key in ('zero_day_outputs', 'zero_day_output', 'zero_day_exported',
                                        'zero_day_events', 'events')):
            self._cached_zero_days = []
            return
        store = getattr(service, '_store', None)
        if store is None or not hasattr(store, 'list_events'):
            self._cached_zero_days = []
            return
        try:
            try:
                events = store.list_events(
                    state['task_id'], kinds=('zero_day_exported', 'zero_day_retracted'),
                )
            except TypeError:
                events = store.list_events(state['task_id'])
        except Exception:
            return
        self._cached_zero_days = extract_zero_day_findings({'events': events})

    def _poll_research(self, service, *, skip_stream=False):
        worker_finished = False
        if self.worker is not None and self.done.is_set():
            self.worker.join()
            self.worker = None
            self._finished(service)
            worker_finished = True
        current_version = self._task_version(service)
        unchanged = (
            not worker_finished
            and current_version is not None
            and self.state.get('task_id') == self.task_id
            and self._last_task_version_id == self.task_id
            and current_version == self._last_task_version
        )
        if not unchanged:
            state = service.status(self.task_id)
            if hasattr(service, 'progress'):
                state['progress'] = service.progress(self.task_id)
            agents = service.agents(self.task_id)
            state['research_members'] = agents
            state['research_handoffs'] = research_handoffs(agents, state)
            self.agents = agents
            self.state = state
            self._note_status_change()
            self._refresh_zero_days(service, state)
            project_leader_inputs(self.transcript, state.get('leader_inputs', ()), time.time())
            if current_version is not None:
                self._last_task_version = current_version
                self._last_task_version_id = self.task_id
            elif isinstance(state, dict) and 'task_version' in state:
                self._last_task_version = state['task_version']
                self._last_task_version_id = self.task_id
        if not skip_stream:
            self._stream(service)
        if worker_finished:
            self._messages(service)

    def _member_state(self):
        self.state['research_members'] = self.agents
        self.state['research_handoffs'] = research_handoffs(self.agents, self.state)

    def _note_status_change(self):
        """Timestamp each observed status so the working row can show elapsed time."""
        status = self.state.get('status')
        if status != self._last_status:
            self._last_status, self.state_since = status, time.monotonic()

    def _stream(self, service):
        try:
            result = service.stream(self.task_id, cursors=self.cursors or None)
        except Exception as error:
            if str(error) != self.stream_error:
                self.notice(f'实时消息暂不可用：{error}。研究状态仍可查看。')
                self.stream_error = str(error)
            return
        self.stream_error = None
        self.transcript.ingest_frames(result['events'])
        self.cursors = result['cursors']

    def _messages(self, service):
        self.conversation = service.open_conversation(self.conversation['conversation_id'])
        for message in self.conversation['messages']:
            self.transcript.message(message)
        project_dialogue_receipts(self.transcript, self.conversation['messages'])
        self.authorization_action = pending_authorization(self.conversation['messages'], self.authorization_action)
        project_leader_inputs(self.transcript, self.state.get('leader_inputs', ()), time.time())

    def _finished(self, service):
        report = service.report(self.run_task_id)
        summary = conversation_reply(report)
        if self.run_error:
            summary += '\n\n执行失败：' + self.run_error
        if report['status'] in ('pausing', 'cancelling'):
            summary += ('\n\n输入 /continue 可重新核对远端执行清理回执，确认后继续推进剩余闭环；'
                        '已用 /stop 终止的任务需要 /new。')
        try:
            path = _save_report(report, self.run_task_id, Path(self.terminal.args.workspace) / 'terminal-reports')
            summary += f'\n\n[任务运行快照 JSON]({path})'
        except OSError as error:
            summary += f'\n\n运行快照保存失败：{error}'
        reply = service.record_reply(self.run_conversation_id, summary, kind='summary', task_id=self.run_task_id)
        self.transcript.message(reply)

    def _open(self, view, *, historical_resume: bool = False):
        with self._io_lock:
            self._conversation_generation += 1
            self.conversation = view
            self.terminal.task_id = view['task_id']
            self.transcript, self.cursors = Transcript(), {}
            self._unhydrated_agent_sessions = {}
            self._cached_pending_cards = ()
            self._pending_cards_cache_key = None
            self.state, self.agents, self.agent_id = {}, [], None
            self._last_task_version, self._last_task_version_id = None, None
            self._cached_zero_days = []
            self._pending_external_resumes.clear()
            self.details_request = None
            self._last_status, self.state_since = None, None
            self.resume_candidates = []
            self.pending = None
            self.pending_message_id, self.pending_proposal_turn_id = None, None
            self.authorization_action = None
            self.disarm_interrupt()
            self.action_error = None
            pause_pending = bool(historical_resume and view.get('pending_reply'))
            self.dialogue.reset(pause_pending=pause_pending)
            service = self.terminal._service()
            if historical_resume and hasattr(service, 'fast_forward_dialogue_cursors'):
                active_turn_id = view.get('active_turn_id')
                exclude_turns = (active_turn_id,) if active_turn_id else ()
                try:
                    self.dialogue.cursors = service.fast_forward_dialogue_cursors(
                        view['conversation_id'], exclude_turn_ids=exclude_turns,
                    )
                except Exception:
                    self.dialogue.cursors = {}
            for message in view['messages']:
                self.transcript.message(message)
            project_dialogue_receipts(self.transcript, view['messages'])
            self.authorization_action = pending_authorization(view['messages'], self.authorization_action)
            if self.task_id:
                self._prepare_historical_stream_cursors(service, self.task_id, historical_resume=historical_resume)
                hint = f'已打开历史会话（任务 {self.task_id}），可直接提问或用 /continue 继续研究。'
                if pause_pending:
                    hint += '（检测到上次未完成回复的消息，已只读暂停自动回复；可按 Shift+Tab 在上方卡片继续回复。）'
                self.notice(hint)
            elif pause_pending:
                self.notice('已只读打开历史会话；上次未完成回复的消息可在上方卡片选择继续生成。')
            if self.diagnostics is not None:
                for notice in self.diagnostics.take_notices():
                    self.notice(notice)
            if self.task_id:
                self._poll_research(service)
            self.dialogue.poll(service)
            self._launch_requested()
            repo = getattr(getattr(service, '_store', None), '_repo', None)
            ver_fn = getattr(repo, 'task_version', None)
            if callable(ver_fn):
                try:
                    self._synced_repo_version = int(ver_fn(None))
                    self._synced_conv_id = view['conversation_id']
                except Exception:
                    self._synced_repo_version = 0
                    self._synced_conv_id = None
            else:
                self._synced_repo_version = 0
                self._synced_conv_id = None
            self.poll_version += 1
            self._bump_cards_locked(service)

    def _prepare_historical_stream_cursors(self, service, task_id: str, *, historical_resume: bool) -> None:
        if not historical_resume or not hasattr(service, 'fast_forward_stream_cursors'):
            return
        store = getattr(service, '_store', None)
        repo = getattr(store, '_repo', None)
        if repo is None or not hasattr(repo, 'list_collection'):
            return
        try:
            session_rows = repo.list_collection('sessions', task_id=task_id)
        except Exception:
            return
        keep_live_or_lead: set[str] = set()
        unhydrated: dict[str, set[str]] = {}
        for _sid, body, _rev in session_rows:
            if not isinstance(body, dict):
                continue
            sid = body.get('session_id')
            if not sid:
                continue
            if body.get('status') == 'running' or body.get('role') == 'lead':
                keep_live_or_lead.add(sid)
            else:
                aid = body.get('agent_id')
                if aid:
                    unhydrated.setdefault(aid, set()).add(sid)
        try:
            self.cursors = service.fast_forward_stream_cursors(
                task_id, exclude_session_ids=keep_live_or_lead,
            )
            self._unhydrated_agent_sessions = unhydrated
        except Exception:
            self.cursors = {}
            self._unhydrated_agent_sessions = {}

    def has_unhydrated_streams(self, agent_id: str | None = None) -> bool:
        if not self._unhydrated_agent_sessions:
            return False
        if agent_id is None:
            return any(bool(sids) for sids in self._unhydrated_agent_sessions.values())
        return bool(self._unhydrated_agent_sessions.get(agent_id))

    def hydrate_agent_streams(
        self,
        agent_id: str | None = None,
        *,
        expected_task_id: str | None = None,
    ) -> bool:
        """Lazily load settled expert session streams when inspected in Ctrl+O Drawer."""
        with self._io_lock:
            if not self.task_id or not self._unhydrated_agent_sessions:
                return False
            if expected_task_id is not None and self.task_id != expected_task_id:
                return False
            if agent_id is None:
                target_sids = {
                    sid for sids in self._unhydrated_agent_sessions.values() for sid in sids
                }
            else:
                target_sids = set(self._unhydrated_agent_sessions.get(agent_id, ()))
            if not target_sids:
                return False
            current_task_id = self.task_id
            generation = self._conversation_generation
            service = self.terminal._service()
            try:
                result = service.stream(current_task_id, cursors=None, only_session_ids=target_sids)
            except TypeError:
                try:
                    result = service.stream(current_task_id, cursors=None)
                except Exception:
                    return False
            except Exception:
                return False
            if self._conversation_generation != generation or self.task_id != current_task_id:
                return False
            self.transcript.ingest_frames(result.get('events') or ())
            for sid, seq in (result.get('cursors') or {}).items():
                if seq > self.cursors.get(sid, 0):
                    self.cursors[sid] = seq
            if agent_id is None:
                for aid in list(self._unhydrated_agent_sessions):
                    rem = self._unhydrated_agent_sessions[aid] - target_sids
                    if rem:
                        self._unhydrated_agent_sessions[aid] = rem
                    else:
                        self._unhydrated_agent_sessions.pop(aid, None)
            else:
                rem = self._unhydrated_agent_sessions.get(agent_id, set()) - target_sids
                if rem:
                    self._unhydrated_agent_sessions[agent_id] = rem
                else:
                    self._unhydrated_agent_sessions.pop(agent_id, None)
            self.poll_version += 1
            return True

    def _idle_for_switch(self):
        if self.dialogue.working:
            raise ValueError('Leader 正在回复；请等待回复结束后切换会话。')
        if self.working:
            raise ValueError('请先 Ctrl-C 暂停当前研究，等待清理完成后再切换会话。')
        if self.state.get('status') in ('pausing', 'cancelling'):
            raise ValueError(
                '当前任务存在未确认的远端清理回执；请输入 /continue 重新核对清理，'
                '或按 Ctrl-C 后确认退出。'
            )

    def new(self, title=''):
        with self._io_lock:
            self._idle_for_switch()
            self._open(self.terminal._service().new_conversation(title=title), historical_resume=False)

    def resume(self, identifier=''):
        with self._io_lock:
            self._idle_for_switch()
            service = self.terminal._service()
            if not identifier:
                self.resume_candidates = service.list_conversations()
                if not self.resume_candidates:
                    self.notice('还没有历史会话。')
                    return
                self.details_request = 'resume'
                return
            self.resume_candidates = []
            self._open(service.open_conversation(identifier), historical_resume=True)

    def interrupt(self, *, source='keyboard_interrupt'):
        if self.exiting:
            return
        if self.ctrl_c_armed:
            self.exit(source=source)
            return
        self._interrupt_until = time.monotonic() + 2
        self.notice('2 秒内再次按 Ctrl-C 退出；退出前会等待执行清理确认。')
        self.pause(source=source)

    def stop_reply(self):
        with self._io_lock:
            stopped = self.dialogue.stop(self.terminal._service())
            self.notice(self.dialogue.reply_state_text + '；未请求暂停或终止研究，未处理输入仍需评估。'
                        if stopped else '当前没有本终端持有的回复；待处理消息保留，研究状态未改变。')

    def queued_messages(self):
        from plumb.persistence.dialogue_state import queued_input

        return [row for row in (self.conversation or {}).get('messages', ()) if queued_input(row)]

    def show_queue(self):
        rows = self.queued_messages()
        self.notice('\n'.join(f'{row["message_id"]} · 等待认领 · {row["text"]}' for row in rows)
                    or '没有尚未认领的消息。')
        self.details_request = 'queue'

    def edit_command(self, argument):
        values = argument.split(maxsplit=1)
        if not values:
            raise ValueError('空框按 ↑ 可直接修改排队消息。')
        if len(values) == 1:
            if not any(row['message_id'] == values[0] for row in self.queued_messages()):
                raise ValueError('消息已被认领或处理；请发送新的补充。')
            self.details_request = 'edit:' + values[0]
            self.notice('正在编辑尚未认领的消息，回车保存或按 Esc 取消。')
            return
        self.edit_queued(values[0], values[1])

    def edit_queued(self, message_id, text):
        with self._io_lock:
            if not self.conversation:
                raise ValueError('当前没有对话消息。')
            identifier = self.conversation['conversation_id']
            key = identifier, message_id, text
            submission = self.message_edits.setdefault(key, str(uuid4()))
            service = self.terminal._service()
            result = service.edit_queued_message(identifier, message_id, text, submission_id=submission)
            del self.message_edits[key]
            self.message_ack_count += 1
            self.transcript.message(result)
            self.dialogue.allow_next_reply()
            self._messages(service)
            self.notice('编辑已保存为新消息；原文保留，等待 Lead 认领后评估。')
            self._bump_cards_locked(service)
            return result

    def withdraw_queued(self, message_id):
        with self._io_lock:
            if not self.conversation or not message_id:
                raise ValueError('空框按 ↑ 选中排队消息后按 Ctrl+K 可撤回。')
            service = self.terminal._service()
            result = service.withdraw_queued_message(self.conversation['conversation_id'], message_id)
            self._messages(service)
            self.notice('已撤回尚未认领的消息；原文保留，已生效的历史安排未改变。')
            self._bump_cards_locked(service)
            return result

    def pause(self, *, source='command_pause', error_type=None):
        with self._io_lock:
            self.interrupted = True
            if not self.task_id:
                self.notice('当前没有正在执行的研究。')
                return
            self._last_task_version = None
            self.state = self.terminal._service().pause(self.task_id, source=source, error_type=error_type)
            reason = (self.state.get('pause') or {}).get('reason', '')
            if self.state['status'] == 'pausing':
                self.notice('已请求暂停；等待执行退出和清理确认后，可以继续当前研究。' + reason)
            elif self.state['status'] == 'paused':
                self.notice('研究已暂停；输入 /continue 可以继续。' + reason)
            else:
                self.notice('当前没有正在执行的研究。')
            self._bump_cards_locked()

    def stop(self):
        with self._io_lock:
            if not self.task_id:
                raise ValueError('当前会话尚未创建研究任务。')
            self.interrupted = True
            self._last_task_version = None
            self.state = self.terminal._service().stop(self.task_id)
            self.notice('已请求终止任务。此任务的授权将停止，后续研究请创建新任务。')
            self._bump_cards_locked()

    def continue_run(self):
        with self._io_lock:
            if not self.task_id:
                raise ValueError('当前会话尚未创建研究任务。')
            self._last_task_version = None
            if self.working:
                self.state = self.terminal._service().status(self.task_id)
                if (self.state.get('planning') or {}).get('state') != 'blocked':
                    raise ValueError('当前研究仍在执行；补充消息会进入当前会话。')
                self.state = self.terminal._service().continue_conversation(self.conversation['conversation_id'])
                self.notice('已请求重新规划；现有专家继续执行，仍由当前协调器处理。')
                self._bump_cards_locked()
                return
            self.state = self.terminal._service().continue_conversation(self.conversation['conversation_id'])
            self._launch()
            self._bump_cards_locked()

    def exit(self, *, source='command_exit', error_type=None):
        self._exit_cleanup_inflight = True
        try:
            with self._io_lock:
                if self.exiting:
                    return
                self.exiting = True
                self.poll_version += 1
                self.dialogue.cancel_owned(self.terminal._service())
                if self.state.get('status') in ('pausing', 'cancelling'):
                    self._bump_cards_locked()
                    return
                if self.task_id and (self.working or self.state.get('status') not in _SETTLED):
                    self.pause(source=source, error_type=error_type)
                self._bump_cards_locked()
        finally:
            self._exit_cleanup_inflight = False

    def select_agent(self, identifier):
        if identifier in ('', 'main', 'leader', 'Leader', '主对话'):
            self.agent_id = None
            self.details_request = None
            return
        selected = self._find_agent(identifier)
        if selected['role'] == 'lead':
            self.select_agent('main')
            return
        self.agent_id = selected['agent_id']
        self.details_request = 'timeline'

    def _find_agent(self, identifier):
        clean = identifier.strip().lstrip('@')
        selected = [
            agent for agent in self.agents
            if clean in (
                agent.get('agent_id'),
                agent.get('expert_id'),
                agent.get('label'),
                member_name(agent, self.agents),
            )
        ]
        if len(selected) != 1:
            raise ValueError('请按 Ctrl+O 在检视台或使用 /inspect <专家ID> 唯一选择专家。')
        return selected[0]

    def agent_list(self):
        self.details_request = 'members'

    def read_artifact(self, reference):
        if self.selected_agent is None:
            raise ValueError('请先选择产物所属专家。')
        return self.terminal._service().agent_artifact(self.task_id, self.agent_id, reference)

    def read_evidence(self, reference):
        if self.selected_agent is None:
            raise ValueError('请先选择证据所属专家。')
        return self.terminal._service().agent_evidence(self.task_id, self.agent_id, reference)

    def command(self, text):
        words = text.split(maxsplit=1)
        command, argument = words[0], words[1].strip() if len(words) > 1 else ''
        handlers = {
            '/new': lambda: self.new(argument),
            '/resume': lambda: self.resume(argument),
            '/goal': lambda: self.goal(argument),
            '/inspect': lambda: self.open_inspector(argument),
            '/report': self.open_report_inspector,
            '/config': self.request_configuration,
            '/continue': self.continue_run,
            '/stop': self.stop,
            '/exit': self.exit,
        }
        if command not in handlers:
            raise ValueError('未知命令；输入 / 查看可用命令，或空框按 ? 查看快捷键。')
        handlers[command]()

    def open_inspector(self, target=''):
        if target:
            self.select_agent(target)
        else:
            self.details_request = 'inspect:experts'

    def open_report_inspector(self):
        self.details_request = 'inspect:report'

    def goal(self, prompt):
        if not prompt:
            self.details_request = 'goal'
            return
        self.post(prompt, (prompt,))

    def request_configuration(self):
        self._idle_for_switch()
        self.details_request = 'config'

    def retry_publication(self):
        if not self.task_id:
            raise ValueError('当前会话尚未创建研究任务。')
        if self.publication_worker is not None and self.publication_worker.is_alive():
            raise ValueError('正在检查严格成果发布，请等待本次结果。')
        service = self.terminal._service()
        self.publication_worker = Thread(
            target=self._retry_publication, args=(service, self.task_id, self.transcript),
            name=f'plumb-publication-{self.task_id}', daemon=True)
        self.notice('正在重新检查严格成果发布条件，不影响当前研究状态。')
        self.publication_worker.start()

    def _retry_publication(self, service, task_id, transcript):
        try:
            result = service.retry_publication(task_id)
            text = publication_text(result['publication'])
        except Exception as error:
            text = '严格成果发布重试失败：' + str(error)
        # Publish into the originating conversation even if the user switched views.
        with self._io_lock:
            transcript.notice(f'任务 {task_id}\n{text}', time.time())
            self.poll_version += 1

    def report(self):
        if self.conversation is None:
            self.notice('当前没有打开的会话，可用 /new 新建或 /resume 打开历史。')
            return
        service = self.terminal._service()
        view = service.conversation_usage(self.conversation['conversation_id'])
        sections = [dialogue_usage_text(view['usage'])]
        if task_id := view['current_task_id']:
            sections.append('当前研究任务报告\n' + report_text(service.report(task_id)))
        self.notice('\n\n'.join(sections))

    def trace(self, identifier=''):
        task_id = identifier or self.task_id
        if not task_id:
            self.notice('当前会话尚未关联研究任务。')
            return
        self.notice(trace_text(self.terminal._service().trace(task_id)))
