"""Interactive conversation controls over the shared service, with one owned run at a time."""

import io
import shlex
import time
from pathlib import Path
from threading import Event, RLock, Thread
from uuid import uuid4

from plumb.cli.dialogue_controller import DialogueController
from plumb.cli.delivery_display import publication_text
from plumb.cli.chat_commands import (
    SlashInputError,
    parse_operator_input,
    resolve_slash_command,
    suggest_slash_command,
)
from plumb.cli.i18n import current_lang, normalize_lang, set_lang, tr
from plumb.cli.onboarding_wizard import (
    ONBOARD_PROBE_TIMEOUT_SECONDS,
    apply_docker_lab_config,
    apply_ssh_lab_config,
    atomic_update_plumb_json as _atomic_update_plumb_json,
    finalize_onboard_scope_notice,
    is_local_or_private_host as _is_local_or_private_host,
    load_configured_endpoint,
    load_onboard_prefill,
    normalize_ssh_uri as _normalize_ssh_uri,
    parse_and_save_onboard_model,
    parse_docker_lab_uri,
    parse_ssh_lab_uri,
    probe_model_streaming,
    workspace_model_readiness,
)
from plumb.cli.conversation_receipts import pending_authorization, project_dialogue_receipts
from plumb.cli.leader_inputs import project_leader_inputs
from plumb.cli.research_members import member_name, research_handoffs
from plumb.cli.terminal_render import (
    Transcript, conversation_reply, extract_zero_day_findings, report_text, status_text,
)
from plumb.cli.terminal_runner import _save_report
from plumb.cli.terminal_settings import configure
from plumb.cli.usage_display import dialogue_usage_text
from plumb.cli.trace_display import trace_text
from plumb.contracts.callable_compat import supports_kwarg, supports_positional_arg
from plumb.kernel.store import list_task_events


def help_text() -> str:
    return tr(
        '随时和 Plumb 讨论方案或提出要求；后台正在排查的专家会继续运行。\n'
        '核心命令：/new /resume /goal /inspect /report /config /continue /onboard /lang /stop /exit\n'
        '快捷键：Ctrl+T 展开/折叠专家动态 · Ctrl+O 详细检视台 · Ctrl+G 外部编辑器 · Shift+Tab 操作上方卡片\n'
        '空框按 ↑ 修改排队消息 · Esc 关闭面板或停止本次回复 · Ctrl+C 暂停研究或清理退出 · ? 快捷键提示',
        'Chat with Plumb anytime while background specialists continue running.\n'
        'Commands: /new /resume /goal /inspect /report /config /continue /onboard /lang /stop /exit\n'
        'Shortcuts: Ctrl+T specialist HUD · Ctrl+O Inspector Drawer · Ctrl+G external $EDITOR · Shift+Tab top CardDeck\n'
        'Empty ↑ edit queued msg · Esc close overlay / stop reply · Ctrl+C pause or safe cleanup exit · ? shortcut help',
    )


def __getattr__(name: str):
    if name == 'HELP':
        return help_text()
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')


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
        self.state_version = 0
        self._last_conv_sig = None
        self._last_onboard_endpoint: dict | None = None
        self._last_task_version = None
        self._last_task_version_id = None
        self._cached_zero_days = []
        self._pending_external_resumes = set()
        self._conversation_generation = 0
        self.force_detached_exit = False
        self.detach_persist_confirmed = False
        self.detach_persisted_status: str | None = None
        self.detach_persist_error: str | None = None
        self._synced_repo_version = 0
        self._synced_conv_id = None
        self._cards_version = 0
        self._cached_pending_cards = ()
        self._pending_cards_cache_key = None
        self._exit_cleanup_inflight = False
        self._unhydrated_agent_sessions: dict[str, set[str]] = {}
        self._needs_onboarding_cached: bool = False
        self._onboard_prefill_cached: str = ''
        raw_ws = getattr(getattr(self.terminal, 'args', None), 'workspace', None)
        self._cached_workspace_str: str = str(raw_ws) if raw_ws else str(Path.cwd())
        self._refresh_onboarding_cache()

    def _refresh_onboarding_cache(self) -> bool:
        """Compute strict model readiness & prefill outside the 60fps asyncio render loop."""
        args = getattr(self.terminal, 'args', None)
        ws = getattr(args, 'workspace', None)
        if not ws:
            self._needs_onboarding_cached = False
            self._onboard_prefill_cached = load_onboard_prefill(None, self._last_onboard_endpoint)
            return False
        self._cached_workspace_str = str(ws)
        try:
            ready, _reason = workspace_model_readiness(ws)
            self._needs_onboarding_cached = not ready
        except OSError:
            self._needs_onboarding_cached = False
        try:
            self._onboard_prefill_cached = load_onboard_prefill(ws, self._last_onboard_endpoint)
        except OSError:
            pass
        return self._needs_onboarding_cached

    def prepare_onboard_open(self) -> str:
        """Refresh onboarding prefill from plumb.json on a worker thread, then request onboard form."""
        self.disarm_interrupt()
        self._last_onboard_endpoint = None
        self._refresh_onboarding_cache()
        self.details_request = 'onboard'
        self.poll_version += 1
        return self._onboard_prefill_cached

    def onboard_prefill_value(self, *, allow_io: bool | None = None) -> str:
        if self._last_onboard_endpoint is not None:
            return load_onboard_prefill(None, self._last_onboard_endpoint)
        if allow_io is None:
            try:
                import asyncio

                asyncio.get_running_loop()
                allow_io = False
            except RuntimeError:
                allow_io = True
        if not allow_io:
            return self._onboard_prefill_cached
        ws = getattr(getattr(self.terminal, 'args', None), 'workspace', None)
        self._onboard_prefill_cached = load_onboard_prefill(ws, self._last_onboard_endpoint)
        return self._onboard_prefill_cached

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

    def _is_own_unconfirmed_op(self, row) -> bool:
        if not isinstance(row, dict) or row.get('cleanup_confirmed') is True:
            return False
        if self.task_id and row.get('task_id') not in (None, self.task_id):
            return False
        return True

    def _own_unconfirmed_cleanup_ops(self) -> list[str]:
        if not isinstance(self.state, dict):
            return []
        pending = self.state.get('cleanup_pending')
        if not isinstance(pending, dict):
            return []
        ops = pending.get('operations') or ()
        if pending.get('dependency_only'):
            return [
                str(row.get('operation_id'))
                for row in ops
                if isinstance(row, dict)
                and self.task_id
                and row.get('task_id') == self.task_id
                and row.get('cleanup_confirmed') is not True
                and row.get('operation_id')
            ]
        return [
            str(row.get('operation_id'))
            for row in ops
            if self._is_own_unconfirmed_op(row) and row.get('operation_id')
        ]

    def _has_own_unconfirmed_cleanup(self) -> bool:
        if not isinstance(self.state, dict):
            return False
        pending = self.state.get('cleanup_pending')
        if isinstance(pending, dict):
            ops = pending.get('operations') or ()
            if self.task_id and any(
                isinstance(row, dict)
                and row.get('task_id') == self.task_id
                and row.get('cleanup_confirmed') is not True
                for row in ops
            ):
                return True
            if not pending.get('dependency_only'):
                if any(self._is_own_unconfirmed_op(row) for row in ops):
                    return True
                if pending.get('session_ids') or pending.get('blocked'):
                    return True
        settlement = self.state.get('settlement')
        if isinstance(settlement, dict):
            cl = settlement.get('cleanup')
            if isinstance(cl, dict) and (
                cl.get('status') == 'unconfirmed' or cl.get('cleanup_confirmed') is False
            ):
                return True
        return False

    @property
    def cleanup_unconfirmed(self):
        # Returning from the owned worker does not prove its executor process group was cleaned,
        # nor does reaching a settled status clear own unconfirmed cleanup ledger records.
        if self.working:
            return False
        status = self.state.get('status') if isinstance(self.state, dict) else None
        return status in ('pausing', 'cancelling') or self._has_own_unconfirmed_cleanup()

    @property
    def exit_code(self):
        if self.force_detached_exit and (
            self.working
            or self.dialogue.working
            or self.cleanup_unconfirmed
            or self.dialogue.cleanup_unconfirmed
            or (self.task_id and (not self.detach_persist_confirmed or self.state.get('status') not in _SETTLED))
        ):
            return 1
        return 1 if self.cleanup_unconfirmed or self.dialogue.cleanup_unconfirmed else 0

    @property
    def exit_message(self):
        ops = self._own_unconfirmed_cleanup_ops()
        op_suffix = f'（未确认操作：{", ".join(ops[:5])}）' if ops else ''
        op_suffix_en = f' (unconfirmed ops: {", ".join(ops[:5])})' if ops else ''
        if self.force_detached_exit:
            if self.task_id:
                ws_arg = getattr(getattr(self.terminal, 'args', None), 'workspace', '.plumb')
                prod_arg = getattr(getattr(self.terminal, 'args', None), 'product', 'default')
                base_cli = f'./plumb --workspace {shlex.quote(str(ws_arg))} --product {shlex.quote(str(prod_arg))}'
                cli_takeover = f'{base_cli} takeover {self.task_id}'
                cli_continue = f'{base_cli} continue {self.task_id}'
                status_val = self.state.get('status') or 'running'
                if not self.detach_persist_confirmed:
                    return tr(
                        f'已按你的指令先行退出本地终端；但暂停请求未能写入持久账本（写锁忙或超时，'
                        f'本地观测状态仍为 {status_val}{op_suffix}，cleanup_confirmed=False，未伪造已暂停或已清理状态）。\n'
                        f'稍后核对任务状态与清理回执：{cli_takeover}（或接管恢复执行：{cli_takeover} --resume / {cli_continue}；也可进入终端执行 /resume 与 /continue）',
                        f'Detached local terminal as requested; however, the pause request was NOT confirmed in the durable ledger '
                        f'(write lock busy/timed out; observed status remains {status_val}{op_suffix_en}; cleanup_confirmed=False, '
                        f'neither paused nor cleaned state was fabricated).\n'
                        f'Reconcile status & cleanup later: {cli_takeover} (or resume: {cli_takeover} --resume / {cli_continue})',
                    )
                persisted = self.detach_persisted_status or status_val
                return tr(
                    f'已按你的指令先行退出本地终端；任务 {self.task_id} 的远端清理回执尚未确认{op_suffix}，'
                    f'账本已如实保留在 {persisted}（cleanup_confirmed=False，未伪造已清理状态）。\n'
                    f'稍后核对清理回执：{cli_takeover}（或接管恢复执行：{cli_takeover} --resume / {cli_continue}；也可进入终端执行 /resume 与 /continue）',
                    f'Detached local terminal as requested; remote cleanup receipt for {self.task_id} is still unconfirmed{op_suffix_en}, '
                    f'and ledger stays in {persisted} (cleanup_confirmed=False, never fabricated).\n'
                    f'Reconcile cleanup later: {cli_takeover} (or resume: {cli_takeover} --resume / {cli_continue})',
                )
            return tr(
                '已按你的指令先行退出本地终端；后台对话回复清理尚未确认（cleanup_confirmed=False），原占用记录已如实保留。',
                'Detached local terminal; background reply cleanup is unconfirmed (cleanup_confirmed=False) and lease records are preserved.',
            )
        if self.dialogue.cleanup_unconfirmed:
            return tr(
                '本次交互已结束，但本次 Leader 回复的执行清理未确认；原消息和占用记录已保留，'
                '没有重新发起回答或研究。',
                'Session ended, but execution cleanup for the Leader reply is unconfirmed; original message and lease records are preserved without restarting.',
            )
        return tr(
            f'本次交互已结束，但任务 {self.task_id} 的执行清理未确认{op_suffix}；'
            f'任务仍保持 {self.state.get("status")}，没有释放执行槽或恢复任务。'
            '可能仍有残留进程，请先处理清理失败。',
            f'Session ended, but execution cleanup for task {self.task_id} is unconfirmed{op_suffix_en}; '
            f'task stays in {self.state.get("status")} without releasing execution slots or resuming. '
            'Residual processes may still exist; reconcile cleanup first.',
        )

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
        """Honest local detach on repeated Ctrl-C in cleanup gate: never fabricates cleanup_confirmed=True
        or pre-mutates local status to 'pausing' before the bounded SQLite transaction commits.
        """
        self.exiting = True
        self.detach_persist_confirmed = False
        self.detach_persisted_status = None
        self.detach_persist_error = None
        self.dialogue.stop_signal.set()
        self.dialogue.stop_requested = True
        try:
            service = self.terminal._service()
            store = getattr(service, '_store', None)
            if self.task_id and store is not None and hasattr(store, 'transaction'):
                try:
                    from plumb.kernel import statuses
                    from plumb.kernel.pause import pause_request
                    from plumb.kernel.store import Stored
                    from plumb.persistence.environment_state import invalidate
                    from plumb.service.environment_changes import should_invalidate_environment_on_control

                    budget_s = 0.15
                    deadline = time.monotonic() + budget_s

                    def _mint_bounded(prefix: str) -> str:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError('detach_local_exit budget exhausted.')
                        if supports_kwarg(service._ids.mint, 'timeout_s'):
                            return service._ids.mint(prefix, timeout_s=rem)
                        return service._ids.mint(prefix)

                    class _BoundedIds:
                        def mint(self, prefix: str) -> str:
                            return _mint_bounded(prefix)

                    tx_cm = (
                        store.transaction(timeout_s=budget_s)
                        if supports_kwarg(store.transaction, 'timeout_s')
                        else store.transaction()
                    )
                    committed_status = None
                    with tx_cm as tx:
                        loaded = tx.load_task(self.task_id)
                        if loaded is not None:
                            committed_status = loaded.record.status
                            if loaded.record.status in (statuses.RUNNING, statuses.PAUSING):
                                if getattr(service, '_ids', None) is not None and should_invalidate_environment_on_control(
                                    tx, self.task_id, include_uncleaned_ops=True,
                                ):
                                    invalidate(
                                        tx,
                                        _BoundedIds(),
                                        self.task_id,
                                        '本地强制脱离退出；恢复动态研究前需重新检查服务就绪。',
                                    )
                                loaded = tx.load_task(self.task_id) or loaded
                                if loaded.record.status == statuses.RUNNING:
                                    now = getattr(getattr(service, '_kernel', None), '_clock', None)
                                    ts = now.now() if now is not None else time.time()
                                    tx.append_decision(_mint_bounded('op'), pause_request(
                                        self.task_id, 'keyboard_interrupt', ts,
                                    ))
                                    tx.save_task(Stored(loaded.record.with_status(statuses.PAUSING), loaded.revision))
                                    committed_status = statuses.PAUSING
                    if committed_status is not None:
                        self.detach_persist_confirmed = True
                        self.detach_persisted_status = committed_status
                        self.state = {**self.state, 'status': committed_status}
                except Exception as error:
                    self.detach_persist_confirmed = False
                    self.detach_persist_error = str(error)
            elif not self.task_id:
                self.detach_persist_confirmed = True
        finally:
            self.force_detached_exit = True
            self.state_version += 1
            self.poll_version += 1

    def synced_repo_version_for(self, conversation_id: str) -> int:
        if self._synced_conv_id == conversation_id and self._synced_repo_version > 0:
            return self._synced_repo_version
        return 0

    def notice(self, text):
        self.transcript.notice(text, time.time())
        self.poll_version += 1

    @property
    def needs_onboarding(self) -> bool:
        if self.task_id or (self.conversation and (self.conversation.get('messages') or ())):
            return False
        return self._needs_onboarding_cached

    def try_fast_ui_command(self, stripped: str, *, allow_switch: bool = True) -> bool:
        """Handle pure in-memory UI drawer/form commands without acquiring _io_lock on the asyncio loop."""
        if self.exiting:
            return True
        if stripped == '/report':
            self.disarm_interrupt()
            self.open_report_inspector()
            self.poll_version += 1
            return True
        if stripped in ('/inspect', '/agents', '/experts') or stripped.startswith('/inspect '):
            self.disarm_interrupt()
            target = stripped.split(maxsplit=1)[1].strip() if ' ' in stripped else ''
            lower_target = target.lower()
            if not target or lower_target in ('experts', 'agents'):
                self.details_request = 'inspect:experts'
                self.poll_version += 1
                return True
            if lower_target == 'report':
                self.open_report_inspector()
                self.poll_version += 1
                return True
            if lower_target in ('trace', 'traces'):
                self.details_request = 'inspect:trace'
                self.poll_version += 1
                return True
            if lower_target in ('artifacts', 'artifact', 'evidence', '0day', '0-day'):
                self.details_request = 'inspect:artifacts'
                self.poll_version += 1
                return True
            if any(
                target.lstrip('@') in (
                    a.get('agent_id'), a.get('expert_id'), a.get('label'),
                )
                for a in (self.agents or ())
            ):
                self.open_inspector(target)
                self.poll_version += 1
                return True
            return False
        if stripped == '/help':
            self.disarm_interrupt()
            self.details_request = 'help'
            self.poll_version += 1
            return True
        if stripped == '/lang' or stripped.startswith('/lang '):
            self.disarm_interrupt()
            arg = stripped[5:].strip()
            self.switch_language(arg)
            self.poll_version += 1
            return True
        if not allow_switch:
            return False
        if stripped == '/goal':
            self.disarm_interrupt()
            self.goal('')
            self.poll_version += 1
            return True
        if stripped in ('/config', '/configure'):
            self.disarm_interrupt()
            self.request_configuration()
            self.poll_version += 1
            return True
        if stripped == '/onboard':
            try:
                import asyncio

                asyncio.get_running_loop()
                return False
            except RuntimeError:
                self.prepare_onboard_open()
                return True
        return False

    def cancel_authorization(self) -> None:
        self.authorization_action = None
        self._cached_pending_cards = tuple(
            c for c in self._cached_pending_cards if getattr(c, 'kind', None) != 'authorization'
        )
        if self.conversation is not None:
            self._pending_cards_cache_key = self._current_cards_key()
        self.state_version += 1

    def submit(self, text):
        with self._io_lock:
            if self.exiting:
                return
            self.disarm_interrupt()
            try:
                parsed = parse_operator_input(text, mode='interactive_submit')
            except SlashInputError as error:
                stripped = (text or '').strip()
                if stripped == '//':
                    self.notice(str(error))
                    return
                raise ValueError(str(error)) from None
            if parsed.kind == 'empty':
                return
            if parsed.kind == 'command':
                self.command(parsed.text)
                self.state_version += 1
                self.poll_version += 1
                self._bump_cards_locked()
                return
            self.post(parsed.text)
            self.state_version += 1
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
        from plumb.contracts.card_copy import translate_system_text

        self.conversation = result['conversation']
        self.terminal.task_id = self.task_id
        self._last_task_version = None
        act_reason = translate_system_text(result.get('reason')) if result.get('reason') else None
        self.action_error = act_reason if result['status'] in ('rejected', 'uncertain') else None
        if result['status'] == 'needs_authorization':
            self.authorization_action = {'action': action, 'text': text, 'criteria': criteria,
                                         'message_id': result.get('message_id', message_id),
                                         'proposal_turn_id': result.get('proposal_turn_id', proposal_turn_id)}
            return
        self.authorization_action = None
        if act_reason:
            self.notice(act_reason)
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
            task_updated = False
            if self.task_id and (batch.task_changed or (self.worker is not None and self.done.is_set())):
                task_updated = self._poll_research(service, skip_stream=True)
            prev_dlg_state = (bool(self.dialogue.working), self.dialogue.reply_state_text)
            dialogue_settled = bool(self.dialogue.working and self.dialogue.done.is_set())
            self.dialogue.poll(service, skip_stream=True)
            dlg_changed = (bool(self.dialogue.working), self.dialogue.reply_state_text) != prev_dlg_state
            self._launch_requested()
            # Streaming token deltas do NOT bump state_version (keeps ViewModel & Inspector caches hot!)
            if batch.conversation_changed or task_updated or dialogue_settled or dlg_changed:
                self.state_version += 1
            self.poll_version += 1
            if batch.conversation_changed or batch.task_changed or dialogue_settled:
                self._bump_cards_locked(service)

    def _current_cards_key(self):
        if self.conversation is None:
            return None
        return (
            self.conversation['conversation_id'],
            self._cards_version,
            current_lang(),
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
            if supports_kwarg(fn, 'reply_paused'):
                cards = tuple(fn(
                    conv_id,
                    authorization_action=self.authorization_action,
                    reply_paused=bool(self.dialogue.reply_paused),
                ))
            else:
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
        if not self._io_lock.acquire(timeout=0.05):
            return self._cached_pending_cards
        try:
            return self._refresh_pending_cards_locked()
        finally:
            self._io_lock.release()

    def pending_cards(self, *, allow_io: bool | None = None):
        from plumb.cli.card_deck import localize_pending_card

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
            if (
                self._pending_cards_cache_key is not None
                and len(self._pending_cards_cache_key) >= 3
                and self._pending_cards_cache_key[2] != current_lang()
            ):
                return tuple(localize_pending_card(c) for c in self._cached_pending_cards)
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
                raise ValueError(tr('当前没有打开的会话。', 'No active conversation open.'))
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
                self.notice(tr(
                    '外部条件已保存，尝试自动恢复执行时未成功：',
                    'External prerequisite saved, but auto-resume failed: ',
                ) + str(error))

    def save_configuration_roots(self, text, *, action_metadata=None, emit_notice: bool = True):
        with self._io_lock:
            output = io.StringIO()
            current_wp = self.terminal.settings.workflow_profile if self.terminal.settings is not None else ''
            default_wp = (
                self.terminal.effective_workflow_profile(current_wp)
                if hasattr(self.terminal, 'effective_workflow_profile')
                else (getattr(self.terminal.args, 'workflow_profile', None) or current_wp or '')
            )
            self.terminal.settings = configure(
                self.terminal.profile,
                ask=lambda _: text,
                out=output,
                current=self.terminal.settings,
                default_workflow_profile=default_wp,
            )
            roots_str = (
                tr('、', ', ').join(self.terminal.settings.read_roots)
                or tr('（无本地目录，仅远端实验环境）', '(no local directories; remote lab only)')
            )
            if emit_notice:
                self.notice(tr(f'已保存授权读取目录：{roots_str}', f'Saved authorized read_roots: {roots_str}'))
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
            self.state_version += 1
            self.poll_version += 1
            self._bump_cards_locked()

    def dismiss_pending_message(self, message_id):
        with self._io_lock:
            self.dialogue.dismiss(message_id)
            if self.authorization_action and self.authorization_action.get('message_id') == message_id:
                self.authorization_action = None
            self.state_version += 1
            self.poll_version += 1
            self._bump_cards_locked()

    def retry_pending_message(self, message_id):
        with self._io_lock:
            self.dialogue.retry(message_id)
            self.state_version += 1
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
            conv_changed = self._messages(service)
            if self._conversation_generation != generation:
                return
            task_updated = False
            if self.task_id:
                task_updated = self._poll_research(service)
            prev_dlg_state = (bool(self.dialogue.working), self.dialogue.reply_state_text)
            self.dialogue.poll(service)
            dlg_changed = (bool(self.dialogue.working), self.dialogue.reply_state_text) != prev_dlg_state
            self._launch_requested()
            if conv_changed or task_updated or dlg_changed:
                self.state_version += 1
            self.poll_version += 1
            self._bump_cards_locked(service)

    def _task_version(self, service):
        repo = getattr(getattr(service, '_store', None), '_repo', None)
        version_fn = getattr(repo, 'task_version', None)
        if not callable(version_fn):
            return None
        try:
            if supports_positional_arg(version_fn, 0):
                return version_fn(self.task_id)
            return version_fn()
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
            events = list_task_events(
                store, state['task_id'], kinds=('zero_day_exported', 'zero_day_retracted'),
            )
        except Exception:
            return
        self._cached_zero_days = extract_zero_day_findings({'events': events})

    def _poll_research(self, service, *, skip_stream=False) -> bool:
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
        return (not unchanged) or worker_finished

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
                self.notice(tr(
                    f'实时消息暂不可用：{error}。研究状态仍可查看。',
                    f'Live stream temporarily unavailable: {error}. Research status remains readable.',
                ))
                self.stream_error = str(error)
            return
        self.stream_error = None
        self.transcript.ingest_frames(result['events'])
        self.cursors = result['cursors']

    def _messages(self, service) -> bool:
        prev_sig = self._last_conv_sig
        self.conversation = service.open_conversation(self.conversation['conversation_id'])
        msgs = self.conversation.get('messages') or ()
        cur_sig = (
            self.conversation.get('conversation_id'),
            self.conversation.get('task_id'),
            self.conversation.get('pending_reply'),
            self.conversation.get('active_turn_id'),
            len(msgs),
            tuple(
                (
                    m.get('message_id'),
                    m.get('reply_status'),
                    m.get('action_status'),
                    m.get('queue_action'),
                    m.get('status'),
                )
                for m in msgs[-8:]
                if isinstance(m, dict)
            ),
        )
        self._last_conv_sig = cur_sig
        for message in msgs:
            self.transcript.message(message)
        project_dialogue_receipts(self.transcript, msgs)
        self.authorization_action = pending_authorization(msgs, self.authorization_action)
        project_leader_inputs(self.transcript, self.state.get('leader_inputs', ()), time.time())
        return cur_sig != prev_sig

    def _finished(self, service):
        report = service.report(self.run_task_id)
        summary = conversation_reply(report)
        if self.run_error:
            summary += tr('\n\n执行失败：', '\n\nExecution failed: ') + self.run_error
        if report['status'] in ('pausing', 'cancelling'):
            summary += tr(
                '\n\n输入 /continue 可重新核对远端执行清理回执，确认后继续推进剩余闭环；'
                '已用 /stop 终止的任务需要 /new。',
                '\n\nRun /continue to reconcile remote cleanup receipts and resume; '
                'tasks terminated with /stop require /new.',
            )
        try:
            path = _save_report(report, self.run_task_id, Path(self.terminal.args.workspace) / 'terminal-reports')
            summary += tr(f'\n\n[任务运行快照 JSON]({path})', f'\n\n[Task Run Snapshot JSON]({path})')
        except OSError as error:
            summary += tr(f'\n\n运行快照保存失败：{error}', f'\n\nFailed to save run snapshot: {error}')
        reply = service.record_reply(self.run_conversation_id, summary, kind='summary', task_id=self.run_task_id)
        self.transcript.message(reply)

    def _open(self, view, *, historical_resume: bool = False):
        with self._io_lock:
            self._conversation_generation += 1
            self.conversation = view
            self.terminal.task_id = view['task_id']
            self.transcript, self.cursors = Transcript(), {}
            self.transcript.historical_resume = bool(historical_resume)
            self._last_conv_sig = None
            self.state_version += 1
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
                hint = tr(
                    f'已打开历史会话（任务 {self.task_id}），可直接提问或用 /continue 继续研究。',
                    f'Opened historical conversation (task {self.task_id}); ask a question or run /continue to resume.',
                )
                if pause_pending:
                    hint += tr(
                        '（检测到上次未完成回复的消息，已只读暂停自动回复；可按 Shift+Tab 在上方卡片继续回复。）',
                        ' (Prior unfinished reply paused read-only; press Shift+Tab on the top card to resume.)',
                    )
                self.notice(hint)
            elif pause_pending:
                self.notice(tr(
                    '已只读打开历史会话；上次未完成回复的消息可在上方卡片选择继续生成。',
                    'Opened conversation read-only; resume the prior unfinished reply from the top card.',
                ))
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
                if supports_kwarg(service.stream, 'only_session_ids'):
                    result = service.stream(current_task_id, cursors=None, only_session_ids=target_sids)
                else:
                    result = service.stream(current_task_id, cursors=None)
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
            raise ValueError(tr(
                'Leader 正在回复；请等待回复结束后切换会话。',
                'Leader is currently replying; wait for the reply to finish before switching conversations.',
            ))
        if self.working:
            raise ValueError(tr(
                '请先 Ctrl-C 暂停当前研究，等待清理完成后再切换会话。',
                'Press Ctrl-C to pause active research and verify cleanup before switching conversations.',
            ))
        if self.state.get('status') in ('pausing', 'cancelling'):
            raise ValueError(tr(
                '当前任务存在未确认的远端清理回执；请输入 /continue 重新核对清理，'
                '或按 Ctrl-C 后确认退出。',
                'Current task has unconfirmed remote cleanup receipts; run /continue to reconcile cleanup, '
                'or press Ctrl-C to confirm exit.',
            ))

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
                    self.notice(tr('还没有历史会话。', 'No previous conversations found yet.'))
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
        self.notice(tr(
            '2 秒内再次按 Ctrl-C 退出；退出前会等待执行清理确认。',
            'Press Ctrl-C again within 2s to exit; cleanup confirmation will run before leaving.',
        ))
        self.pause(source=source)

    def stop_reply(self):
        with self._io_lock:
            stopped = self.dialogue.stop(self.terminal._service())
            self.notice(
                self.dialogue.reply_state_text + tr(
                    '；未请求暂停或终止研究，未处理输入仍需评估。',
                    '; research was neither paused nor stopped, and pending inputs remain to be assessed.',
                )
                if stopped
                else tr(
                    '当前没有本终端持有的回复；待处理消息保留，研究状态未改变。',
                    'No active reply owned by this terminal; pending messages remain and research state is unchanged.',
                )
            )

    def queued_messages(self):
        from plumb.persistence.dialogue_state import queued_input

        return [row for row in (self.conversation or {}).get('messages', ()) if queued_input(row)]

    def show_queue(self):
        rows = self.queued_messages()
        pending_lbl = tr('等待认领', 'queued')
        self.notice(
            '\n'.join(f'{row["message_id"]} · {pending_lbl} · {row["text"]}' for row in rows)
            or tr('没有尚未认领的消息。', 'No unclaimed queued messages.')
        )
        self.details_request = 'queue'

    def edit_command(self, argument):
        values = argument.split(maxsplit=1)
        if not values:
            raise ValueError(tr('空框按 ↑ 可直接修改排队消息。', 'Press ↑ on an empty input box to edit a queued message.'))
        if len(values) == 1:
            if not any(row['message_id'] == values[0] for row in self.queued_messages()):
                raise ValueError(tr('消息已被认领或处理；请发送新的补充。', 'Message already claimed or processed; send a new follow-up.'))
            self.details_request = 'edit:' + values[0]
            self.notice(tr('正在编辑尚未认领的消息，回车保存或按 Esc 取消。', 'Editing queued message; press Enter to save or Esc to cancel.'))
            return
        self.edit_queued(values[0], values[1])

    def edit_queued(self, message_id, text):
        with self._io_lock:
            if not self.conversation:
                raise ValueError(tr('当前没有对话消息。', 'No active conversation open.'))
            try:
                parsed = parse_operator_input(text, mode='edit_queued')
            except SlashInputError as error:
                raise ValueError(str(error)) from None
            clean_text = parsed.text
            identifier = self.conversation['conversation_id']
            key = identifier, message_id, clean_text
            submission = self.message_edits.setdefault(key, str(uuid4()))
            service = self.terminal._service()
            result = service.edit_queued_message(identifier, message_id, clean_text, submission_id=submission)
            del self.message_edits[key]
            self.message_ack_count += 1
            self.transcript.message(result)
            self.dialogue.allow_next_reply()
            self._messages(service)
            self.state_version += 1
            self.notice(tr(
                '编辑已保存为新消息；原文保留，等待 Lead 认领后评估。',
                'Edit saved as a new message; original preserved for Lead assessment.',
            ))
            self._bump_cards_locked(service)
            return result

    def withdraw_queued(self, message_id):
        with self._io_lock:
            if not self.conversation or not message_id:
                raise ValueError(tr(
                    '空框按 ↑ 选中排队消息后按 Ctrl+K 可撤回。',
                    'Press ↑ on an empty input box to select a queued message, then Ctrl+K to withdraw it.',
                ))
            service = self.terminal._service()
            result = service.withdraw_queued_message(self.conversation['conversation_id'], message_id)
            self._messages(service)
            self.state_version += 1
            self.notice(tr(
                '已撤回尚未认领的消息；原文保留，已生效的历史安排未改变。',
                'Withdrew unclaimed queued message; original preserved and active schedule unchanged.',
            ))
            self._bump_cards_locked(service)
            return result

    def pause(self, *, source='command_pause', error_type=None):
        with self._io_lock:
            self.interrupted = True
            if not self.task_id:
                self.notice(tr('当前没有正在执行的研究。', 'No research task is currently running.'))
                return
            self._last_task_version = None
            self.state = self.terminal._service().pause(self.task_id, source=source, error_type=error_type)
            self.state_version += 1
            from plumb.contracts.card_copy import translate_system_text

            reason = translate_system_text((self.state.get('pause') or {}).get('reason', ''))
            if self.state['status'] == 'pausing':
                self.notice(tr(
                    '已请求暂停；等待执行退出和清理确认后，可以继续当前研究。',
                    'Pause requested; waiting for worker exit and cleanup confirmation before resuming. ',
                ) + reason)
            elif self.state['status'] == 'paused':
                self.notice(tr(
                    '研究已暂停；输入 /continue 可以继续。',
                    'Research paused; run /continue to resume. ',
                ) + reason)
            else:
                self.notice(tr('当前没有正在执行的研究。', 'No research task is currently running.'))
            self._bump_cards_locked()

    def stop(self):
        with self._io_lock:
            if not self.task_id:
                raise ValueError(tr('当前会话尚未创建研究任务。', 'No research task has been created for this conversation yet.'))
            self.interrupted = True
            self._last_task_version = None
            self.state = self.terminal._service().stop(self.task_id)
            self.state_version += 1
            self.notice(tr(
                '已请求终止任务。此任务的授权将停止，后续研究请创建新任务。',
                'Task stop requested. Authorization for this task will end; start a new conversation for further research.',
            ))
            self._bump_cards_locked()

    def continue_run(self):
        with self._io_lock:
            if not self.task_id:
                raise ValueError(tr('当前会话尚未创建研究任务。', 'No research task has been created for this conversation yet.'))
            self._last_task_version = None
            if self.working:
                self.state = self.terminal._service().status(self.task_id)
                if (self.state.get('planning') or {}).get('state') != 'blocked':
                    raise ValueError(tr(
                        '当前研究仍在执行；补充消息会进入当前会话。',
                        'Research is already running; additional messages will be queued into this conversation.',
                    ))
                self.state = self.terminal._service().continue_conversation(self.conversation['conversation_id'])
                self.state_version += 1
                self.notice(tr(
                    '已请求重新规划；现有专家继续执行，仍由当前协调器处理。',
                    'Replanning requested; active specialists continue under the current conductor.',
                ))
                self._bump_cards_locked()
                return
            self.state = self.terminal._service().continue_conversation(self.conversation['conversation_id'])
            self.state_version += 1
            self._launch()
            self._bump_cards_locked()

    def exit(self, *, source='command_exit', error_type=None):
        self._exit_cleanup_inflight = True
        try:
            with self._io_lock:
                if self.exiting:
                    return
                self.exiting = True
                self.state_version += 1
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
            self.state_version += 1
            return
        selected = self._find_agent(identifier)
        if selected['role'] == 'lead':
            self.select_agent('main')
            return
        self.agent_id = selected['agent_id']
        self.details_request = 'timeline'
        self.state_version += 1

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
            raise ValueError(tr(
                '请按 Ctrl+O 在检视台或使用 /inspect <专家ID> 唯一选择专家。',
                'Press Ctrl+O in Inspector or run /inspect <expert_id> to uniquely select a specialist.',
            ))
        return selected[0]

    def agent_list(self):
        self.details_request = 'members'

    def read_artifact(self, reference):
        if self.selected_agent is None:
            raise ValueError(tr('请先选择产物所属专家。', 'Select the specialist owning this artifact first.'))
        return self.terminal._service().agent_artifact(self.task_id, self.agent_id, reference)

    def read_evidence(self, reference):
        if self.selected_agent is None:
            raise ValueError(tr('请先选择证据所属专家。', 'Select the specialist owning this evidence first.'))
        return self.terminal._service().agent_evidence(self.task_id, self.agent_id, reference)

    def command(self, text):
        words = text.split(maxsplit=1)
        raw_command, argument = words[0], words[1].strip() if len(words) > 1 else ''
        command = resolve_slash_command(raw_command)
        handlers = {
            '/new': lambda: self.new(argument),
            '/resume': lambda: self.resume(argument),
            '/goal': lambda: self.goal(argument),
            '/inspect': lambda: self.open_inspector(argument),
            '/report': lambda: self.open_report_inspector(),
            '/config': lambda: self.request_configuration(argument),
            '/continue': lambda: self.continue_run(),
            '/pause': lambda: self.pause(source='command_pause'),
            '/trace': lambda: self.open_trace_or_print(argument),
            '/status': lambda: self.status_notice(),
            '/help': lambda: self.open_help(),
            '/onboard': lambda: self.open_onboard(),
            '/lang': lambda: self.switch_language(argument),
            '/stop': lambda: self.stop(),
            '/exit': lambda: self.exit(),
        }
        if command is None or command not in handlers:
            hint = suggest_slash_command(raw_command)
            suggestion = tr(f'（你是否想输入 {hint} ？）', f' (did you mean {hint}?)') if hint else ''
            raise ValueError(tr(
                f'未知命令 {raw_command}{suggestion}；输入 / 查看可用命令，或使用 // 前缀发送以 / 开头的普通消息。',
                f'Unknown command {raw_command}{suggestion}; type / to browse commands, or prefix with // to send a literal /-message.',
            ))
        handlers[command]()

    def switch_language(self, argument: str = '') -> None:
        token = argument.strip()
        if not token:
            active = current_lang()
            self.notice(tr(
                f'当前界面语言：{active}（输入 /lang en 或 /lang zh 切换）。',
                f'Current interface language: {active} (run /lang en or /lang zh to switch).',
            ))
            return
        normalized = normalize_lang(token)
        if normalized not in ('en', 'zh'):
            raise ValueError(tr(
                '语言仅支持 en 或 zh（用法：/lang en 或 /lang zh）。',
                'Supported languages are en or zh (usage: /lang en or /lang zh).',
            ))
        set_lang(normalized)
        self.state_version += 1
        self.notice(tr('界面语言已切换为简体中文（zh）。', 'Interface language switched to English (en).'))

    def open_help(self):
        self.details_request = 'help'

    def open_onboard(self):
        self.details_request = 'onboard'

    def open_trace_or_print(self, identifier=''):
        if identifier:
            self.trace(identifier)
        elif self.task_id:
            self.details_request = 'inspect:trace'
        else:
            self.notice(tr('当前会话尚未关联研究任务。', 'No research task bound to this conversation yet.'))

    def status_notice(self):
        if not self.task_id:
            self.notice(tr('当前会话尚未创建研究任务；直接输入研究目标或使用 /goal 启动。',
                           'No active research task yet; type a request or use /goal to start.'))
            return
        self.state = self.terminal._service().status(self.task_id)
        self.notice(status_text(self.state))

    def _hot_reload_runtime_if_idle(self, ws: Path, *, require_secret: bool = True) -> None:
        """Validate & hot-reload plumb.json into the live terminal/process when idle."""
        from plumb.runtime_boot import terminal_defaults
        from plumb.runtime_config import apply_model_config, load_runtime_config
        from plumb.runtime_secrets import RuntimeConfigError

        cfg = load_runtime_config(ws)
        if self.worker is None and not self.dialogue.working:
            try:
                apply_model_config(cfg)
            except RuntimeConfigError as error:
                if require_secret:
                    raise
                self.notice(tr(
                    f'模型配置已写入 plumb.json，但尚未生效。请核对密钥来源（{error}）。',
                    f'Model config saved to plumb.json but not applied. Check the configured credential source ({error}).',
                ))
            new_defaults = terminal_defaults(ws)
            if new_defaults is not None:
                effective_wp = (
                    self.terminal.effective_workflow_profile(new_defaults.workflow_profile)
                    if hasattr(self.terminal, 'effective_workflow_profile')
                    else (getattr(self.terminal.args, 'workflow_profile', None) or new_defaults.workflow_profile)
                )
                if effective_wp and new_defaults.workflow_profile != effective_wp:
                    from dataclasses import replace

                    new_defaults = replace(new_defaults, workflow_profile=effective_wp)
                self.terminal.settings = new_defaults
            if not self.task_id:
                if hasattr(self.terminal, 'reset_service_if_idle'):
                    self.terminal.reset_service_if_idle()
                elif self.terminal.service is not None:
                    try:
                        self.terminal.service.shutdown_worker()
                    except Exception:
                        pass
                    self.terminal.service = None

    def save_onboard_model(self, raw_spec: str) -> dict:
        with self._io_lock:
            ws = Path(getattr(self.terminal.args, 'workspace', Path.cwd() / '.plumb'))
            spec = parse_and_save_onboard_model(ws, raw_spec)
            self._last_onboard_endpoint = spec.as_dict()
            self._refresh_onboarding_cache()
            self._hot_reload_runtime_if_idle(ws, require_secret=spec.keyless)
            self.state_version += 1
            return dict(self._last_onboard_endpoint)

    def probe_onboard_connectivity(
        self,
        *,
        timeout_s: float = ONBOARD_PROBE_TIMEOUT_SECONDS,
        cancel_event=None,
    ) -> dict:
        """Real minimal streaming POST inference probe for Step [2/3] of /onboard (120s default budget)."""
        ws = getattr(getattr(self.terminal, 'args', None), 'workspace', None)
        spec = load_configured_endpoint(ws, self._last_onboard_endpoint)
        return probe_model_streaming(spec, timeout_s=timeout_s, cancel_event=cancel_event)

    def save_onboard_scope(self, raw_scope: str, *, verification_state: str = 'verified') -> None:
        with self._io_lock:
            val = raw_scope.strip()
            ws = Path(getattr(self.terminal.args, 'workspace', Path.cwd() / '.plumb'))
            keyless = bool((self._last_onboard_endpoint or {}).get('keyless'))
            key_var = (self._last_onboard_endpoint or {}).get('source_env')
            if not val:
                self._refresh_onboarding_cache()
                self.state_version += 1
                self.notice(finalize_onboard_scope_notice(
                    kind='empty', keyless=keyless, verification_state=verification_state, api_key_env=key_var,
                ))
                return
            if val.startswith('docker://'):
                container, prod_dir = parse_docker_lab_uri(val)
                apply_docker_lab_config(ws, container, prod_dir)
                self._refresh_onboarding_cache()
                self._hot_reload_runtime_if_idle(ws, require_secret=False)
                self.state_version += 1
                dir_suffix = f':{prod_dir}' if prod_dir else ''
                self.notice(finalize_onboard_scope_notice(
                    kind='docker',
                    keyless=keyless,
                    verification_state=verification_state,
                    detail=f'docker://{container}{dir_suffix}',
                ))
                return
            if val.startswith('ssh://'):
                user, host, port, prod_dir = parse_ssh_lab_uri(val)
                apply_ssh_lab_config(ws, user, host, port, prod_dir)
                self._refresh_onboarding_cache()
                self._hot_reload_runtime_if_idle(ws, require_secret=False)
                self.state_version += 1
                self.notice(finalize_onboard_scope_notice(
                    kind='ssh',
                    keyless=keyless,
                    verification_state=verification_state,
                    detail=f'{user}@{host}:{port}{prod_dir}',
                ))
                return
            self.save_configuration_roots(val, emit_notice=False)
            self._refresh_onboarding_cache()
            roots_str = tr('、', ', ').join(self.terminal.settings.read_roots) if self.terminal.settings else val
            self.notice(finalize_onboard_scope_notice(
                kind='local',
                keyless=keyless,
                verification_state=verification_state,
                detail=roots_str,
            ))

    def open_inspector(self, target=''):
        clean = target.strip()
        lower = clean.lower()
        if not clean or lower in ('experts', 'agents'):
            self.details_request = 'inspect:experts'
        elif lower == 'report':
            self.details_request = 'inspect:report'
        elif lower in ('trace', 'traces'):
            self.details_request = 'inspect:trace'
        elif lower in ('artifacts', 'artifact', 'evidence', '0day', '0-day'):
            self.details_request = 'inspect:artifacts'
        else:
            self.select_agent(clean)

    def open_report_inspector(self):
        self.details_request = 'inspect:report'

    def goal(self, prompt):
        if not prompt:
            self.details_request = 'goal'
            return
        self.post(prompt, (prompt,))

    def request_configuration(self, argument: str = ''):
        self._idle_for_switch()
        if argument.strip():
            self.save_configuration_roots(argument.strip())
            return
        self.details_request = 'config'

    def retry_publication(self):
        if not self.task_id:
            raise ValueError(tr('当前会话尚未创建研究任务。', 'No research task has been created for this conversation yet.'))
        if self.publication_worker is not None and self.publication_worker.is_alive():
            raise ValueError(tr('正在检查严格成果发布，请等待本次结果。', 'Strict publication retry already in progress; please wait.'))
        service = self.terminal._service()
        self.publication_worker = Thread(
            target=self._retry_publication, args=(service, self.task_id, self.transcript),
            name=f'plumb-publication-{self.task_id}', daemon=True)
        self.notice(tr(
            '正在重新检查严格成果发布条件，不影响当前研究状态。',
            'Rechecking strict publication criteria without altering current research state.',
        ))
        self.publication_worker.start()

    def _retry_publication(self, service, task_id, transcript):
        try:
            result = service.retry_publication(task_id)
            text = publication_text(result['publication'])
        except Exception as error:
            text = tr('严格成果发布重试失败：', 'Strict publication retry failed: ') + str(error)
        # Publish into the originating conversation even if the user switched views.
        with self._io_lock:
            transcript.notice(tr(f'任务 {task_id}\n{text}', f'Task {task_id}\n{text}'), time.time())
            self.poll_version += 1

    def report(self):
        if self.conversation is None:
            self.notice(tr(
                '当前没有打开的会话，可用 /new 新建或 /resume 打开历史。',
                'No active conversation open; use /new or /resume.',
            ))
            return
        service = self.terminal._service()
        view = service.conversation_usage(self.conversation['conversation_id'])
        sections = [dialogue_usage_text(view['usage'])]
        if task_id := view['current_task_id']:
            sections.append(tr('当前研究任务报告\n', 'Current Research Task Report\n') + report_text(service.report(task_id)))
        self.notice('\n\n'.join(sections))

    def trace(self, identifier=''):
        task_id = identifier or self.task_id
        if not task_id:
            self.notice(tr('当前会话尚未关联研究任务。', 'No research task bound to this conversation yet.'))
            return
        self.notice(trace_text(self.terminal._service().trace(task_id)))


# Backwards-compatible alias
TerminalChatController = ChatController
