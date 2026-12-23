"""Single-Loop Seamless Dual-Mode TUI: Copy-Safe Inline Stream + In-Process Alt-Screen Inspector.

Architecture:
- ONE prompt_toolkit Application & async event loop (zero nested child Apps / zero in_terminal()).
- State A (Default Inline): full_screen=False, mouse_support=False (100% native trackpad scrollback
  and pure multi-line mouse drag-selection), DEC Mode 2026 synchronized block commits, adaptive
  two-gear fixed-height HUD (1-line compact <-> 6-line 4-slot high-contrast box, 0 height jitter),
  non-hijacking CardDeck, and responsive Composer.
- State B (In-Process Alt-Screen Inspector Drawer via Ctrl+O / Ctrl+G): same Application switches
  into alternate screen + dynamic SGR 1006 mouse wheel/click with O(viewport) virtual scrolling
  while anchoring the exact same bottom Composer at zero visual offset.
- Event-driven 16ms (60fps) frame coalescing wired to PlumbService.async_subscribe_updates().
- Zero F-keys; strictly protects Emacs Ctrl+A/E/K/U/W and clears macOS/BSD VDISCARD for Ctrl+O.
"""

import asyncio
from dataclasses import replace
from pathlib import Path
import shlex
import time

from plumb.cli.card_deck import CardDeckController, render_card_deck_lines
from plumb.cli.conversation_projection import ConversationProjection
from plumb.cli.inspector_drawer import InspectorDrawerState
from plumb.cli.markdown_ft import (
    Fragment,
    FragmentLine,
    flatten_fragment_lines,
    fragments_plain_text,
    render_markdown_lines,
)
from plumb.cli.sync_renderer import (
    BEGIN_SYNC,
    END_SYNC,
    ProgressiveScrollbackCommitter,
    format_startup_banner,
)
from plumb.cli.terminal_input import (
    ENTER_ALT_SCREEN,
    LEAVE_ALT_SCREEN,
    TerminalInput,
    negotiate_keyboard_protocols,
    restore_keyboard_protocols,
)
from plumb.cli.theme import build_theme
from plumb.cli.view_model import (
    CleanupOperationItem,
    MilestoneRouter,
    ResearchViewModel,
    SwarmSlotScheduler,
    build_research_view_model,
    compute_hud_expanded,
    render_hud_compact_line,
    render_hud_expanded_lines,
)
from plumb.contracts.ui_stream import UpdateCursor


class ChatUICore:
    """Pure-Python dual-mode TUI state & rendering core (100% testable without prompt_toolkit)."""

    FRAME_BUDGET_S = 1 / 60.0  # 16.67ms 60fps coalescing
    SPINNER_TICK_S = 0.12
    MAX_HISTORICAL_COMMIT_LINES = 600

    def __init__(self, controller, *, env=None):
        self.controller = controller
        self.theme = build_theme(env=env)
        self.scheduler = SwarmSlotScheduler()
        self.milestones = MilestoneRouter()
        self.committer = ProgressiveScrollbackCommitter()
        self.projections: dict[object, ConversationProjection] = {}
        self.deck = CardDeckController()
        self.inspector = InspectorDrawerState(controller)
        self.hud_user_override: bool | None = None
        self.banner_printed: bool = False
        self.last_context = controller.transcript
        self._context_switched_burst: bool = False
        self.ui_busy_label: str = ''
        self._nonblocking_render: bool = False
        self._cached_vm: ResearchViewModel | None = None
        self._live_tail: list[FragmentLine] = []
        self._cleanup_gate_order: list[str] = []
        self._cleanup_gate_labels: dict[str, str] = {}
        self._cleanup_gate_explicit_ok: set[str] = set()

    def reset_for_context(self):
        self.scheduler.reset()
        self.milestones.reset()
        self.committer.reset()
        self.projections.clear()
        self.deck = CardDeckController()
        self.inspector.reset()
        self._context_switched_burst = True
        self._live_tail = []
        self._cleanup_gate_order.clear()
        self._cleanup_gate_labels.clear()
        self._cleanup_gate_explicit_ok.clear()

    def _configured_roots_for_form(self) -> tuple[str, ...] | None:
        settings = getattr(getattr(self.controller, 'terminal', None), 'settings', None)
        if settings is None:
            return None
        return tuple(settings.read_roots)

    def _resolve_cleanup_gate_vm(self, vm: ResearchViewModel) -> ResearchViewModel:
        if not self.deck.cleanup_gate_active:
            if self._cleanup_gate_order:
                self._cleanup_gate_order.clear()
                self._cleanup_gate_labels.clear()
                self._cleanup_gate_explicit_ok.clear()
            return vm
        active_by_id: dict[str, CleanupOperationItem] = {}
        for item in vm.cleanup_items:
            if item.operation_id not in self._cleanup_gate_labels:
                self._cleanup_gate_order.append(item.operation_id)
            self._cleanup_gate_labels[item.operation_id] = item.label
            if item.confirmed:
                self._cleanup_gate_explicit_ok.add(item.operation_id)
            else:
                active_by_id[item.operation_id] = item
        if not self._cleanup_gate_order:
            return vm
        state = self.controller.state if isinstance(self.controller.state, dict) else {}
        cl_status = ((state.get('settlement') or {}).get('cleanup') or {}).get('status')
        unconfirmed_abort = bool(
            getattr(self.controller, 'cleanup_unconfirmed', False)
            or getattr(getattr(self.controller, 'dialogue', None), 'cleanup_unconfirmed', False)
            or cl_status == 'unconfirmed'
        )
        merged: list[CleanupOperationItem] = []
        for op_id in self._cleanup_gate_order:
            if op_id in active_by_id:
                merged.append(active_by_id[op_id])
            elif op_id in self._cleanup_gate_explicit_ok or not unconfirmed_abort:
                merged.append(CleanupOperationItem(
                    operation_id=op_id,
                    label=self._cleanup_gate_labels[op_id],
                    confirmed=True,
                    status='confirmed',
                ))
            else:
                merged.append(CleanupOperationItem(
                    operation_id=op_id,
                    label=self._cleanup_gate_labels[op_id],
                    confirmed=False,
                    status='unconfirmed',
                ))
        return replace(vm, cleanup_items=tuple(merged))

    def toggle_hud_gear(self, rows: int) -> bool:
        vm = self._cached_vm or self.view_model()
        current = compute_hud_expanded(rows, has_active_task=vm.has_active_task, user_override=self.hud_user_override)
        self.hud_user_override = not current
        return self.hud_user_override

    def hud_expanded(self, rows: int) -> bool:
        vm = self._cached_vm or self.view_model()
        return compute_hud_expanded(rows, has_active_task=vm.has_active_task, user_override=self.hud_user_override)

    def view_model(self, *, now: float | None = None) -> ResearchViewModel:
        self._cached_vm = build_research_view_model(
            self.controller, scheduler=self.scheduler, now=now,
        )
        return self._cached_vm

    def sync_view_requests(self) -> None:
        if self.last_context is not self.controller.transcript:
            self.last_context = self.controller.transcript
            self.reset_for_context()

        # Sync non-hijacking cards from service without stealing focus (never blocks asyncio loop)
        try:
            cards = self.controller.pending_cards(allow_io=not self._nonblocking_render)
        except TypeError:
            cards = self.controller.pending_cards()
        self.deck.sync_cards(cards)

        # Enter cleanup gate immediately if exiting with active/pausing task
        if self.controller.exiting and self.controller.task_id and not self.controller.ready_to_exit:
            self.inspector.close_drawer()
            self.deck.enter_cleanup_gate()

        req = self.controller.details_request
        if not req:
            return
        self.controller.details_request = None
        if req == 'config':
            self.inspector.close_drawer()
            self.deck.open_config_form(
                self._configured_roots_for_form(),
                action_metadata=self.controller.authorization_action,
            )
        elif req == 'resume':
            self.inspector.close_drawer()
            self.deck.open_resume_picker(self.controller.resume_candidates)
        elif req == 'goal':
            self.inspector.close_drawer()
            self.deck.open_goal_form()
        elif req == 'inspect:report':
            self.inspector.open_drawer(section='report')
        elif req in ('inspect:experts', 'members'):
            self.inspector.open_drawer(section='experts')
        elif req == 'timeline':
            self.inspector.open_drawer(section='experts', agent_id=self.controller.agent_id)

    def startup_banner_lines(self, *, cols: int) -> list[FragmentLine]:
        args = getattr(getattr(self.controller, 'terminal', None), 'args', None)
        settings = getattr(getattr(self.controller, 'terminal', None), 'settings', None)
        return format_startup_banner(
            workspace=str(getattr(args, 'workspace', Path.cwd())),
            product=str(getattr(args, 'product', 'default')),
            authorized_roots=tuple(getattr(settings, 'read_roots', ()) or ()),
            width=cols,
        )

    def collect_scrollback_and_tail(self, *, cols: int, rows: int, now: float | None = None) -> list[FragmentLine]:
        """Collect newly committed scrollback lines and refresh elastic live tail."""
        vm = self.view_model(now=now)
        self.sync_view_requests()
        commit_lines: list[FragmentLine] = []

        if not self.banner_printed:
            self.banner_printed = True
            commit_lines.extend(self.startup_banner_lines(cols=cols))

        if self.inspector.open:
            return commit_lines

        proj = self.projections.setdefault(self.controller.transcript, ConversationProjection())
        entries = proj.update(self.controller)
        chips = self.milestones.update(self.controller.state, self.controller.agents, now=time.time())
        max_live = max(3, min(18, (rows * 60) // 100))
        new_commits, live_tail = self.committer.collect(
            entries,
            milestones=chips,
            zero_days=vm.zero_days,
            causal_badges=vm.causal_badges,
            width=max(24, cols),
            max_live_lines=max_live,
        )
        if self._context_switched_burst:
            self._context_switched_burst = False
            if len(new_commits) > self.MAX_HISTORICAL_COMMIT_LINES:
                folded = len(new_commits) - self.MAX_HISTORICAL_COMMIT_LINES
                fold_notice: list[FragmentLine] = [
                    [('class:text.muted', f'  ⋯ 已折叠更早的 {folded} 行历史对话以保证终端流畅（按 Ctrl+O 检视台可查阅完整记录）')],
                    [],
                ]
                new_commits = fold_notice + new_commits[-self.MAX_HISTORICAL_COMMIT_LINES:]
        commit_lines.extend(new_commits)
        if self.ui_busy_label:
            live_tail = [*live_tail, [('class:work.active', f'  ⠋ {self.ui_busy_label}…')]]
        self._live_tail = live_tail
        return commit_lines

    def live_tail_fragments(self) -> list[Fragment]:
        return flatten_fragment_lines(self._live_tail)

    def live_tail_height(self) -> int:
        return len(self._live_tail)

    def card_deck_fragments(self, width: int) -> list[Fragment]:
        vm = self._resolve_cleanup_gate_vm(self._cached_vm or self.view_model())
        lines = render_card_deck_lines(self.deck, vm, width=width)
        return flatten_fragment_lines(lines)

    def card_deck_height(self, width: int) -> int:
        vm = self._resolve_cleanup_gate_vm(self._cached_vm or self.view_model())
        return len(render_card_deck_lines(self.deck, vm, width=width))

    def hud_fragments(self, cols: int, rows: int) -> list[Fragment]:
        vm = self._cached_vm or self.view_model()
        if self.hud_expanded(rows):
            return flatten_fragment_lines(render_hud_expanded_lines(vm, cols))
        return render_hud_compact_line(vm, cols)

    def hud_height(self, rows: int) -> int:
        return 6 if self.hud_expanded(rows) else 1

    def handle_ctrl_c(self) -> str:
        """16ms instant Ctrl-C bar -> second press triggers strict EXIT_CLEANUP_GATE -> third press honest local detach."""
        if self.deck.cleanup_gate_active or self.controller.exiting:
            self.controller.detach_local_exit()
            return 'force_detached'
        if self.deck.ctrl_c_open:
            return self.confirm_exit_cleanup()
        # Close Alt-Screen drawer first so the Ctrl-C control bar is immediately visible!
        self.inspector.close_drawer()
        self.deck.open_ctrl_c_bar()
        return 'bar_opened'

    def confirm_pause(self) -> str:
        self.deck.ctrl_c_open = False
        self.deck.focused = False
        self.controller.pause(source='keyboard_pause')
        return 'paused'

    def confirm_exit_cleanup(self, *, source: str = 'keyboard_interrupt') -> str:
        self.deck.enter_cleanup_gate()
        self.inspector.close_drawer()
        self.controller.exit(source=source)
        return 'exiting'

    def handle_escape(self, *, composer=None) -> str:
        """Strict single-layer Esc unwind: Drawer -> CardDeck -> Composer -> Stop Reply."""
        if self.inspector.open:
            return self.inspector.handle_escape()
        if self.deck.escape():
            return 'deck_dismissed'
        if composer is not None and composer.escape():
            return 'composer_cancelled'
        if self.controller.dialogue.working:
            self.controller.stop_reply()
            return 'reply_stopped'
        return 'noop'

    def execute_card_action(self, action_key: str) -> str:
        """Execute an explicit action on the visible card; strictly refuses blind overlay actions."""
        if self.deck.active_surface != 'card':
            return 'blocked_by_overlay'
        card = self.deck.current_card
        if card is None:
            return 'no_card'
        action = next((a for a in card.actions if a.key == action_key), None)
        if action is None:
            return 'ignored'
        aid = action.action_id
        meta = card.metadata
        if aid == 'authorize_confirm':
            configured = self._configured_roots_for_form()
            roots = (str(Path.cwd()),) if configured is None else configured
            self.controller.save_configuration_roots(shlex.join(roots), action_metadata=meta)
            self.deck.blur()
            return 'authorized'
        if aid == 'authorize_edit':
            self.deck.open_config_form(self._configured_roots_for_form(), action_metadata=meta)
            return 'editing_auth'
        if aid == 'authorize_cancel':
            cancel_fn = getattr(self.controller, 'cancel_authorization', None)
            if callable(cancel_fn):
                cancel_fn()
            else:
                self.controller.authorization_action = None
            self.deck.blur()
            return 'cancelled'
        if aid == 'external_input_fill':
            self.deck.open_external_input_form(card)
            return 'filling_external_input'
        if aid == 'proposal_apply':
            self.controller.apply_action(
                meta.get('action', 'start'),
                text=meta.get('text', ''),
                criteria=tuple(meta.get('criteria', ())),
                message_id=meta.get('message_id'),
                proposal_turn_id=meta.get('proposal_turn_id'),
            )
            self.deck.blur()
            return 'proposal_applied'
        if aid == 'retry_message':
            self.controller.retry_pending_message(meta['message_id'])
            self.deck.blur()
            return 'retried'
        if aid == 'resume_pending_reply':
            self.controller.resume_pending_reply()
            self.deck.blur()
            return 'reply_resumed'
        if aid == 'dismiss_message':
            self.controller.dismiss_pending_message(meta['message_id'])
            self.deck.blur()
            return 'dismissed'
        return 'noop'

    def submit_inline_form(self, text: str) -> str:
        form = self.deck.form
        if form is None:
            return 'no_form'
        value = text.strip()
        try:
            if form.kind == 'authorize_path':
                self.controller.save_configuration_roots(value, action_metadata=form.metadata)
            elif form.kind == 'external_input':
                if not value:
                    form.error = '请填写要补充的内容，或按 Esc 返回聊天。'
                    return 'validation_error'
                meta = form.metadata or {}
                self.controller.fulfill_external_input(meta['work_order_id'], meta['request_id'], value)
            elif form.kind == 'goal_input':
                if not value:
                    form.error = '研究目标不能为空，或按 Esc 取消。'
                    return 'validation_error'
                self.controller.goal(value)
        except Exception as error:
            form.error = str(error)
            return 'error'
        self.deck.form = None
        self.deck.focused = False
        return 'submitted'

    def submit_resume_selection(self) -> str:
        cid = self.deck.selected_resume_id()
        if not cid:
            return 'empty'
        self.deck.resume_items = []
        self.deck.focused = False
        self.controller.resume(cid)
        return 'resumed'

    def footer_hint_fragments(self, cols: int, *, rows: int = 30, newline_hint: str = '⌃J 换行') -> list[Fragment]:
        surface = self.deck.active_surface
        if surface == 'cleanup_gate':
            return [('class:state.danger', ' 正在等待清理回执确认 · 若远端失联可再按 Ctrl+C 保留未确认账本退出本地终端')]
        if surface == 'ctrl_c_bar':
            return [('class:state.warn', ' P 暂停研究 · Q 或再按 Ctrl+C 安全清理并退出 · Esc 继续')]
        if surface == 'help':
            return [('class:work.active', ' 按 Esc 或 ? 关闭快捷键提示')]
        if surface == 'resume_picker':
            return [('class:work.active', ' ↑↓ 选择历史会话 · Enter 打开 · Esc 取消')]
        if self.deck.focused and surface == 'card':
            return [('class:work.active', ' ◀▶ 切卡片 · Enter 确认 · E 修改目录 · D 跳过 · Esc 回输入框')]
        vm = self._cached_vm or self.view_model()
        items = [
            ('↵', '发送'),
            (newline_hint.split()[0], '换行'),
        ]
        if vm.queued_messages:
            items.append(('↑', f'改排队({vm.queued_messages})'))
        if vm.has_active_task:
            items.append(('^T', '折叠专家' if self.hud_expanded(rows) else '展开专家'))
            items.append(('^O', '检视台'))
        if self.deck.cards:
            items.append(('⇧Tab', f'待确认({len(self.deck.cards)})'))
        items.extend([('Esc', '停回复'), ('^C', '暂停/退出'), ('?', '快捷键')])

        out: list[Fragment] = [('', ' ')]
        used = 1
        for cap, desc in items:
            chunk_w = len(cap) + 1 + len(desc) * 2 + 2
            if used + chunk_w > cols and len(out) > 1:
                break
            out.append(('class:key.cap', cap))
            out.append(('class:key.desc', f' {desc}  '))
            used += chunk_w
        return out


def _render_entries(entries, width, expanded):
    """Static plain-text/AST export helper (preserves legacy symbol without Rich->ANSI)."""
    from plumb.cli.terminal_render import entry_title, public_message, tool_text

    chunks = []
    for entry in entries:
        chunks.append(entry_title(entry))
        if entry.kind == 'tool':
            chunks.append(tool_text(entry, expanded))
        else:
            body = (
                public_message(entry.text, streaming=entry.streaming)
                if entry.role == 'assistant' and entry.kind == 'message'
                and entry.content_format != 'plain_text'
                else entry.text
            )
            chunks.append(fragments_plain_text(render_markdown_lines(body, width)))
        chunks.append('')
    return '\n'.join(chunks)


class ChatUI:
    """Single-Application prompt_toolkit host over ChatUICore (Inline + In-Process Alt-Screen)."""

    SCROLLBACK_CHUNK_LINES = 120

    def __init__(self, controller):
        from prompt_toolkit.application import Application
        from prompt_toolkit.filters import Condition, has_focus
        from prompt_toolkit.key_binding import KeyBindings
        from prompt_toolkit.layout import ConditionalContainer, HSplit, Layout, VSplit, Window
        from prompt_toolkit.layout.controls import FormattedTextControl
        from prompt_toolkit.widgets import TextArea

        from plumb.cli.composer import Composer, completion_layout

        self.controller = controller
        self.core = ChatUICore(controller)
        self.core._nonblocking_render = True
        self.core.inspector._async_mode = True
        self._alt_screen_active = False
        self._csi_u = False
        self._stop_event = asyncio.Event()
        self._render_dirty = asyncio.Event()
        self._sub_stop: asyncio.Event | None = None
        self._sub_conv_id: str | None = None
        self._ui_action_busy = False
        self._inspector_preload_inflight: tuple | None = None
        self._lifecycle_poll_inflight = False
        self._cards_refresh_inflight = False
        self._last_exit_poll_at = 0.0
        self.terminal_lock = asyncio.Lock()

        self.composer = Composer(
            lambda: self.app.output.get_size().rows,
            experts_provider=lambda: self.controller.agents,
        )
        self.input = self.composer.area
        self.form_input = TextArea(
            height=1, multiline=False, prompt=[('class:work.active', '  ❯ ')], focus_on_click=True,
        )
        self.search_input = TextArea(
            height=1, multiline=False, prompt=[('class:work.active', '/ ')], focus_on_click=True,
        )

        def _sync_form_value(_buf):
            if self.core.deck.form is not None:
                self.core.deck.form.value = self.form_input.text

        def _sync_search_value(_buf):
            if self.core.inspector.searching:
                self.core.inspector.search_query = self.search_input.text

        self.form_input.buffer.on_text_changed += _sync_form_value
        self.search_input.buffer.on_text_changed += _sync_search_value

        # Dedicated focusable windows so focus & key-filter routing are 100% mutually exclusive
        self.deck_window = Window(
            FormattedTextControl(
                lambda: self.core.card_deck_fragments(self.app.output.get_size().columns),
                focusable=True,
                show_cursor=False,
            ),
            height=lambda: self.core.card_deck_height(self.app.output.get_size().columns),
            wrap_lines=False,
            always_hide_cursor=True,
        )
        self.drawer_nav_window = Window(
            self._make_mouse_control(self._drawer_nav_fragments, self._handle_nav_mouse, focusable=True),
            width=26,
            wrap_lines=False,
            always_hide_cursor=True,
        )
        self.drawer_detail_window = Window(
            self._make_mouse_control(self._drawer_detail_fragments, self._handle_detail_mouse, focusable=True),
            wrap_lines=False,
            always_hide_cursor=True,
        )

        self.composer_frame = self.composer.framed_container(
            get_mode_pill=self._mode_pill,
            get_right_pill=self._right_pill,
            get_cols=lambda: self.app.output.get_size().columns,
            is_tall=lambda: self.app.output.get_size().rows >= 28,
            is_focused=lambda: self.app.layout.has_focus(self.input),
        )

        self.app = Application(
            layout=Layout(
                self._build_layout(HSplit, VSplit, Window, FormattedTextControl, ConditionalContainer, Condition, completion_layout),
                focused_element=self.input,
            ),
            key_bindings=self._build_bindings(KeyBindings, has_focus, Condition),
            full_screen=False,
            mouse_support=Condition(lambda: self._alt_screen_active),
            erase_when_done=True,
            style=self.core.theme.pt_style(),
            color_depth=self.core.theme.pt_color_depth(),
        )
        self.app.ttimeoutlen, self.app.timeoutlen = 0.025, 0.2
        self.app.input = TerminalInput(self.app.input)
        self.composer.sync(controller.conversation)

    def _mode_pill(self) -> tuple[str, str]:
        vm = self.core._cached_vm or self.core.view_model()
        return vm.mode_label, vm.mode_style

    def _right_pill(self) -> tuple[str, str]:
        vm = self.core._cached_vm or self.core.view_model()
        if self.core.deck.cards and not self.core.deck.focused:
            return f'⇧Tab 待确认:{len(self.core.deck.cards)}', 'class:state.warn'
        if vm.queued_messages:
            return f'↑ 修改排队消息:{vm.queued_messages}', 'class:work.active'
        return '', ''

    def _build_layout(self, HSplit, VSplit, Window, FormattedTextControl, ConditionalContainer, Condition, completion_layout):
        in_inline = Condition(lambda: not self.core.inspector.open)
        in_drawer = Condition(lambda: self.core.inspector.open)
        in_form = Condition(lambda: self.core.deck.active_surface == 'form')
        in_search = Condition(lambda: self.core.inspector.open and self.core.inspector.searching)
        in_inline_completion = Condition(lambda: (
            not self.core.inspector.open
            and self.input.buffer.complete_state is not None
            and bool(self.input.buffer.complete_state.completions)
        ))

        inline_body = ConditionalContainer(
            HSplit([
                Window(
                    FormattedTextControl(self.core.live_tail_fragments),
                    height=self.core.live_tail_height,
                    wrap_lines=False,
                    always_hide_cursor=True,
                ),
                self.deck_window,
                ConditionalContainer(self.form_input, filter=in_form),
                Window(
                    FormattedTextControl(lambda: self.core.hud_fragments(
                        self.app.output.get_size().columns, self.app.output.get_size().rows,
                    )),
                    height=lambda: self.core.hud_height(self.app.output.get_size().rows),
                    wrap_lines=False,
                    always_hide_cursor=True,
                ),
            ]),
            filter=in_inline,
        )

        drawer_body = ConditionalContainer(
            HSplit([
                Window(
                    FormattedTextControl(lambda: self.core.inspector.render_header_line(
                        self.core._cached_vm or self.core.view_model(),
                        self.app.output.get_size().columns,
                    )),
                    height=1,
                ),
                VSplit([
                    self.drawer_nav_window,
                    Window(width=1, char='│', style='class:frame.border.active'),
                    self.drawer_detail_window,
                ]),
                ConditionalContainer(self.search_input, filter=in_search),
            ]),
            filter=in_drawer,
        )

        footer = Window(
            FormattedTextControl(self._footer_fragments),
            height=1,
            wrap_lines=False,
            always_hide_cursor=True,
        )

        return completion_layout(HSplit([
            inline_body,
            drawer_body,
            self.composer_frame,
            footer,
            ConditionalContainer(Window(height=5, always_hide_cursor=True), filter=in_inline_completion),
        ]))

    def _drawer_viewport_rows(self) -> int:
        size = self.app.output.get_size()
        chrome = 2 if size.rows >= 28 else 1
        composer_rows = self.composer._height() + chrome
        search_rows = 1 if self.core.inspector.searching else 0
        return max(4, size.rows - composer_rows - search_rows - 2)

    def _drawer_nav_fragments(self) -> list[Fragment]:
        size = self.app.output.get_size()
        rows = self._drawer_viewport_rows()
        self.core.inspector.refresh(detail_width=max(24, size.columns - 29))
        self._maybe_schedule_inspector_preload()
        return flatten_fragment_lines(self.core.inspector.render_nav_lines(26, rows))

    def _drawer_detail_fragments(self) -> list[Fragment]:
        size = self.app.output.get_size()
        rows = self._drawer_viewport_rows()
        self.core.inspector.refresh(detail_width=max(24, size.columns - 29))
        self._maybe_schedule_inspector_preload()
        return flatten_fragment_lines(self.core.inspector.viewport.visible_slice(rows))

    def _make_mouse_control(self, text_fn, mouse_cb, *, focusable: bool = False):
        from prompt_toolkit.layout.controls import FormattedTextControl

        class _MouseFormattedControl(FormattedTextControl):
            def mouse_handler(self, mouse_event):
                return mouse_cb(mouse_event)

        return _MouseFormattedControl(text_fn, focusable=focusable, show_cursor=False)

    def _handle_nav_mouse(self, mouse_event):
        from prompt_toolkit.mouse_events import MouseEventType

        if mouse_event.event_type == MouseEventType.SCROLL_UP:
            self.core.inspector.move_nav(-1)
            self.app.invalidate()
        elif mouse_event.event_type == MouseEventType.SCROLL_DOWN:
            self.core.inspector.move_nav(1)
            self.app.invalidate()
        elif mouse_event.event_type == MouseEventType.MOUSE_UP:
            self.core.inspector.focus_pane = 'nav'
            self.app.layout.focus(self.drawer_nav_window)
            self._select_nav_row(mouse_event.position.y)
            self.app.invalidate()
        return None

    def _select_nav_row(self, row: int) -> None:
        self.core.inspector.select_nav_row(row)

    def _handle_detail_mouse(self, mouse_event):
        from prompt_toolkit.mouse_events import MouseEventType

        rows = self._drawer_viewport_rows()
        if mouse_event.event_type == MouseEventType.SCROLL_UP:
            self.core.inspector.viewport.scroll(-3, rows)
            self.app.invalidate()
        elif mouse_event.event_type == MouseEventType.SCROLL_DOWN:
            self.core.inspector.viewport.scroll(3, rows)
            self.app.invalidate()
        elif mouse_event.event_type == MouseEventType.MOUSE_UP:
            self.core.inspector.focus_pane = 'detail'
            self.app.layout.focus(self.drawer_detail_window)
            self.core.inspector.viewport.following = False
            abs_line = self.core.inspector.viewport.scroll_top + mouse_event.position.y
            self.core.inspector.viewport.cursor = max(
                0, min(max(0, len(self.core.inspector.viewport.lines) - 1), abs_line),
            )
            self.app.invalidate()
        return None

    def _footer_fragments(self) -> list[Fragment]:
        size = self.app.output.get_size()
        if self.core.inspector.open:
            return self.core.inspector.render_footer_hint(size.columns)
        return self.core.footer_hint_fragments(
            size.columns, rows=size.rows, newline_hint=self.composer.newline_hint(),
        )

    def _focus_drawer_pane(self) -> None:
        pane = self.core.inspector.focus_pane
        if pane == 'nav':
            self.app.layout.focus(self.drawer_nav_window)
        elif pane == 'detail':
            self.app.layout.focus(self.drawer_detail_window)
        else:
            self.app.layout.focus(self.input)

    def _toggle_inspector(self, *, section: str = 'experts') -> None:
        if self.core.inspector.open:
            self._close_inspector()
        else:
            self._open_inspector(section=section)

    def _open_inspector(self, *, section: str = 'experts') -> None:
        self.core.inspector.open_drawer(section=section)
        if not self._alt_screen_active:
            self._alt_screen_active = True
            self.app.renderer.erase(leave_alternate_screen=False)
            self.app.output.write_raw(BEGIN_SYNC + ENTER_ALT_SCREEN + END_SYNC)
            self.app.output.flush()
            self.app.renderer.full_screen = True
            self.app.renderer.reset()
        self._focus_drawer_pane()
        self.app.invalidate()

    def _close_inspector(self) -> None:
        self.core.inspector.close_drawer()
        if self._alt_screen_active:
            self._alt_screen_active = False
            self.app.renderer.erase(leave_alternate_screen=False)
            self.app.output.write_raw(BEGIN_SYNC + LEAVE_ALT_SCREEN + END_SYNC)
            self.app.output.flush()
            self.app.renderer.full_screen = False
            self.app.renderer.reset()
        self.app.layout.focus(self.input)
        self.app.invalidate()

    def _sync_focus_for_deck(self) -> None:
        if self.core.deck.active_surface == 'form':
            self.form_input.text = self.core.deck.form.value
            self.form_input.buffer.cursor_position = len(self.form_input.text)
            self.app.layout.focus(self.form_input)
        elif self.core.deck.focused:
            self.app.layout.focus(self.deck_window)
        else:
            self.app.layout.focus(self.input)

    def _signal_subscription_switch(self) -> None:
        conv_id = (self.controller.conversation or {}).get('conversation_id')
        if conv_id != self._sub_conv_id and self._sub_stop is not None:
            self._sub_stop.set()

    def _build_bindings(self, KeyBindings, has_focus, Condition):
        kb = KeyBindings()
        # Strictly mutually exclusive prompt_toolkit Filters (NEVER Python `not Filter`!)
        in_input = has_focus(self.input)
        in_form = has_focus(self.form_input)
        in_search = has_focus(self.search_input)
        in_deck = has_focus(self.deck_window)
        in_drawer = has_focus(self.drawer_nav_window) | has_focus(self.drawer_detail_window)

        # Global modern keymap (zero F-keys, zero Emacs Ctrl+A/E/K/U/W collisions!)
        @kb.add('c-t')
        def _toggle_hud(event):
            if not self.core.inspector.open:
                self.core.toggle_hud_gear(self.app.output.get_size().rows)
                self.app.invalidate()

        @kb.add('c-o')
        @kb.add('c-g')
        def _toggle_drawer(event):
            self._toggle_inspector()

        @kb.add('s-tab')
        def _shift_tab(event):
            if (
                not self.core.inspector.open
                and self.app.layout.has_focus(self.input)
                and self.input.buffer.complete_state is not None
                and self.input.buffer.complete_state.completions
            ):
                self.input.buffer.complete_previous()
                self.app.invalidate()
                return
            if self.core.inspector.open:
                self.core.inspector.cycle_focus(reverse=True)
                self._focus_drawer_pane()
                self.app.invalidate()
                return
            if self.core.deck.focused:
                self.core.deck.blur()
                self.app.layout.focus(self.input)
            elif self.core.deck.focus_deck():
                self._sync_focus_for_deck()
            self.app.invalidate()

        @kb.add('tab')
        def _tab(event):
            if self.core.inspector.open:
                if self.app.layout.has_focus(self.input) and self.composer.complete():
                    return
                self.core.inspector.cycle_focus()
                self._focus_drawer_pane()
                self.app.invalidate()
                return
            if self.app.layout.has_focus(self.input):
                self.composer.complete()
                self.app.invalidate()

        @kb.add('c-c')
        def _ctrl_c(event):
            if self._alt_screen_active:
                self._close_inspector()
            try:
                if self.core.deck.cleanup_gate_active or self.controller.exiting:
                    self.controller.detach_local_exit()
                    self._trigger_app_exit()
                    return
                if self.core.deck.ctrl_c_open:
                    self._start_async_exit_cleanup(source='keyboard_interrupt')
                    return
                self.core.handle_ctrl_c()
            except Exception as error:
                self.controller.notice(str(error))
            self._sync_focus_for_deck()
            self._render_dirty.set()
            self.app.invalidate()

        @kb.add('c-d')
        def _ctrl_d(event):
            if self.composer.is_empty and self.app.layout.has_focus(self.input):
                if self._alt_screen_active:
                    self._close_inspector()
                try:
                    self._start_async_exit_cleanup(source='keyboard_eof')
                except Exception as error:
                    self.controller.notice(str(error))
                self._sync_focus_for_deck()
                self._render_dirty.set()
                self.app.invalidate()

        @kb.add('escape')
        def _esc(event):
            was_open = self.core.inspector.open
            if not was_open and not self.core.deck.visible and self.controller.dialogue.working:
                if not self.composer.escape():
                    self._spawn_bg_action(
                        '正在停止当前回复',
                        self.controller.stop_reply,
                        exclusive=False,
                    )
                    return
            outcome = self.core.handle_escape(composer=self.composer)
            if was_open and outcome == 'drawer_closed':
                self._close_inspector()
            elif was_open and outcome in ('search_closed', 'preview_closed'):
                self.core.inspector.focus_pane = 'detail'
                self.app.layout.focus(self.drawer_detail_window)
                self.app.invalidate()
            else:
                self._sync_focus_for_deck()
                self.app.invalidate()

        # Composer bindings
        @kb.add('enter', filter=in_input)
        def _enter_submit(event):
            self._submit_composer()

        @kb.add('escape', 'enter', filter=in_input)
        @kb.add('c-j', filter=in_input)
        def _newline(event):
            self.input.buffer.insert_text('\n')

        @kb.add('up', filter=in_input)
        def _up_empty(event):
            if self.composer.is_empty:
                queued = self.controller.queued_messages()
                if queued:
                    try:
                        self.composer.edit(queued[-1])
                    except Exception as error:
                        self.controller.notice(str(error))
                    self.app.invalidate()
                    return
                if not self.core.inspector.open and self.core.deck.focus_deck():
                    self._sync_focus_for_deck()
                    self.app.invalidate()
                    return
            self.input.buffer.auto_up()

        @kb.add('c-k', filter=in_input & Condition(lambda: self.composer.edit_id is not None))
        def _withdraw_queued_msg(event):
            # Explicit Ctrl+K when editing a queued message withdraws it (normal editing keeps native Emacs kill-line)
            edit_id = self.composer.edit_id
            if not edit_id:
                return
            self._spawn_bg_action(
                '正在撤回排队消息',
                self.controller.withdraw_queued,
                edit_id,
                on_success=lambda _res: self.composer.cancel_edit(),
            )

        @kb.add('?', filter=in_input)
        def _help_or_qmark(event):
            if self.composer.is_empty and not self.core.inspector.open:
                self.core.deck.toggle_help()
                self._sync_focus_for_deck()
                self.app.invalidate()
            else:
                self.input.buffer.insert_text('?')

        @kb.add('c-p', filter=in_input)
        def _hist_prev(event):
            self.input.buffer.history_backward()

        @kb.add('c-n', filter=in_input)
        def _hist_next(event):
            self.input.buffer.history_forward()

        # CardDeck / Overlay bindings (focus is strictly on self.deck_window; zero blind actions!)
        @kb.add('?', filter=in_deck)
        def _deck_close_help(event):
            if self.core.deck.active_surface == 'help':
                self.core.deck.toggle_help()
                self.app.layout.focus(self.input)
                self.app.invalidate()

        @kb.add('p', filter=in_deck)
        @kb.add('P', filter=in_deck)
        def _deck_pause(event):
            if self.core.deck.active_surface == 'ctrl_c_bar':
                self.core.deck.ctrl_c_open = False
                self.core.deck.focused = False
                self.app.layout.focus(self.input)
                self._spawn_bg_action(
                    '正在请求暂停并核对环境清理',
                    lambda: self.controller.pause(source='keyboard_pause'),
                    exclusive=False,
                )

        @kb.add('q', filter=in_deck)
        @kb.add('Q', filter=in_deck)
        def _deck_quit(event):
            if self.core.deck.active_surface == 'ctrl_c_bar':
                self._start_async_exit_cleanup(source='keyboard_interrupt')

        @kb.add('left', filter=in_deck)
        def _deck_prev(event):
            if self.core.deck.active_surface == 'card':
                self.core.deck.prev_card()
                self.app.invalidate()

        @kb.add('right', filter=in_deck)
        def _deck_next(event):
            if self.core.deck.active_surface == 'card':
                self.core.deck.next_card()
                self.app.invalidate()

        @kb.add('up', filter=in_deck)
        def _deck_up(event):
            if self.core.deck.active_surface == 'resume_picker':
                self.core.deck.move_resume(-1)
                self.app.invalidate()

        @kb.add('down', filter=in_deck)
        def _deck_down(event):
            if self.core.deck.active_surface == 'resume_picker':
                self.core.deck.move_resume(1)
            else:
                self.core.deck.blur()
                self.app.layout.focus(self.input)
            self.app.invalidate()

        @kb.add('enter', filter=in_deck)
        def _deck_enter(event):
            surface = self.core.deck.active_surface
            if surface == 'resume_picker':
                if self._ui_action_busy:
                    self.controller.notice(f'正在处理：{self.core.ui_busy_label or "上一项操作"}，请稍候…')
                    self._render_dirty.set()
                    self.app.invalidate()
                    return
                cid = self.core.deck.selected_resume_id()
                self.core.deck.resume_items = []
                self.core.deck.focused = False
                self.app.layout.focus(self.input)
                if not cid:
                    self.app.invalidate()
                    return
                if self._sub_stop is not None:
                    self._sub_stop.set()
                self._spawn_bg_action(
                    '正在打开历史会话',
                    self.controller.resume,
                    cid,
                )
                return
            if surface == 'card':
                self._dispatch_card_key('enter')
                return

        @kb.add('e', filter=in_deck)
        @kb.add('E', filter=in_deck)
        def _deck_edit(event):
            if self.core.deck.active_surface == 'card':
                self._dispatch_card_key('e')

        @kb.add('d', filter=in_deck)
        @kb.add('D', filter=in_deck)
        def _deck_dismiss(event):
            if self.core.deck.active_surface == 'card':
                self._dispatch_card_key('d')

        # Inline form submission (focus strictly on self.form_input)
        @kb.add('enter', filter=in_form)
        def _form_submit(event):
            form = self.core.deck.form
            if form is None:
                return
            raw_text = self.form_input.text
            value = raw_text.strip()
            if form.kind == 'external_input' and not value:
                form.error = '请填写要补充的内容，或按 Esc 返回聊天。'
                self._render_dirty.set()
                self.app.invalidate()
                return
            if form.kind == 'goal_input' and not value:
                form.error = '研究目标不能为空，或按 Esc 取消。'
                self._render_dirty.set()
                self.app.invalidate()
                return
            self._spawn_bg_action(
                '正在提交表单配置',
                self.core.submit_inline_form,
                raw_text,
                on_success=lambda outcome: (
                    setattr(self.form_input, 'text', '') if outcome == 'submitted' else None
                ),
            )

        # Search input submission (focus strictly on self.search_input; NEVER hijacked by in_drawer!)
        @kb.add('enter', filter=in_search)
        def _search_submit(event):
            query = self.search_input.text
            self.core.inspector.search_query = query
            found = self.core.inspector.viewport.find(query)
            if query.strip() and not found:
                self.core.inspector.status_message = f'未找到：{query.strip()}'
            else:
                self.core.inspector.status_message = ''
            self.core.inspector.searching = False
            self.core.inspector.focus_pane = 'detail'
            self.app.layout.focus(self.drawer_detail_window)
            self.app.invalidate()

        # Inspector Drawer navigation bindings (strictly active ONLY on nav/detail windows!)
        @kb.add('up', filter=in_drawer)
        def _drawer_up(event):
            self.core.inspector.status_message = ''
            if self.app.layout.has_focus(self.drawer_nav_window):
                self.core.inspector.move_nav(-1)
            else:
                self.core.inspector.viewport.move(-1)
            self.app.invalidate()

        @kb.add('down', filter=in_drawer)
        def _drawer_down(event):
            self.core.inspector.status_message = ''
            if self.app.layout.has_focus(self.drawer_nav_window):
                self.core.inspector.move_nav(1)
            else:
                self.core.inspector.viewport.move(1)
            self.app.invalidate()

        @kb.add('pageup', filter=in_drawer)
        def _drawer_pgup(event):
            self.core.inspector.status_message = ''
            self.core.inspector.viewport.scroll(-self._drawer_viewport_rows(), self._drawer_viewport_rows())
            self.app.invalidate()

        @kb.add('pagedown', filter=in_drawer)
        def _drawer_pgdn(event):
            self.core.inspector.status_message = ''
            self.core.inspector.viewport.scroll(self._drawer_viewport_rows(), self._drawer_viewport_rows())
            self.app.invalidate()

        @kb.add('enter', filter=in_drawer)
        def _drawer_enter(event):
            insp = self.core.inspector
            block = insp.viewport.current_block if insp.focus_pane != 'nav' and insp.section != 'report' else None
            arts = (block or {}).get('artifacts') if block and not block.get('expandable') else None
            if arts and len(arts) == 1:
                insp.status_message = '正在读取产物内容…'
                self.app.invalidate()
                self._spawn_bg_action(
                    '正在读取产物内容',
                    insp.open_artifact,
                    arts[0],
                    exclusive=False,
                    on_finally=lambda: self._focus_drawer_pane(),
                )
                return
            insp.activate_current()
            self._focus_drawer_pane()
            self.app.invalidate()

        @kb.add('/', filter=in_drawer)
        def _drawer_search(event):
            self.core.inspector.status_message = ''
            self.core.inspector.searching = True
            self.search_input.text = self.core.inspector.search_query
            self.search_input.buffer.cursor_position = len(self.search_input.text)
            self.app.layout.focus(self.search_input)
            self.app.invalidate()

        @kb.add('n', filter=in_drawer)
        def _drawer_next(event):
            query = self.core.inspector.search_query
            found = self.core.inspector.viewport.find(query, backward=False)
            self.core.inspector.status_message = f'未找到：{query.strip()}' if (query.strip() and not found) else ''
            self.app.invalidate()

        @kb.add('N', filter=in_drawer)
        def _drawer_prev(event):
            query = self.core.inspector.search_query
            found = self.core.inspector.viewport.find(query, backward=True)
            self.core.inspector.status_message = f'未找到：{query.strip()}' if (query.strip() and not found) else ''
            self.app.invalidate()

        @kb.add('r', filter=in_drawer)
        def _drawer_retry_pub(event):
            if self.core.inspector.section == 'report':
                self.core.inspector.trigger_retry_publication()
                self.app.invalidate()

        @kb.add('c', filter=in_drawer)
        def _drawer_copy(event):
            osc_queue: list[str] = []
            self.core.inspector.status_message = '正在写入剪贴板…'
            self.app.invalidate()

            def _flush_osc():
                for seq in osc_queue:
                    self.app.output.write_raw(seq)
                if osc_queue:
                    self.app.output.flush()

            self._spawn_bg_action(
                '正在写入剪贴板',
                lambda: self.core.inspector.copy_selected(write_osc52=osc_queue.append),
                exclusive=False,
                on_finally=_flush_osc,
            )

        @kb.add('x', filter=in_drawer)
        def _drawer_export(event):
            self.core.inspector.status_message = '正在导出文件…'
            self.app.invalidate()
            self._spawn_bg_action(
                '正在导出文件',
                self.core.inspector.export_selected,
                exclusive=False,
            )

        @kb.add('a', filter=in_drawer)
        @kb.add('e', filter=in_drawer)
        def _drawer_artifacts(event):
            self.core.inspector.select_section('artifacts')
            self.app.invalidate()

        @kb.add('home', filter=in_drawer)
        def _drawer_home(event):
            self.core.inspector.status_message = ''
            self.core.inspector.viewport.following = False
            self.core.inspector.viewport.cursor = 0
            self.core.inspector.viewport.scroll_top = 0
            self.app.invalidate()

        @kb.add('end', filter=in_drawer)
        def _drawer_end(event):
            self.core.inspector.status_message = ''
            self.core.inspector.viewport.latest()
            self.app.invalidate()

        return kb

    def _create_bg_task(self, coro) -> None:
        create = getattr(self.app, 'create_background_task', None)
        if callable(create):
            create(coro)
        else:
            asyncio.create_task(coro)

    def _trigger_app_exit(self) -> None:
        self._stop_event.set()
        if self._sub_stop is not None:
            self._sub_stop.set()
        if self._alt_screen_active:
            self._close_inspector()
        if not getattr(self.app, 'is_done', False):
            exit_fn = getattr(self.app, 'exit', None)
            if callable(exit_fn):
                exit_fn(result=self.controller.exit_code)

    def _post_ui_mutation(self) -> None:
        self._signal_subscription_switch()
        self.core.sync_view_requests()
        if self.core.inspector._async_loading_key is None:
            self._inspector_preload_inflight = None
        if self.core.inspector.open and not self._alt_screen_active:
            self._open_inspector(section=self.core.inspector.section)
        elif self.core.inspector.open and self._alt_screen_active:
            self._focus_drawer_pane()
        elif not self.core.inspector.open and self._alt_screen_active:
            self._close_inspector()
        if not self.core.inspector.open:
            self._sync_focus_for_deck()
        self._render_dirty.set()
        self.app.invalidate()
        if self.controller.ready_to_exit:
            self._trigger_app_exit()

    def _spawn_bg_action(
        self,
        label: str,
        fn,
        *args,
        on_success=None,
        on_error=None,
        on_finally=None,
        exclusive: bool = True,
    ) -> bool:
        if exclusive and self._ui_action_busy:
            self.controller.notice(f'正在处理：{self.core.ui_busy_label or "上一项操作"}，请稍候…')
            self._render_dirty.set()
            self.app.invalidate()
            return False
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            try:
                res = fn(*args)
                if on_success is not None:
                    on_success(res)
            except Exception as error:
                if on_error is not None:
                    on_error(error)
                else:
                    self.controller.notice(str(error))
            finally:
                if on_finally is not None:
                    on_finally()
                self._post_ui_mutation()
            return True

        if exclusive:
            self._ui_action_busy = True
            self.core.ui_busy_label = label
            self._render_dirty.set()
            self.app.invalidate()

        async def _runner():
            try:
                res = await asyncio.to_thread(fn, *args)
                if on_success is not None:
                    on_success(res)
            except Exception as error:
                if on_error is not None:
                    on_error(error)
                else:
                    self.controller.notice(str(error))
            finally:
                if exclusive:
                    self._ui_action_busy = False
                    self.core.ui_busy_label = ''
                if on_finally is not None:
                    on_finally()
                self._post_ui_mutation()

        self._create_bg_task(_runner())
        return True

    def _start_async_exit_cleanup(self, *, source: str = 'keyboard_interrupt') -> None:
        self.core.deck.enter_cleanup_gate()
        self.core.inspector.close_drawer()
        self._sync_focus_for_deck()
        self._render_dirty.set()
        self.app.invalidate()
        self._spawn_bg_action(
            '正在请求停止并核对远端清理回执',
            lambda: self.controller.exit(source=source),
            exclusive=False,
        )

    def _dispatch_card_key(self, action_key: str) -> None:
        card = self.core.deck.current_card
        action = next((a for a in (card.actions if card else ()) if a.key == action_key), None)
        aid = action.action_id if action else ''
        if aid in ('authorize_edit', 'authorize_cancel', 'external_input_fill', ''):
            try:
                outcome = self.core.execute_card_action(action_key)
                if outcome in ('editing_auth', 'filling_external_input'):
                    self._sync_focus_for_deck()
                else:
                    self.app.layout.focus(self.input)
            except Exception as error:
                self.controller.notice(str(error))
                self.app.layout.focus(self.input)
            self._post_ui_mutation()
            return
        if self._ui_action_busy:
            self.controller.notice(f'正在处理：{self.core.ui_busy_label or "上一项操作"}，请稍候…')
            self._render_dirty.set()
            self.app.invalidate()
            return
        self._spawn_bg_action(
            '正在执行卡片操作',
            self.core.execute_card_action,
            action_key,
            on_finally=lambda: (
                self._sync_focus_for_deck()
                if self.core.deck.active_surface == 'form'
                else self.app.layout.focus(self.input)
            ),
        )

    def _maybe_schedule_inspector_preload(self) -> None:
        req = self.core.inspector.needs_background_load()
        if req is None or req == self._inspector_preload_inflight:
            return
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            self.core.inspector.preload_in_background(req)
            return
        self._inspector_preload_inflight = req
        self.core.inspector._async_loading_key = req

        async def _preload():
            try:
                await asyncio.to_thread(self.core.inspector.preload_in_background, req)
            except Exception as error:
                self.core.inspector.status_message = f'后台加载失败：{error}'
            finally:
                if self._inspector_preload_inflight == req:
                    self._inspector_preload_inflight = None
                if self.core.inspector._async_loading_key == req:
                    self.core.inspector._async_loading_key = None
                self.core.inspector._refresh_cache_key = None
                self._render_dirty.set()
                self.app.invalidate()

        self._create_bg_task(_preload())

    def _submit_composer(self) -> None:
        if self.composer.select_completion():
            return
        text = self.input.text
        stripped = text.strip()
        # Fast UI-only commands run pure in-memory without touching _io_lock or SQLite on the asyncio loop
        if not self.composer.edit_id and stripped in ('/config', '/report', '/inspect', '/goal'):
            fast_fn = getattr(self.controller, 'try_fast_ui_command', None)
            if callable(fast_fn):
                try:
                    handled = fast_fn(stripped, allow_switch=not self._ui_action_busy)
                except Exception as error:
                    self.controller.notice(str(error))
                    self._post_ui_mutation()
                    return
                if handled:
                    self.composer.accepted()
                    self._post_ui_mutation()
                    return
        if self._ui_action_busy:
            self.controller.notice(f'正在处理：{self.core.ui_busy_label or "上一项操作"}，请稍候…')
            self._render_dirty.set()
            self.app.invalidate()
            return
        if not self.composer.edit_id and (stripped.startswith('/resume ') or stripped.startswith('/new')):
            if self._sub_stop is not None:
                self._sub_stop.set()
        prior_ack = self.controller.message_ack_count
        prior_keys = self.controller.transcript.user_keys()
        edit_id = self.composer.edit_id
        self.composer.accepted()

        def _do_submit():
            if edit_id:
                return self.controller.edit_queued(edit_id, text)
            return self.controller.submit(text)

        def _on_err(error):
            saved = (
                self.controller.message_ack_count != prior_ack
                or bool(self.controller.transcript.user_keys() - prior_keys)
            )
            if not saved and not self.input.text:
                self.input.text = text
                self.input.buffer.cursor_position = len(self.input.text)
            prefix = '消息已保存，但后续动作未完成：' if saved else ''
            self.controller.notice(prefix + str(error))

        label = '正在打开历史会话' if stripped.startswith('/resume') else '正在处理请求'
        self._spawn_bg_action(label, _do_submit, on_error=_on_err)

    async def _write_scrollback_chunk(self, chunk_lines: list[FragmentLine]) -> None:
        from prompt_toolkit.renderer import print_formatted_text

        fragments = flatten_fragment_lines(chunk_lines)
        if not fragments or not fragments[-1][1].endswith('\n'):
            fragments.append(('', '\n'))
        async with self.terminal_lock:
            sync_opened = False
            try:
                self.app.output.write_raw(BEGIN_SYNC)
                sync_opened = True
                self.app.renderer.erase(leave_alternate_screen=False)
                print_formatted_text(
                    self.app.output,
                    fragments,
                    self.app.style,
                    color_depth=self.app.color_depth,
                )
                self.app.renderer.reset()
                if not self.app.is_done:
                    self.app._redraw()
            except BlockingIOError:
                await asyncio.sleep(0.01)
            finally:
                if sync_opened:
                    try:
                        self.app.output.write_raw(END_SYNC)
                        self.app.output.flush()
                    except BlockingIOError:
                        pass

    async def _write_scrollback_sync(self, lines: list[FragmentLine]) -> None:
        if not lines or self._alt_screen_active:
            return
        step = max(1, int(self.SCROLLBACK_CHUNK_LINES))
        if len(lines) <= step:
            await self._write_scrollback_chunk(lines)
            return
        for start in range(0, len(lines), step):
            if self._stop_event.is_set() or self._alt_screen_active:
                break
            await self._write_scrollback_chunk(lines[start:start + step])
            if start + step < len(lines):
                await asyncio.sleep(0)

    def _initial_cursor_for(self, _service, conv_id: str) -> UpdateCursor:
        # Use repo_version=0 when unsynced so the initial batch never drops transactions in the
        # 0-250ms post() window; reuse the exact synced repo_version right after _open() so
        # /resume does not immediately re-run a duplicate full _poll_research() pass.
        synced_ver_fn = getattr(self.controller, 'synced_repo_version_for', None)
        repo_ver = int(synced_ver_fn(conv_id)) if callable(synced_ver_fn) else 0
        return UpdateCursor(
            repo_version=repo_ver,
            conversation_id=conv_id,
            task_id=self.controller.task_id,
            dialogue_cursors=self.controller.dialogue.cursors,
            research_cursors=self.controller.cursors,
        )

    async def _event_stream_loop(self) -> None:
        """Consume PlumbService.async_subscribe_updates (zero 0.5s polling) with instant switch support."""
        while not self._stop_event.is_set():
            conv = self.controller.conversation
            service = self.controller.terminal._service()
            sub_fn = getattr(service, 'async_subscribe_updates', None)
            if conv is not None and callable(sub_fn):
                conv_id = conv['conversation_id']
                sub_stop = asyncio.Event()
                self._sub_stop = sub_stop
                self._sub_conv_id = conv_id
                init_cursor = self._initial_cursor_for(service, conv_id)
                try:
                    async for batch in sub_fn(
                        conv_id, cursor=init_cursor, poll_fallback_s=0.35, stop_event=sub_stop,
                    ):
                        if self._stop_event.is_set() or sub_stop.is_set():
                            break
                        if self.controller.conversation is None or self.controller.conversation['conversation_id'] != conv_id:
                            break
                        await asyncio.to_thread(self.controller.apply_delta_batch, batch)
                        self._render_dirty.set()
                except Exception:
                    await asyncio.to_thread(self.controller.poll)
                    self._render_dirty.set()
                    await asyncio.sleep(0.25)
                finally:
                    if self._sub_stop is sub_stop:
                        self._sub_stop = None
            else:
                await asyncio.to_thread(self.controller.poll)
                self._render_dirty.set()
                await asyncio.sleep(0.25)

    def _needs_lifecycle_poll(self) -> bool:
        ctrl = self.controller
        if getattr(ctrl, '_exit_cleanup_inflight', False):
            return False
        if ctrl.worker is not None and ctrl.done.is_set():
            return True
        if ctrl.dialogue.working and ctrl.dialogue.done.is_set():
            return True
        if ctrl.exiting and not getattr(ctrl, 'force_detached_exit', False):
            return (time.monotonic() - self._last_exit_poll_at) >= 0.25
        if (
            ctrl.conversation
            and ctrl.conversation.get('pending_reply')
            and not ctrl.dialogue.working
            and not ctrl.dialogue.reply_paused
            and not ctrl.dialogue.retry_required
            and time.monotonic() >= ctrl.dialogue.next_attempt
        ):
            return True
        return False

    def _schedule_lifecycle_poll(self) -> None:
        if self._lifecycle_poll_inflight or not self._needs_lifecycle_poll():
            return
        self._lifecycle_poll_inflight = True
        if self.controller.exiting:
            self._last_exit_poll_at = time.monotonic()
        poll_fn = getattr(self.controller, 'try_poll', self.controller.poll)

        async def _poll_bg():
            try:
                res = await asyncio.to_thread(poll_fn)
                if res is not False:
                    self._render_dirty.set()
                    self.app.invalidate()
            except Exception:
                pass
            finally:
                self._lifecycle_poll_inflight = False
                if self.controller.ready_to_exit:
                    self._trigger_app_exit()

        self._create_bg_task(_poll_bg())

    def _schedule_cards_refresh_if_stale(self) -> None:
        stale_fn = getattr(self.controller, 'pending_cards_stale', None)
        refresh_fn = getattr(self.controller, 'refresh_pending_cards', None)
        if self._cards_refresh_inflight or not callable(stale_fn) or not callable(refresh_fn) or not stale_fn():
            return
        self._cards_refresh_inflight = True

        async def _cards_bg():
            try:
                before = getattr(self.controller, '_cached_pending_cards', ())
                after = await asyncio.to_thread(refresh_fn)
                if after != before:
                    self._render_dirty.set()
                    self.app.invalidate()
            except Exception:
                pass
            finally:
                self._cards_refresh_inflight = False

        self._create_bg_task(_cards_bg())

    def _needs_spinner_tick(self) -> bool:
        ctrl = self.controller
        if self._ui_action_busy or self.core.ui_busy_label:
            return True
        if ctrl.working or ctrl.dialogue.working or ctrl.exiting:
            return True
        if self.core.deck.cleanup_gate_active:
            return True
        status = (ctrl.state or {}).get('status')
        if status in ('running', 'pausing', 'cancelling'):
            return True
        return self._needs_lifecycle_poll()

    async def _frame_coalesce_loop(self) -> None:
        """16ms (60fps) frame coalescer driving synchronized commits, lifecycle joins & smooth spinner."""
        while not self._stop_event.is_set():
            try:
                if self._needs_spinner_tick():
                    try:
                        await asyncio.wait_for(self._render_dirty.wait(), timeout=self.core.SPINNER_TICK_S)
                    except TimeoutError:
                        pass
                else:
                    await self._render_dirty.wait()
                self._render_dirty.clear()
                self._signal_subscription_switch()
                self._schedule_lifecycle_poll()
                self._schedule_cards_refresh_if_stale()
                size = self.app.output.get_size()
                commits = self.core.collect_scrollback_and_tail(cols=size.columns, rows=size.rows)
                if commits:
                    await self._write_scrollback_sync(commits)
                if self.core.inspector.open and not self._alt_screen_active:
                    self._open_inspector(section=self.core.inspector.section)
                elif not self.core.inspector.open and self._alt_screen_active:
                    self._close_inspector()
                if (
                    not self.core.inspector.open
                    and self.app.layout.has_focus(self.deck_window)
                    and not self.core.deck.focused
                ):
                    self.app.layout.focus(self.input)
                if self.app.layout.has_focus(self.form_input) and self.core.deck.active_surface != 'form':
                    self.app.layout.focus(self.input)
                if self.app.layout.has_focus(self.search_input) and not (
                    self.core.inspector.open and self.core.inspector.searching
                ):
                    self.app.layout.focus(self.input)
                self.composer.sync(self.controller.conversation)
                self.app.invalidate()
            except asyncio.CancelledError:
                raise
            except Exception as error:
                try:
                    self.controller.notice(f'界面渲染异常已隔离：{error}')
                    self.app.invalidate()
                except Exception:
                    pass
            if self.controller.ready_to_exit:
                self._trigger_app_exit()
                return
            await asyncio.sleep(self.core.FRAME_BUDGET_S)

    def _print_startup_banner_once(self) -> None:
        from prompt_toolkit.renderer import print_formatted_text

        if self.core.banner_printed:
            return
        self.core.banner_printed = True
        cols = self.app.output.get_size().columns
        banner_lines = self.core.startup_banner_lines(cols=cols)
        fragments = flatten_fragment_lines(banner_lines)
        if not fragments or not fragments[-1][1].endswith('\n'):
            fragments.append(('', '\n'))
        self.app.output.write_raw(BEGIN_SYNC)
        print_formatted_text(
            self.app.output,
            fragments,
            self.app.style,
            color_depth=self.app.color_depth,
        )
        self.app.output.write_raw(END_SYNC)
        self.app.output.flush()

    def run(self):
        self._csi_u = negotiate_keyboard_protocols(self.app.output)
        self.composer.csi_u_enabled = self._csi_u
        self._print_startup_banner_once()

        def _pre_run():
            self._render_dirty.set()
            self.app.create_background_task(self._event_stream_loop())
            self.app.create_background_task(self._frame_coalesce_loop())

        try:
            return self.app.run(pre_run=_pre_run)
        finally:
            self._stop_event.set()
            if self._sub_stop is not None:
                self._sub_stop.set()
            if self._alt_screen_active:
                self._close_inspector()
            restore_keyboard_protocols(self.app.output, csi_u=self._csi_u)
