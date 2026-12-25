"""Single-Loop Seamless Dual-Mode TUI: Copy-Safe Inline Stream + In-Process Alt-Screen Inspector.

Thin prompt_toolkit Application host assembling modular companion components:
- ``plumb.cli.ui_core``: ``ChatUICore`` state machine, ViewModel cache & 10-layer focus stack.
- ``plumb.cli.ui_keymap``: domain-partitioned key bindings & mutually exclusive modal filters.
- ``plumb.cli.external_editor``: non-blocking ``$VISUAL``/``$EDITOR`` launcher.
- ``plumb.cli.ui_exit_lifecycle``: crash-safe DEC 2026 sync, Alt-Screen teardown & ``app.exit()``.
"""

import asyncio
from contextvars import copy_context
import inspect
import shlex
import threading
import time

from plumb.cli.card_deck import _dynamic_form_copy
from plumb.cli.chat_commands import SlashInputError, parse_operator_input, resolve_slash_command
from plumb.cli.external_editor import ExternalEditorLauncher, _normalize_editor_draft
from plumb.cli.i18n import current_lang, tr
from plumb.cli.markdown_ft import (
    Fragment,
    FragmentLine,
    flatten_fragment_lines,
    prewarm_markdown_blocks,
    prewarm_markdown_cache,
)
from plumb.contracts.callable_compat import supports_kwarg
from plumb.cli.terminal_input import (
    TerminalInput,
    negotiate_keyboard_protocols,
    restore_keyboard_protocols,
)
from plumb.cli.ui_core import ChatUICore
from plumb.cli.ui_exit_lifecycle import ExitLifecycleCoordinator
from plumb.cli.ui_keymap import build_key_bindings
from plumb.cli.view_model import build_research_view_model
from plumb.contracts.ui_stream import UpdateCursor

__all__ = [
    'ChatUI',
    'ChatUICore',
    '_normalize_editor_draft',
    'build_research_view_model',
]


class ChatUI:
    """Single-Application prompt_toolkit host over ChatUICore (Inline + In-Process Alt-Screen)."""

    SCROLLBACK_CHUNK_LINES = 120
    RESIZE_DEBOUNCE_S = 0.032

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
        self._action_started_clean_composer = False
        self._detach_exit_inflight = False
        self._editor_active = False
        self._pending_scrollback: list[FragmentLine] = []
        self._last_scrollback_transcript = controller.transcript
        self._pending_scrollback_token = self.core.scrollback_context_token()
        self._cards_retry_handle = None
        self._inspector_preload_inflight: tuple | None = None
        self._lifecycle_poll_inflight = False
        self._cards_refresh_inflight = False
        self._last_exit_poll_at = 0.0
        self._last_term_size: tuple[int, int] | None = None
        self._stable_term_size: tuple[int, int] | None = None
        self._resize_debounce_handle = None
        self._onboard_probe_inflight = False
        self._onboard_probe_seq = 0
        self._onboard_probe_cancel: threading.Event | None = None
        self._onboard_probe_started_at: float | None = None
        self._onboard_probe_form = None
        self._onboard_probe_fingerprint = None
        self._onboard_probe_timeout_s = 120.0
        self._busy_flash_until: float = 0.0
        self.terminal_lock = asyncio.Lock()

        self._lifecycle = ExitLifecycleCoordinator(self)
        self._editor_launcher = ExternalEditorLauncher(self)

        self.composer = Composer(
            lambda: self.app.output.get_size().rows,
            experts_provider=lambda: self.controller.agents,
        )
        self.input = self.composer.area
        self.search_input = TextArea(
            height=1, multiline=False, prompt=[('class:work.active', '/ ')], focus_on_click=True,
        )

        def _sync_composer_form(_buf):
            if self.composer.form_active and self.core.deck.form is not None:
                self.core.deck.form.value = self.input.text

        def _sync_search_value(_buf):
            if self.core.inspector.searching:
                self.core.inspector.search_query = self.search_input.text

        self.input.buffer.on_text_changed += _sync_composer_form
        self.search_input.buffer.on_text_changed += _sync_search_value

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
            key_bindings=build_key_bindings(self, KeyBindings, has_focus, Condition),
            full_screen=False,
            mouse_support=Condition(lambda: self._alt_screen_active and not self.core.inspector.zoom_copy_safe),
            erase_when_done=True,
            style=self.core.theme.pt_style(),
            color_depth=self.core.theme.pt_color_depth(),
            before_render=self._on_before_render,
        )
        self.app.ttimeoutlen, self.app.timeoutlen = 0.025, 0.2
        self.app.input = TerminalInput(self.app.input)
        self.composer.sync(controller.conversation)

    @property
    def _terminal_lock(self) -> asyncio.Lock:
        return self.terminal_lock

    def _sync_output(self):
        return self._lifecycle.sync_output()

    def _effective_drawer_size(self):
        live = self.app.output.get_size()
        if self._alt_screen_active and self._stable_term_size is not None:
            cols, rows = self._stable_term_size
            return cols, rows
        return live.columns, live.rows

    def _on_before_render(self, _app) -> None:
        size = self.app.output.get_size()
        cur = (size.columns, size.rows)
        if self._stable_term_size is None:
            self._stable_term_size = cur
        if self._last_term_size is not None and cur != self._last_term_size:
            if self._alt_screen_active:
                if self._resize_debounce_handle is not None:
                    self._resize_debounce_handle.cancel()
                    self._resize_debounce_handle = None
                try:
                    loop = asyncio.get_running_loop()

                    def _commit_resize(target=cur):
                        self._resize_debounce_handle = None
                        self._stable_term_size = target
                        self._render_dirty.set()
                        self.app.invalidate()

                    self._resize_debounce_handle = loop.call_later(self.RESIZE_DEBOUNCE_S, _commit_resize)
                except RuntimeError:
                    self._stable_term_size = cur
                    self._render_dirty.set()
            else:
                self._stable_term_size = cur
                self._render_dirty.set()
        self._last_term_size = cur

    def _mode_pill(self) -> tuple[str, str]:
        vm = self.core.active_view_model()
        return vm.mode_label, vm.mode_style

    def _right_pill(self) -> tuple[str, str]:
        if self._ui_action_busy or time.monotonic() < self._busy_flash_until:
            label = self.core.ui_busy_label or tr('处理中', 'Working')
            return f'⠋ {label}…', 'class:state.warn'
        vm = self.core.active_view_model()
        if self.core.deck.cards and not self.core.deck.focused:
            return tr(f'⇧Tab 待确认:{len(self.core.deck.cards)}', f'⇧Tab pending:{len(self.core.deck.cards)}'), 'class:state.warn'
        if vm.queued_messages:
            return tr(f'↑ 修改排队消息:{vm.queued_messages}', f'↑ edit queued:{vm.queued_messages}'), 'class:work.active'
        return '', ''

    def _build_layout(self, HSplit, VSplit, Window, FormattedTextControl, ConditionalContainer, Condition, completion_layout):
        in_inline = Condition(lambda: not self.core.inspector.open)
        in_drawer = Condition(lambda: self.core.inspector.open)
        in_drawer_split = Condition(lambda: self.core.inspector.open and not self.core.inspector.zoom_copy_safe)
        in_search = Condition(lambda: self.core.inspector.open and self.core.inspector.searching)
        in_inline_completion = Condition(lambda: (
            not self.core.inspector.open
            and not self.composer.form_active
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
                        self.core.active_view_model(),
                        self.app.output.get_size().columns,
                    )),
                    height=1,
                ),
                VSplit([
                    ConditionalContainer(self.drawer_nav_window, filter=in_drawer_split),
                    ConditionalContainer(Window(width=1, char='│', style='class:frame.border.active'), filter=in_drawer_split),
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
        _cols, rows = self._effective_drawer_size()
        chrome = 2 if rows >= 28 else 1
        composer_rows = self.composer._height() + chrome
        search_rows = 1 if self.core.inspector.searching else 0
        return max(4, rows - composer_rows - search_rows - 2)

    def _drawer_detail_width(self, total_cols: int) -> int:
        return max(24, total_cols if self.core.inspector.zoom_copy_safe else total_cols - 29)

    def _drawer_nav_fragments(self) -> list[Fragment]:
        cols, _rows = self._effective_drawer_size()
        rows = self._drawer_viewport_rows()
        self.core.inspector.refresh(detail_width=self._drawer_detail_width(cols))
        self._maybe_schedule_inspector_preload()
        return flatten_fragment_lines(self.core.inspector.render_nav_lines(26, rows))

    def _drawer_detail_fragments(self) -> list[Fragment]:
        cols, _rows = self._effective_drawer_size()
        rows = self._drawer_viewport_rows()
        self.core.inspector.refresh(detail_width=self._drawer_detail_width(cols))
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
        if pane == 'nav' and not self.core.inspector.zoom_copy_safe:
            self.app.layout.focus(self.drawer_nav_window)
        elif pane in ('detail', 'nav'):
            self.core.inspector.focus_pane = 'detail'
            self.app.layout.focus(self.drawer_detail_window)
        else:
            self.app.layout.focus(self.input)

    def _toggle_inspector(self, *, section: str = 'experts') -> None:
        if self._editor_active or self.terminal_lock.locked():
            return
        if self.core.inspector.open:
            self._close_inspector()
        else:
            self._open_inspector(section=section)

    def _open_inspector(self, *, section: str = 'experts') -> None:
        self._lifecycle.open_alt_screen(section=section)

    def _close_inspector(self, *, force: bool = False) -> None:
        self._lifecycle.close_alt_screen(force=force)

    def cancel_onboard_probe(self) -> None:
        """Increment monotonic probe sequence & abort any inflight socket probe in <=200ms."""
        self._onboard_probe_seq += 1
        if self._onboard_probe_cancel is not None:
            self._onboard_probe_cancel.set()
            self._onboard_probe_cancel = None
        self._onboard_probe_inflight = False
        self._onboard_probe_started_at = None
        self._onboard_probe_form = None
        self._onboard_probe_fingerprint = None

    def _format_onboard_probe_status(self, elapsed_s: float) -> str:
        secs = max(0, int(elapsed_s))
        cap = int(self._onboard_probe_timeout_s)
        return tr(
            f'⏳ 正在执行流式推理实测（已等待 {secs}s / {cap}s 超时；输入 s 或按 Esc 可跳过）…',
            f'⏳ Running live streaming inference probe ({secs}s / {cap}s timeout; type s or press Esc to skip)…',
        )

    def _tick_onboard_probe_status(self) -> None:
        if not self._onboard_probe_inflight or self._onboard_probe_started_at is None:
            return
        form = self.core.deck.form
        if form is None or form is not self._onboard_probe_form or form.kind != 'onboard_check':
            return
        form.status_line = self._format_onboard_probe_status(time.monotonic() - self._onboard_probe_started_at)

    def _start_onboard_probe(self, form, *, force_retry: bool = False) -> None:
        meta = dict(form.metadata or {})
        if not force_retry and (self._onboard_probe_inflight or meta.get('probed')):
            return
        probe_fn = getattr(self.controller, 'probe_onboard_connectivity', None)
        if not callable(probe_fn):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        # Cancellation advances the sequence, so late results cannot settle a retry.
        self.cancel_onboard_probe()
        req_seq = self._onboard_probe_seq
        cancel_event = threading.Event()
        self._onboard_probe_cancel = cancel_event
        self._onboard_probe_started_at = time.monotonic()
        self._onboard_probe_form = form
        self._onboard_probe_fingerprint = meta.get('fingerprint')
        self._onboard_probe_inflight = True
        form.metadata = {
            **meta,
            'active_seq': req_seq,
            'probed': False,
            'ok': False,
            'state': 'probing',
            'started_at': self._onboard_probe_started_at,
            'verification_state': 'probing',
        }
        form.error = ''
        form.status_line = self._format_onboard_probe_status(0.0)
        self._render_dirty.set()
        self.app.invalidate()

        threading.Thread(
            target=copy_context().run,
            args=(self._run_onboard_probe, loop, probe_fn, req_seq, cancel_event),
            name=f'plumb-onboard-probe-{req_seq}',
            daemon=True,
        ).start()

    def _run_onboard_probe(self, loop, probe_fn, req_seq, cancel_event) -> None:
        try:
            kwargs = {'cancel_event': cancel_event} if supports_kwarg(probe_fn, 'cancel_event') else {}
            result = probe_fn(**kwargs)
            if not isinstance(result, dict):
                result = {'ok': False}
        except Exception as error:
            result = {'ok': False, 'message': str(error)}
        try:
            loop.call_soon_threadsafe(self._apply_onboard_result, req_seq, result)
        except RuntimeError:
            # The UI can exit while the worker is finishing the request.
            if not loop.is_closed():
                raise

    def _apply_onboard_result(self, req_seq: int, result: dict) -> None:
        form = self.core.deck.form
        if (
            req_seq != self._onboard_probe_seq
            or form is not self._onboard_probe_form
            or form.kind != 'onboard_check'
            or form.metadata.get('fingerprint') != self._onboard_probe_fingerprint
            or self._onboard_probe_cancel.is_set()
        ):
            return
        self._onboard_probe_inflight = False
        self._onboard_probe_started_at = None
        self._onboard_probe_cancel = None
        ok = bool(result.get('ok'))
        state = 'verified' if ok else 'failed'
        form.metadata = {
            **form.metadata, 'probed': True, 'ok': ok, 'state': state,
            'settled_seq': req_seq, 'verification_state': state,
        }
        message = str(result.get('message') or '')
        form.status_line = message if ok else ''
        form.error = '' if ok else (message or tr('端点推理实测未通过', 'Model streaming probe failed'))
        self._render_dirty.set()
        self.app.invalidate()

    def _maybe_schedule_onboard_probe(self) -> None:
        form = self.core.deck.form
        if form is None or form.kind != 'onboard_check':
            return
        self._start_onboard_probe(form, force_retry=False)

    def _submit_onboard_check_form(self, raw_text: str) -> None:
        form = self.core.deck.form
        if form is None or form.kind != 'onboard_check':
            return
        value = raw_text.strip()
        configured = self.core._configured_roots_for_form()
        default_roots = shlex.join(configured) if configured else ''
        if value.lower() in ('s', 'skip'):
            self.cancel_onboard_probe()
            self.core.deck.open_onboard_scope_form(default_roots, verification_state='unverified')
            self._sync_focus_for_deck()
            self._render_dirty.set()
            self.app.invalidate()
            return
        meta = form.metadata or {}
        if meta.get('probed') and meta.get('ok') and not self._onboard_probe_inflight:
            self.core.deck.open_onboard_scope_form(default_roots, verification_state='verified')
            self._sync_focus_for_deck()
            self._render_dirty.set()
            self.app.invalidate()
            return
        try:
            asyncio.get_running_loop()
            self._start_onboard_probe(form, force_retry=True)
        except RuntimeError:
            outcome = self.core.submit_inline_form(raw_text)
            if outcome == 'next_step':
                self._sync_focus_for_deck()
            self._render_dirty.set()
            self.app.invalidate()

    def _sync_focus_for_deck(self) -> None:
        if self.core.deck.active_surface == 'form' and self.core.deck.form is not None:
            form = self.core.deck.form
            dyn_title, _dyn_prompt = _dynamic_form_copy(form)
            if not self.composer.form_active:
                self.composer.begin_form(dyn_title, form.value)
            elif getattr(self, '_active_form_obj', None) is not form:
                self.composer.begin_form(dyn_title, form.value)
            else:
                self.composer.form_title = dyn_title
            self._active_form_obj = form
            if form.kind == 'onboard_check':
                self._maybe_schedule_onboard_probe()
            elif self._onboard_probe_inflight:
                self.cancel_onboard_probe()
            self.app.layout.focus(self.input)
        else:
            self._active_form_obj = None
            if self._onboard_probe_inflight and (
                self.core.deck.form is None or self.core.deck.form.kind != 'onboard_check'
            ):
                self.cancel_onboard_probe()
            if self.composer.form_active:
                self.composer.end_form()
            if self.core.deck.focused:
                self.app.layout.focus(self.deck_window)
            else:
                self.app.layout.focus(self.input)

    def _signal_subscription_switch(self) -> None:
        conv_id = (self.controller.conversation or {}).get('conversation_id')
        if conv_id != self._sub_conv_id and self._sub_stop is not None:
            self._sub_stop.set()

    def _create_bg_task(self, coro) -> None:
        create = getattr(self.app, 'create_background_task', None)
        if callable(create):
            create(coro)
        else:
            asyncio.create_task(coro)

    def _trigger_app_exit(self) -> None:
        self._lifecycle.trigger_app_exit()

    def _reconcile_scrollback_context(self) -> tuple:
        cur_tok = self.core.scrollback_context_token()
        if self._pending_scrollback_token != cur_tok or self._last_scrollback_transcript is not self.controller.transcript:
            self._pending_scrollback_token = cur_tok
            self._last_scrollback_transcript = self.controller.transcript
            self._pending_scrollback.clear()
        return cur_tok

    def _post_ui_mutation(self) -> None:
        self._signal_subscription_switch()
        self.core.sync_view_requests()
        self._reconcile_scrollback_context()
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
        carry = bool(self._action_started_clean_composer)
        if not self._ui_action_busy:
            self._action_started_clean_composer = False
        if not (self._ui_action_busy and self.composer.form_active):
            self.composer.sync(self.controller.conversation, carry_live_draft=carry)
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
            self._busy_flash_until = time.monotonic() + 2.0
            self.app.invalidate()
            return False
        started_clean = (
            self.input.text == ''
            and not self.composer.form_active
            and self.composer.edit_id is None
        )
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            if exclusive:
                self._action_started_clean_composer = started_clean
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
            self._action_started_clean_composer = started_clean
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
        self.cancel_onboard_probe()
        self.core.deck.enter_cleanup_gate()
        self.core.inspector.close_drawer()
        self._sync_focus_for_deck()
        self._render_dirty.set()
        self.app.invalidate()
        self._spawn_bg_action(
            tr('正在请求停止并核对远端清理回执', 'Stopping and verifying remote cleanup receipts'),
            lambda: self.controller.exit(source=source),
            exclusive=False,
        )

    def _dispatch_card_key(self, action_key: str) -> None:
        if self._ui_action_busy:
            self._busy_flash_until = time.monotonic() + 2.0
            self.app.invalidate()
            return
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
        self._spawn_bg_action(
            tr('正在执行卡片操作', 'Executing card action'),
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
                self.core.inspector.status_message = tr(
                    f'后台加载失败：{error}', f'Background load failed: {error}',
                )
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
        # Check busy BEFORE mutating composer draft, completions, edit_id, or fast commands!
        if self._ui_action_busy:
            self._busy_flash_until = time.monotonic() + 2.0
            self.app.invalidate()
            return
        if self.composer.select_completion():
            return
        text = self.input.text
        stripped = text.strip()
        edit_id = self.composer.edit_id

        # Synchronous slash validation BEFORE composer.accepted() preserves edit_id & draft on error!
        if edit_id:
            try:
                parse_operator_input(text, mode='edit_queued')
            except SlashInputError as error:
                self.controller.notice(str(error))
                self._post_ui_mutation()
                return
        elif stripped.startswith('/'):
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
            parts = stripped.split()
            if (
                parts
                and len(parts) == 1
                and resolve_slash_command(parts[0]) == '/onboard'
                and callable(getattr(self.controller, 'prepare_onboard_open', None))
            ):
                self.composer.accepted()
                self._spawn_bg_action(
                    tr('正在读取模型配置', 'Loading model config'),
                    self.controller.prepare_onboard_open,
                )
                return

        if not edit_id and (stripped.startswith('/resume ') or stripped.startswith('/new')):
            if self._sub_stop is not None:
                self._sub_stop.set()
        prior_ack = self.controller.message_ack_count
        prior_transcript = self.controller.transcript
        prior_keys = prior_transcript.user_keys()
        self.composer.accepted()

        def _do_submit():
            if edit_id:
                return self.controller.edit_queued(edit_id, text)
            return self.controller.submit(text)

        def _on_err(error):
            saved = (
                self.controller.message_ack_count != prior_ack
                or (
                    self.controller.transcript is prior_transcript
                    and bool(self.controller.transcript.user_keys() - prior_keys)
                )
            )
            if not saved and not self.input.text:
                self.input.text = text
                self.input.buffer.cursor_position = len(self.input.text)
                if edit_id and any(
                    isinstance(m, dict) and m.get('message_id') == edit_id
                    for m in self.controller.queued_messages()
                ):
                    self.composer.edit_id = edit_id
            prefix = tr('消息已保存，但后续动作未完成：', 'Message saved, but follow-up action failed: ') if saved else ''
            self.controller.notice(prefix + str(error))

        label = (
            tr('正在打开历史会话', 'Opening conversation')
            if stripped.startswith('/resume')
            else tr('正在处理请求', 'Processing request')
        )
        self._spawn_bg_action(label, _do_submit, on_error=_on_err)

    def _scrollback_writable(self) -> bool:
        return (
            not self._editor_active
            and not self._alt_screen_active
            and not self.core.inspector.open
            and not self._stop_event.is_set()
        )

    async def _write_scrollback_chunk(
        self,
        chunk_lines: list[FragmentLine],
        *,
        expected_token: tuple | None = None,
    ) -> bool:
        from prompt_toolkit.renderer import print_formatted_text

        fragments = flatten_fragment_lines(chunk_lines)
        if not fragments or not fragments[-1][1].endswith('\n'):
            fragments.append(('', '\n'))
        async with self.terminal_lock:
            if not self._scrollback_writable():
                return False
            if expected_token is not None and self.core.scrollback_context_token() != expected_token:
                return False
            try:
                with self._sync_output():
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
                return True
            except BlockingIOError:
                await asyncio.sleep(0.01)
                return False

    async def _write_scrollback_sync(self, lines: list[FragmentLine]) -> None:
        if not lines:
            return
        tok = self._reconcile_scrollback_context()
        self._pending_scrollback.extend(lines)
        await self._flush_pending_scrollback(expected_token=tok)

    async def _flush_pending_scrollback(self, *, expected_token: tuple | None = None) -> None:
        if not self._pending_scrollback or not self._scrollback_writable():
            return
        tok = self._reconcile_scrollback_context() if expected_token is None else expected_token
        step = max(1, int(self.SCROLLBACK_CHUNK_LINES))
        while self._pending_scrollback and self._scrollback_writable():
            if self.core.scrollback_context_token() != tok:
                self._reconcile_scrollback_context()
                self._render_dirty.set()
                return
            chunk = self._pending_scrollback[:step]
            wrote = await self._write_scrollback_chunk(chunk, expected_token=tok)
            if self.core.scrollback_context_token() != tok:
                self._reconcile_scrollback_context()
                self._render_dirty.set()
                return
            if not wrote:
                if not self._stop_event.is_set() and self._scrollback_writable():
                    self._render_dirty.set()
                break
            del self._pending_scrollback[:len(chunk)]
            if self._pending_scrollback:
                await asyncio.sleep(0)

    def _initial_cursor_for(self, _service, conv_id: str) -> UpdateCursor:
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
            service = self.controller.terminal.service
            if service is None:
                service = await asyncio.to_thread(self.controller.terminal._service)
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
        if self._detach_exit_inflight or getattr(ctrl, '_exit_cleanup_inflight', False):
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

    def _wake_cards_retry(self) -> None:
        self._cards_retry_handle = None
        if not self._stop_event.is_set():
            self._render_dirty.set()
            self.app.invalidate()

    def _schedule_cards_refresh_if_stale(self) -> None:
        stale_fn = getattr(self.controller, 'pending_cards_stale', None)
        refresh_fn = getattr(self.controller, 'refresh_pending_cards', None)
        if self._cards_refresh_inflight or not callable(stale_fn) or not callable(refresh_fn) or not stale_fn():
            return
        self._cards_refresh_inflight = True
        loop = asyncio.get_running_loop()

        async def _cards_bg():
            try:
                before = getattr(self.controller, '_cached_pending_cards', ())
                before_key = getattr(self.controller, '_pending_cards_cache_key', None)
                after = await asyncio.to_thread(refresh_fn)
                after_key = getattr(self.controller, '_pending_cards_cache_key', None)
                if after != before or after_key != before_key:
                    self._render_dirty.set()
                    self.app.invalidate()
            except Exception:
                pass
            finally:
                self._cards_refresh_inflight = False
                if not self._stop_event.is_set() and stale_fn() and self._cards_retry_handle is None:
                    self._cards_retry_handle = loop.call_later(0.05, self._wake_cards_retry)

        self._create_bg_task(_cards_bg())

    def _needs_spinner_tick(self) -> bool:
        ctrl = self.controller
        if self._ui_action_busy or self.core.ui_busy_label or self._onboard_probe_inflight:
            return True
        if ctrl.working or ctrl.dialogue.working or ctrl.exiting:
            return True
        if self.core.deck.cleanup_gate_active:
            return True
        status = (ctrl.state or {}).get('status')
        if status in ('running', 'pausing', 'cancelling'):
            return True
        stale_fn = getattr(ctrl, 'pending_cards_stale', None)
        if callable(stale_fn) and stale_fn():
            return True
        return self._needs_lifecycle_poll()

    def _abort_stale_prewarm_if_needed(
        self,
        *,
        frame_token: tuple,
        frame_lang: str,
        render_width: int,
        entries_snap: list,
        strict_keys: bool = False,
    ) -> bool:
        if self.core.scrollback_context_token() != frame_token:
            self.core.view_model(width=self.app.output.get_size().columns)
            self.core.sync_view_requests()
            self._reconcile_scrollback_context()
            self._render_dirty.set()
            return True
        cur_width = max(24, int(self.app.output.get_size().columns))
        proj_stale = (
            self.core.is_projection_invalidated(entries_snap)
            if strict_keys
            else self.core.is_projection_shortened(entries_snap)
        )
        if current_lang() != frame_lang or cur_width != render_width or proj_stale:
            self._render_dirty.set()
            return True
        return False

    async def _step_scrollback_frame(self, size, frame_token: tuple) -> None:
        if not self._scrollback_writable():
            return
        frame_lang = current_lang()
        render_width = max(24, int(size.columns))
        entries_snap = self.core.snapshot_projection_entries()
        heavy_blocks = self.core.pending_heavy_markdown_blocks(cols=render_width, entries=entries_snap)
        prerendered = None
        if heavy_blocks:
            prerendered = await asyncio.to_thread(prewarm_markdown_blocks, heavy_blocks, render_width)
            if self._abort_stale_prewarm_if_needed(
                frame_token=frame_token,
                frame_lang=frame_lang,
                render_width=render_width,
                entries_snap=entries_snap,
            ):
                return
            if self._scrollback_writable() and self.core.has_settled_projection_drift(entries_snap):
                entries_snap = self.core.snapshot_projection_entries()
                more_blocks = [
                    blk for blk in self.core.pending_heavy_markdown_blocks(cols=render_width, entries=entries_snap)
                    if (render_width, blk) not in prerendered
                ]
                if more_blocks:
                    prerendered.update(await asyncio.to_thread(prewarm_markdown_blocks, more_blocks, render_width))
                    if self._abort_stale_prewarm_if_needed(
                        frame_token=frame_token,
                        frame_lang=frame_lang,
                        render_width=render_width,
                        entries_snap=entries_snap,
                        strict_keys=True,
                    ):
                        return
        if not self._scrollback_writable() or self.core.scrollback_context_token() != frame_token:
            return
        cur_size = self.app.output.get_size()
        commits = self.core.collect_scrollback_and_tail(
            cols=cur_size.columns,
            rows=cur_size.rows,
            entries=entries_snap,
            prerendered=prerendered,
            expected_token=frame_token,
        )
        if commits:
            self._pending_scrollback.extend(commits)
        if self._pending_scrollback:
            await self._flush_pending_scrollback(expected_token=frame_token)
        if self.core.scrollback_context_token() != frame_token or self.core.has_any_projection_drift(entries_snap):
            self._render_dirty.set()

    def _reconcile_frame_focus_and_composer(self) -> None:
        if (
            not self.core.inspector.open
            and self.app.layout.has_focus(self.deck_window)
            and not self.core.deck.focused
        ):
            self.app.layout.focus(self.input)
        if self.composer.form_active:
            if self.core.deck.active_surface != 'form':
                self.composer.end_form()
            elif self.core.deck.form is not None:
                self.composer.form_title = _dynamic_form_copy(self.core.deck.form)[0]
        if self.app.layout.has_focus(self.search_input) and not (
            self.core.inspector.open and self.core.inspector.searching
        ):
            self.app.layout.focus(self.input)
        if not (self._ui_action_busy and self.composer.form_active):
            self.composer.sync(
                self.controller.conversation,
                carry_live_draft=bool(self._ui_action_busy and self._action_started_clean_composer),
            )

    async def _frame_coalesce_loop(self) -> None:
        """16ms (60fps) frame coalescer driving synchronized commits, off-loop Pygments prewarm & spinner."""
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
                self._tick_onboard_probe_status()
                size = self.app.output.get_size()
                self.core.view_model(width=size.columns)
                self.core.sync_view_requests()
                frame_token = self._reconcile_scrollback_context()
                if self.core.inspector.open and not self._alt_screen_active:
                    self._open_inspector(section=self.core.inspector.section)
                elif not self.core.inspector.open and self._alt_screen_active:
                    self._close_inspector()
                await self._step_scrollback_frame(size, frame_token)
                self._reconcile_frame_focus_and_composer()
                self.app.invalidate()
            except asyncio.CancelledError:
                raise
            except Exception as error:
                try:
                    self.controller.notice(tr(
                        f'界面渲染异常已隔离：{error}', f'UI render exception isolated: {error}',
                    ))
                    self.app.invalidate()
                except Exception:
                    pass
            if self.controller.ready_to_exit:
                self._trigger_app_exit()
                return
            await asyncio.sleep(self.core.FRAME_BUDGET_S)

    def _start_async_detach_exit(self) -> None:
        """Offload bounded detach_local_exit() SQLite transaction off the asyncio keybinding thread."""
        if self._detach_exit_inflight:
            return
        self._detach_exit_inflight = True
        self.cancel_onboard_probe()
        self.controller.exiting = True
        self.controller.dialogue.stop_signal.set()
        self.controller.dialogue.stop_requested = True

        async def _detach_bg():
            try:
                await asyncio.to_thread(self.controller.detach_local_exit)
            except Exception:
                pass
            finally:
                self.controller.force_detached_exit = True
                self._trigger_app_exit()

        self._create_bg_task(_detach_bg())

    async def _launch_external_editor_async(self) -> None:
        await self._editor_launcher.launch()

    def _prewarm_completion_caches(self) -> None:
        try:
            from plumb.cli.composer import _roster_names

            _roster_names()
        except Exception:
            pass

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
        try:
            with self._lifecycle.best_effort_sync_output():
                print_formatted_text(
                    self.app.output,
                    fragments,
                    self.app.style,
                    color_depth=self.app.color_depth,
                )
        except OSError:
            pass

    def run(self):
        def _pre_run():
            self._render_dirty.set()
            self.app.create_background_task(asyncio.to_thread(self._prewarm_completion_caches))
            self.app.create_background_task(self._event_stream_loop())
            self.app.create_background_task(self._frame_coalesce_loop())

        try:
            self._csi_u = negotiate_keyboard_protocols(self.app.output)
            self.composer.csi_u_enabled = self._csi_u
            self._print_startup_banner_once()
            return self.app.run(pre_run=_pre_run)
        finally:
            self._stop_event.set()
            if self._cards_retry_handle is not None:
                self._cards_retry_handle.cancel()
                self._cards_retry_handle = None
            if self._sub_stop is not None:
                self._sub_stop.set()
            self.cancel_onboard_probe()
            if self._alt_screen_active:
                self._close_inspector(force=True)
            restore_keyboard_protocols(self.app.output, csi_u=self._csi_u)
