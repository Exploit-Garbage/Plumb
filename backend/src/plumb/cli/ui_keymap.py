"""Domain-partitioned key bindings & mutually-exclusive modal focus filters for ChatUI."""

from dataclasses import dataclass
import time

from plumb.cli.card_deck import validate_inline_form
from plumb.cli.i18n import tr


@dataclass(frozen=True)
class ModalFocusFilters:
    """Strictly mutually exclusive prompt_toolkit Filters (never Python ``not Filter``)."""

    in_form: object
    not_in_form: object
    in_input: object
    in_form_input: object
    in_search: object
    in_deck: object
    in_drawer: object


def _build_filters(ui, has_focus, Condition) -> ModalFocusFilters:
    in_form = Condition(lambda: ui.composer.form_active and ui.core.deck.active_surface == 'form')
    not_in_form = Condition(lambda: not (ui.composer.form_active and ui.core.deck.active_surface == 'form'))
    return ModalFocusFilters(
        in_form=in_form,
        not_in_form=not_in_form,
        in_input=has_focus(ui.input) & not_in_form,
        in_form_input=has_focus(ui.input) & in_form,
        in_search=has_focus(ui.search_input),
        in_deck=has_focus(ui.deck_window),
        in_drawer=has_focus(ui.drawer_nav_window) | has_focus(ui.drawer_detail_window),
    )


def _bind_global_lifecycle(kb, ui, filters: ModalFocusFilters) -> None:
    @kb.add('c-t')
    def _toggle_hud(event):
        if ui.core.deck.cleanup_gate_active or ui.controller.exiting:
            return
        if not ui.core.inspector.open:
            ui.core.toggle_hud_gear(ui.app.output.get_size().rows)
            ui.app.invalidate()

    @kb.add('c-o')
    def _toggle_drawer(event):
        if ui.core.deck.cleanup_gate_active or ui.controller.exiting:
            return
        ui._toggle_inspector()

    @kb.add('c-g', filter=filters.in_input)
    def _open_external_editor(event):
        if ui._ui_action_busy or ui.core.inspector.open or ui.core.deck.cleanup_gate_active or ui.controller.exiting:
            return
        ui._create_bg_task(ui._launch_external_editor_async())

    @kb.add('s-tab')
    def _shift_tab(event):
        surface = ui.core.deck.active_surface
        if surface in ('cleanup_gate', 'ctrl_c_bar', 'help', 'resume_picker', 'form') or ui.controller.exiting:
            return
        if (
            not ui.core.inspector.open
            and ui.app.layout.has_focus(ui.input)
            and ui.input.buffer.complete_state is not None
            and ui.input.buffer.complete_state.completions
        ):
            ui.input.buffer.complete_previous()
            ui.app.invalidate()
            return
        if ui.core.inspector.open:
            ui.core.inspector.cycle_focus(reverse=True)
            ui._focus_drawer_pane()
            ui.app.invalidate()
            return
        if ui.core.deck.focused:
            ui.core.deck.blur()
            ui.app.layout.focus(ui.input)
        elif ui.core.deck.focus_deck():
            ui._sync_focus_for_deck()
        ui.app.invalidate()

    @kb.add('tab')
    def _tab(event):
        if ui.core.deck.cleanup_gate_active or ui.controller.exiting:
            return
        if ui.core.inspector.open:
            if ui.app.layout.has_focus(ui.input) and ui.composer.complete():
                return
            ui.core.inspector.cycle_focus()
            ui._focus_drawer_pane()
            ui.app.invalidate()
            return
        if ui.app.layout.has_focus(ui.input):
            ui.composer.complete()
            ui.app.invalidate()

    @kb.add('c-c')
    def _ctrl_c(event):
        if ui._alt_screen_active:
            ui._close_inspector()
        try:
            if ui.core.deck.cleanup_gate_active or ui.controller.exiting:
                ui._start_async_detach_exit()
                return
            if ui.core.deck.ctrl_c_open:
                ui._start_async_exit_cleanup(source='keyboard_interrupt')
                return
            ui.core.handle_ctrl_c()
        except Exception as error:
            ui.controller.notice(str(error))
        ui._sync_focus_for_deck()
        ui._render_dirty.set()
        ui.app.invalidate()

    @kb.add('c-d')
    def _ctrl_d(event):
        if ui.core.deck.cleanup_gate_active or ui.controller.exiting:
            return
        if ui.composer.is_empty and ui.app.layout.has_focus(ui.input):
            if ui._alt_screen_active:
                ui._close_inspector()
            try:
                ui._start_async_exit_cleanup(source='keyboard_eof')
            except Exception as error:
                ui.controller.notice(str(error))
            ui._sync_focus_for_deck()
            ui._render_dirty.set()
            ui.app.invalidate()

    @kb.add('escape')
    def _esc(event):
        if ui._editor_active:
            return
        was_open = ui.core.inspector.open
        if not was_open and ui._ui_action_busy and (
            ui.composer.form_active
            or ui.composer.edit_id is not None
            or ui.core.deck.active_surface in ('form', 'resume_picker')
        ):
            ui._busy_flash_until = time.monotonic() + 2.0
            ui.app.invalidate()
            return
        outcome = ui.core.handle_escape(composer=ui.composer, allow_sync_stop_reply=False)
        if outcome == 'cleanup_gate_locked':
            return
        if outcome == 'stop_reply_needed':
            ui._spawn_bg_action(
                tr('正在停止当前回复', 'Stopping reply'),
                ui.controller.stop_reply,
                exclusive=False,
            )
            return
        if outcome == 'onboard_skipped_check':
            ui.cancel_onboard_probe()
            ui._sync_focus_for_deck()
            ui.app.invalidate()
            return
        if outcome == 'completion_closed':
            ui.app.invalidate()
            return
        if was_open and outcome == 'drawer_closed':
            ui._close_inspector()
        elif was_open and outcome in ('search_closed', 'zoom_closed', 'preview_closed'):
            ui.core.inspector.focus_pane = 'detail'
            ui.app.layout.focus(ui.drawer_detail_window)
            ui.app.invalidate()
        else:
            ui._sync_focus_for_deck()
            ui.app.invalidate()


def _bind_composer_chat(kb, ui, filters: ModalFocusFilters, Condition) -> None:
    @kb.add('enter', filter=filters.in_input)
    def _enter_submit(event):
        ui._submit_composer()

    @kb.add('escape', 'enter', filter=filters.in_input)
    @kb.add('c-j', filter=filters.in_input)
    def _newline(event):
        ui.input.buffer.insert_text('\n')

    @kb.add('up', filter=filters.in_input)
    def _up_empty(event):
        if not ui._ui_action_busy and ui.composer.is_empty:
            queued = ui.controller.queued_messages()
            if queued:
                try:
                    ui.composer.edit(queued[-1])
                except Exception as error:
                    ui.controller.notice(str(error))
                ui.app.invalidate()
                return
        ui.input.buffer.auto_up()

    @kb.add('c-up', filter=filters.in_input)
    def _ctrl_up_focus_deck(event):
        if not ui.core.inspector.open and ui.core.deck.focus_deck():
            ui._sync_focus_for_deck()
            ui.app.invalidate()

    @kb.add('c-k', filter=filters.in_input & Condition(lambda: ui.composer.edit_id is not None))
    def _withdraw_queued_msg(event):
        edit_id = ui.composer.edit_id
        if not edit_id:
            return
        ui._spawn_bg_action(
            tr('正在撤回排队消息', 'Withdrawing queued message'),
            ui.controller.withdraw_queued,
            edit_id,
            on_success=lambda _res: ui.composer.cancel_edit(),
        )

    @kb.add('?', filter=filters.in_input)
    def _help_or_qmark(event):
        if ui.composer.is_empty and not ui.core.inspector.open:
            ui.core.deck.toggle_help()
            ui._sync_focus_for_deck()
            ui.app.invalidate()
        else:
            ui.input.buffer.insert_text('?')

    @kb.add('c-p', filter=filters.in_input)
    def _hist_prev(event):
        ui.input.buffer.history_backward()

    @kb.add('c-n', filter=filters.in_input)
    def _hist_next(event):
        ui.input.buffer.history_forward()


def _bind_inline_form_and_search(kb, ui, filters: ModalFocusFilters) -> None:
    try:
        from prompt_toolkit.keys import Keys

        @kb.add(Keys.BracketedPaste, filter=filters.in_form_input)
        def _form_bracketed_paste(event):
            ui.input.buffer.insert_text(ui.composer.sanitize_form_paste(event.data))
    except ImportError:
        pass

    @kb.add('enter', filter=filters.in_form_input)
    def _form_submit(event):
        if ui._ui_action_busy:
            ui._busy_flash_until = time.monotonic() + 2.0
            ui.app.invalidate()
            return
        form = ui.core.deck.form
        if form is None:
            ui.composer.end_form()
            return
        raw_text = ui.input.text
        validation_err = validate_inline_form(form, raw_text)
        if validation_err:
            form.error = validation_err
            ui._render_dirty.set()
            ui.app.invalidate()
            return
        if form.kind == 'onboard_check':
            ui._submit_onboard_check_form(raw_text)
            return
        ui._spawn_bg_action(
            tr('正在提交表单配置', 'Submitting configuration'),
            ui.core.submit_inline_form,
            raw_text,
            on_success=lambda outcome: (
                ui.composer.end_form() if outcome == 'submitted'
                else ui._sync_focus_for_deck() if outcome == 'next_step'
                else None
            ),
        )

    @kb.add('enter', filter=filters.in_search)
    def _search_submit(event):
        query = ui.search_input.text
        ui.core.inspector.search_query = query
        found = ui.core.inspector.viewport.find(query)
        if query.strip() and not found:
            ui.core.inspector.status_message = tr(f'未找到：{query.strip()}', f'Not found: {query.strip()}')
        else:
            ui.core.inspector.status_message = ''
        ui.core.inspector.searching = False
        ui.core.inspector.focus_pane = 'detail'
        ui.app.layout.focus(ui.drawer_detail_window)
        ui.app.invalidate()


def _bind_card_deck_overlays(kb, ui, filters: ModalFocusFilters) -> None:
    @kb.add('?', filter=filters.in_deck)
    def _deck_close_help(event):
        if ui.core.deck.active_surface == 'help':
            ui.core.deck.escape()
            ui._sync_focus_for_deck()
            ui.app.invalidate()

    @kb.add('p', filter=filters.in_deck)
    @kb.add('P', filter=filters.in_deck)
    def _deck_pause(event):
        if ui.core.deck.active_surface == 'ctrl_c_bar':
            ui.core.deck.ctrl_c_open = False
            ui.core.deck.focused = False
            ui._sync_focus_for_deck()
            ui._spawn_bg_action(
                tr('正在请求暂停并核对环境清理', 'Pausing research and verifying cleanup'),
                lambda: ui.controller.pause(source='keyboard_pause'),
                exclusive=False,
            )

    @kb.add('q', filter=filters.in_deck)
    @kb.add('Q', filter=filters.in_deck)
    def _deck_quit(event):
        if ui.core.deck.active_surface == 'ctrl_c_bar':
            ui._start_async_exit_cleanup(source='keyboard_interrupt')

    @kb.add('left', filter=filters.in_deck)
    def _deck_prev(event):
        if ui.core.deck.active_surface == 'card':
            ui.core.deck.prev_card()
            ui.app.invalidate()

    @kb.add('right', filter=filters.in_deck)
    def _deck_next(event):
        if ui.core.deck.active_surface == 'card':
            ui.core.deck.next_card()
            ui.app.invalidate()

    @kb.add('up', filter=filters.in_deck)
    def _deck_up(event):
        if ui.core.deck.active_surface == 'resume_picker':
            ui.core.deck.move_resume(-1)
            ui.app.invalidate()

    @kb.add('down', filter=filters.in_deck)
    def _deck_down(event):
        if ui.core.deck.active_surface == 'resume_picker':
            ui.core.deck.move_resume(1)
        elif ui.core.deck.active_surface == 'card':
            ui.core.deck.blur()
            ui.app.layout.focus(ui.input)
        ui.app.invalidate()

    @kb.add('enter', filter=filters.in_deck)
    def _deck_enter(event):
        surface = ui.core.deck.active_surface
        if surface == 'resume_picker':
            if ui._ui_action_busy:
                ui._busy_flash_until = time.monotonic() + 2.0
                ui.app.invalidate()
                return
            cid = ui.core.deck.selected_resume_id()
            if not cid:
                ui.app.invalidate()
                return
            if ui._sub_stop is not None:
                ui._sub_stop.set()

            def _clear_picker(_res):
                ui.core.deck.resume_items = []
                ui.core.deck.focused = False
                ui.app.layout.focus(ui.input)

            ui._spawn_bg_action(
                tr('正在打开历史会话', 'Opening conversation'),
                ui.controller.resume,
                cid,
                on_success=_clear_picker,
            )
            return
        if surface == 'card':
            ui._dispatch_card_key('enter')

    @kb.add('e', filter=filters.in_deck)
    @kb.add('E', filter=filters.in_deck)
    def _deck_edit(event):
        if ui.core.deck.active_surface == 'card':
            ui._dispatch_card_key('e')

    @kb.add('d', filter=filters.in_deck)
    @kb.add('D', filter=filters.in_deck)
    def _deck_dismiss(event):
        if ui.core.deck.active_surface == 'card':
            ui._dispatch_card_key('d')


def _bind_inspector_drawer(kb, ui, filters: ModalFocusFilters) -> None:
    @kb.add('up', filter=filters.in_drawer)
    def _drawer_up(event):
        ui.core.inspector.status_message = ''
        if ui.app.layout.has_focus(ui.drawer_nav_window):
            ui.core.inspector.move_nav(-1)
        else:
            ui.core.inspector.viewport.move(-1)
        ui.app.invalidate()

    @kb.add('down', filter=filters.in_drawer)
    def _drawer_down(event):
        ui.core.inspector.status_message = ''
        if ui.app.layout.has_focus(ui.drawer_nav_window):
            ui.core.inspector.move_nav(1)
        else:
            ui.core.inspector.viewport.move(1)
        ui.app.invalidate()

    @kb.add('pageup', filter=filters.in_drawer)
    def _drawer_pgup(event):
        ui.core.inspector.status_message = ''
        ui.core.inspector.viewport.scroll(-ui._drawer_viewport_rows(), ui._drawer_viewport_rows())
        ui.app.invalidate()

    @kb.add('pagedown', filter=filters.in_drawer)
    def _drawer_pgdn(event):
        ui.core.inspector.status_message = ''
        ui.core.inspector.viewport.scroll(ui._drawer_viewport_rows(), ui._drawer_viewport_rows())
        ui.app.invalidate()

    @kb.add('enter', filter=filters.in_drawer)
    def _drawer_enter(event):
        insp = ui.core.inspector
        block = insp.viewport.current_block if insp.focus_pane != 'nav' and insp.section != 'report' else None
        arts = (block or {}).get('artifacts') if block and not block.get('expandable') else None
        if arts and len(arts) == 1:
            insp.status_message = tr('正在读取产物内容…', 'Loading artifact content…')
            ui.app.invalidate()
            ui._spawn_bg_action(
                tr('正在读取产物内容', 'Loading artifact content'),
                insp.open_artifact,
                arts[0],
                exclusive=False,
                on_finally=lambda: ui._focus_drawer_pane(),
            )
            return
        insp.activate_current()
        ui._focus_drawer_pane()
        ui.app.invalidate()

    @kb.add('/', filter=filters.in_drawer)
    def _drawer_search(event):
        ui.core.inspector.status_message = ''
        ui.core.inspector.searching = True
        ui.search_input.text = ui.core.inspector.search_query
        ui.search_input.buffer.cursor_position = len(ui.search_input.text)
        ui.app.layout.focus(ui.search_input)
        ui.app.invalidate()

    @kb.add('n', filter=filters.in_drawer)
    def _drawer_next(event):
        query = ui.core.inspector.search_query
        found = ui.core.inspector.viewport.find(query, backward=False)
        ui.core.inspector.status_message = (
            tr(f'未找到：{query.strip()}', f'Not found: {query.strip()}')
            if (query.strip() and not found)
            else ''
        )
        ui.app.invalidate()

    @kb.add('N', filter=filters.in_drawer)
    def _drawer_prev(event):
        query = ui.core.inspector.search_query
        found = ui.core.inspector.viewport.find(query, backward=True)
        ui.core.inspector.status_message = (
            tr(f'未找到：{query.strip()}', f'Not found: {query.strip()}')
            if (query.strip() and not found)
            else ''
        )
        ui.app.invalidate()

    @kb.add('r', filter=filters.in_drawer)
    def _drawer_retry_pub(event):
        if ui.core.inspector.section == 'report' and not ui._ui_action_busy:
            ui._spawn_bg_action(
                tr('正在重新尝试报告导出', 'Retrying report export'),
                ui.core.inspector.trigger_retry_publication,
                exclusive=False,
            )

    @kb.add('c', filter=filters.in_drawer)
    def _drawer_copy(event):
        osc_queue: list[str] = []
        ui.core.inspector.status_message = tr('正在写入剪贴板…', 'Copying to clipboard…')
        ui.app.invalidate()

        def _flush_osc():
            try:
                for seq in osc_queue:
                    ui.app.output.write_raw(seq)
                if osc_queue:
                    ui.app.output.flush()
            except OSError:
                pass

        ui._spawn_bg_action(
            tr('正在写入剪贴板', 'Copying to clipboard'),
            lambda: ui.core.inspector.copy_selected(write_osc52=osc_queue.append),
            exclusive=False,
            on_finally=_flush_osc,
        )

    @kb.add('x', filter=filters.in_drawer)
    def _drawer_export(event):
        ui.core.inspector.status_message = tr('正在导出文件…', 'Exporting file…')
        ui.app.invalidate()
        ui._spawn_bg_action(
            tr('正在导出文件', 'Exporting file'),
            ui.core.inspector.export_selected,
            exclusive=False,
        )

    @kb.add('a', filter=filters.in_drawer)
    @kb.add('e', filter=filters.in_drawer)
    def _drawer_artifacts(event):
        ui.core.inspector.select_section('artifacts')
        ui.app.invalidate()

    @kb.add('home', filter=filters.in_drawer)
    @kb.add('g', filter=filters.in_drawer)
    def _drawer_top(event):
        ui.core.inspector.status_message = ''
        ui.core.inspector.viewport.following = False
        ui.core.inspector.viewport.cursor = 0
        ui.core.inspector.viewport.scroll_top = 0
        ui.app.invalidate()

    @kb.add('end', filter=filters.in_drawer)
    @kb.add('G', filter=filters.in_drawer)
    def _drawer_end(event):
        ui.core.inspector.status_message = ''
        ui.core.inspector.viewport.latest()
        ui.app.invalidate()

    @kb.add('j', filter=filters.in_drawer)
    def _drawer_vim_down(event):
        _drawer_down(event)

    @kb.add('k', filter=filters.in_drawer)
    def _drawer_vim_up(event):
        _drawer_up(event)

    @kb.add('c-u', filter=filters.in_drawer)
    def _drawer_half_up(event):
        ui.core.inspector.status_message = ''
        half = max(1, ui._drawer_viewport_rows() // 2)
        ui.core.inspector.viewport.scroll(-half, ui._drawer_viewport_rows())
        ui.app.invalidate()

    @kb.add('c-d', filter=filters.in_drawer)
    def _drawer_half_down(event):
        ui.core.inspector.status_message = ''
        half = max(1, ui._drawer_viewport_rows() // 2)
        ui.core.inspector.viewport.scroll(half, ui._drawer_viewport_rows())
        ui.app.invalidate()

    @kb.add('z', filter=filters.in_drawer)
    def _drawer_zoom_copy_safe(event):
        ui.core.inspector.toggle_zoom_copy_safe()
        ui._focus_drawer_pane()
        ui.app.invalidate()

    for _digit in ('1', '2', '3', '4'):
        @kb.add(_digit, filter=filters.in_drawer)
        def _drawer_jump_slot(event, slot_idx=int(_digit) - 1):
            vm = ui.core._cached_vm or ui.core.view_model()
            if 0 <= slot_idx < len(vm.slots):
                if ui.core.inspector.select_agent_by_id(vm.slots[slot_idx].agent_id):
                    ui._focus_drawer_pane()
                    ui.app.invalidate()


def build_key_bindings(ui, KeyBindings, has_focus, Condition):
    """Assemble mutually exclusive key bindings across all 5 interaction domains."""
    kb = KeyBindings()
    filters = _build_filters(ui, has_focus, Condition)
    _bind_global_lifecycle(kb, ui, filters)
    _bind_composer_chat(kb, ui, filters, Condition)
    _bind_inline_form_and_search(kb, ui, filters)
    _bind_card_deck_overlays(kb, ui, filters)
    _bind_inspector_drawer(kb, ui, filters)
    return kb
