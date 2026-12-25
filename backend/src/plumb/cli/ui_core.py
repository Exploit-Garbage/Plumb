"""Pure-Python dual-mode TUI state machine, ViewModel cache, and 10-layer focus stack."""

from dataclasses import replace
from pathlib import Path
import shlex
import sys
import time

from plumb.cli.card_deck import CardDeckController, render_card_deck_lines, validate_inline_form
from plumb.cli.conversation_projection import ConversationProjection
from plumb.cli.i18n import current_lang, tr
from plumb.cli.inspector_drawer import InspectorDrawerState
from plumb.cli.markdown_ft import (
    Fragment,
    FragmentLine,
    bind_prerendered_markdown,
    cell_width,
    flatten_fragment_lines,
)
from plumb.contracts.callable_compat import supports_kwarg
from plumb.cli.sync_renderer import (
    ProgressiveScrollbackCommitter,
    format_startup_banner,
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


def _resolve_view_model_builder():
    """Respect monkeypatches applied to ``plumb.cli.chat_ui.build_research_view_model``."""
    chat_ui_mod = sys.modules.get('plumb.cli.chat_ui')
    if chat_ui_mod is not None:
        fn = getattr(chat_ui_mod, 'build_research_view_model', None)
        if callable(fn):
            return fn
    return build_research_view_model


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
        conv_init = getattr(controller, 'conversation', None)
        self._last_conv_id: str | None = (
            conv_init.get('conversation_id') if isinstance(conv_init, dict) else None
        )
        self._context_switched_burst: bool = False
        self.ui_busy_label: str = ''
        self._nonblocking_render: bool = False
        self._cached_vm: ResearchViewModel | None = None
        self._cached_vm_struct_key: tuple | None = None
        self._cached_expert_rows: list[dict] = []
        self._cached_has_cleanup: bool = False
        self._cached_queued_leader: bool = False
        self._live_tail: list[FragmentLine] = []
        self._cleanup_gate_order: list[str] = []
        self._cleanup_gate_labels: dict[str, str] = {}
        self._cleanup_gate_explicit_ok: set[str] = set()
        self._context_generation: int = 0
        self._historical_milestones_primed: bool = False
        self._prime_historical_milestones()

    def _prime_historical_milestones(self) -> None:
        if getattr(getattr(self.controller, 'transcript', None), 'historical_resume', False) and not self._historical_milestones_primed:
            state = self.controller.state if isinstance(self.controller.state, dict) else {}
            if state:
                self.milestones.prime(state, list(getattr(self.controller, 'agents', ()) or ()))
                self._historical_milestones_primed = True

    def reset_for_context(self):
        self._context_generation += 1
        self.scheduler.reset()
        self.milestones.reset()
        self.committer.reset()
        self.projections.clear()
        self.deck = CardDeckController()
        self.inspector.reset()
        self._context_switched_burst = True
        self._cached_vm = None
        self._cached_vm_struct_key = None
        self._cached_expert_rows = []
        self._live_tail = []
        self._cleanup_gate_order.clear()
        self._cleanup_gate_labels.clear()
        self._cleanup_gate_explicit_ok.clear()
        self._historical_milestones_primed = False
        self._prime_historical_milestones()

    def _configured_roots_for_form(self) -> tuple[str, ...] | None:
        settings = getattr(getattr(self.controller, 'terminal', None), 'settings', None)
        if settings is None:
            return None
        return tuple(settings.read_roots)

    def _onboard_prefill_value(self) -> str:
        fn = getattr(self.controller, 'onboard_prefill_value', None)
        if callable(fn):
            try:
                if supports_kwarg(fn, 'allow_io'):
                    return str(fn(allow_io=not self._nonblocking_render) or '')
                return str(fn() or '')
            except Exception:
                return ''
        return ''

    def _fallback_workspace_str(self) -> str:
        cached = getattr(self.controller, '_cached_workspace_str', None)
        if cached:
            return str(cached)
        ws = getattr(getattr(getattr(self.controller, 'terminal', None), 'args', None), 'workspace', None)
        return str(ws) if ws else str(Path.cwd())

    def active_view_model(self, *, width: int = 80) -> ResearchViewModel:
        if (
            self._cached_vm is not None
            and self._cached_vm_struct_key is not None
            and len(self._cached_vm_struct_key) >= 3
            and self._cached_vm_struct_key[2] == current_lang()
            and self._cached_vm_struct_key[0] == getattr(self.controller, 'state_version', self._cached_vm_struct_key[0])
        ):
            return self._cached_vm
        return self.view_model(width=width)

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
        vm = self.active_view_model()
        current = compute_hud_expanded(rows, has_active_task=vm.has_active_task, user_override=self.hud_user_override)
        self.hud_user_override = not current
        return self.hud_user_override

    def hud_expanded(self, rows: int) -> bool:
        vm = self.active_view_model()
        return compute_hud_expanded(rows, has_active_task=vm.has_active_task, user_override=self.hud_user_override)

    def view_model(self, *, now: float | None = None, width: int = 80) -> ResearchViewModel:
        from plumb.cli.expert_projection import expert_rows
        from plumb.cli.i18n import current_lang
        from plumb.cli.working import elapsed_text, frame_at

        ctrl = self.controller
        wall_now = time.monotonic() if now is None else now
        transcript = getattr(ctrl, 'transcript', None)
        tool_rev = getattr(transcript, 'tool_revision', 0)
        dlg = getattr(ctrl, 'dialogue', None)
        state = ctrl.state if isinstance(ctrl.state, dict) else {}
        agents = getattr(ctrl, 'agents', ()) or ()
        state_ver = getattr(ctrl, 'state_version', None)
        carousel_s = getattr(self.scheduler, 'carousel_s', SwarmSlotScheduler.CAROUSEL_SECONDS)
        slot_rotation_tick = int(wall_now // carousel_s) if carousel_s > 0 else 0
        queued_len = len(ctrl.queued_messages()) if hasattr(ctrl, 'queued_messages') else 0
        # Keyed on state_version + tool_revision + lang + width + 6s slot_rotation_tick
        # (NEVER transcript.revision or poll_version, so streaming chat tokens never rebuild ViewModel!)
        struct_key = (
            state_ver if state_ver is not None else getattr(ctrl, 'poll_version', None),
            tool_rev,
            current_lang(),
            int(width),
            slot_rotation_tick,
            id(state),
            state.get('status'),
            id(agents),
            len(agents),
            queued_len,
            bool(getattr(ctrl, 'working', False)),
            bool(getattr(dlg, 'working', False)),
            bool(getattr(ctrl, 'exiting', False)),
            getattr(dlg, 'reply_state_text', ''),
            bool(getattr(ctrl, 'needs_onboarding', False)),
        )
        if (
            self._cached_vm is not None
            and struct_key[0] is not None
            and self._cached_vm_struct_key == struct_key
        ):
            active_any = bool(getattr(ctrl, 'working', False)) or any(
                a.get('status') == 'running' for a in agents if isinstance(a, dict)
            )
            state_since = getattr(ctrl, 'state_since', None)
            elapsed = elapsed_text(state_since, wall_now) if state_since is not None and active_any else ''
            spinner = frame_at(wall_now) if active_any else '●'
            slots, active_count, overflow = self.scheduler.schedule(
                self._cached_expert_rows,
                now=wall_now,
                has_cleanup_pending=self._cached_has_cleanup,
                has_queued_leader_input=self._cached_queued_leader,
            )
            self._cached_vm = replace(
                self._cached_vm,
                slots=slots,
                active_count=active_count,
                overflow_active=overflow,
                elapsed=elapsed,
                spinner=spinner,
            )
            return self._cached_vm

        rows = expert_rows(
            list(agents), state=state, include_progress=False, transcript=transcript,
        )
        self._cached_expert_rows = rows
        builder = _resolve_view_model_builder()
        self._cached_vm = builder(
            ctrl, scheduler=self.scheduler, now=wall_now, rows=rows,
        )
        self._cached_vm_struct_key = struct_key
        cleanup_raw = state.get('cleanup_pending')
        self._cached_has_cleanup = bool(
            isinstance(cleanup_raw, dict)
            and cleanup_raw.get('blocked', True)
            and not cleanup_raw.get('dependency_only')
        )
        self._cached_queued_leader = any(
            row.get('status') == 'queued' for row in state.get('leader_inputs', ()) if isinstance(row, dict)
        )
        return self._cached_vm

    def sync_view_requests(self) -> None:
        cur_conv = getattr(self.controller, 'conversation', None)
        cur_conv_id = cur_conv.get('conversation_id') if isinstance(cur_conv, dict) else None
        if self.last_context is not self.controller.transcript:
            prev_conv_id = self._last_conv_id
            preserve_overlay = (prev_conv_id is None or prev_conv_id == cur_conv_id)
            preserved_form = self.deck.form if preserve_overlay else None
            preserved_ctrl_c = self.deck.ctrl_c_open if preserve_overlay else False
            preserved_help = self.deck.help_open if preserve_overlay else False
            preserved_focused = self.deck.focused if preserve_overlay else False
            self.last_context = self.controller.transcript
            self._last_conv_id = cur_conv_id
            self.reset_for_context()
            if preserved_form is not None or preserved_ctrl_c or preserved_help:
                self.deck.form = preserved_form
                self.deck.ctrl_c_open = preserved_ctrl_c
                self.deck.help_open = preserved_help
                self.deck.focused = preserved_focused
        else:
            self._last_conv_id = cur_conv_id

        cards = (
            self.controller.pending_cards(allow_io=not self._nonblocking_render)
            if supports_kwarg(self.controller.pending_cards, 'allow_io')
            else self.controller.pending_cards()
        )
        self.deck.sync_cards(cards)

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
                fallback_workspace=self._fallback_workspace_str(),
            )
        elif req == 'resume':
            self.inspector.close_drawer()
            self.deck.open_resume_picker(self.controller.resume_candidates)
        elif req == 'goal':
            self.inspector.close_drawer()
            self.deck.open_goal_form()
        elif req == 'help':
            self.inspector.close_drawer()
            self.deck.toggle_help()
        elif req == 'onboard':
            self.inspector.close_drawer()
            self.deck.open_onboard_model_form(self._onboard_prefill_value())
        elif req == 'inspect:report':
            self.inspector.open_drawer(section='report')
        elif req == 'inspect:trace':
            self.inspector.open_drawer(section='trace')
        elif req == 'inspect:artifacts':
            self.inspector.open_drawer(section='artifacts')
        elif req in ('inspect:experts', 'members'):
            self.inspector.open_drawer(section='experts')
        elif req == 'timeline':
            self.inspector.open_drawer(section='experts', agent_id=self.controller.agent_id)

    def startup_banner_lines(self, *, cols: int) -> list[FragmentLine]:
        args = getattr(getattr(self.controller, 'terminal', None), 'args', None)
        settings = getattr(getattr(self.controller, 'terminal', None), 'settings', None)
        ws_val = getattr(args, 'workspace', None) or self._fallback_workspace_str()
        return format_startup_banner(
            workspace=str(ws_val),
            product=str(getattr(args, 'product', 'default')),
            authorized_roots=tuple(getattr(settings, 'read_roots', ()) or ()),
            width=cols,
        )

    def scrollback_context_token(self) -> tuple:
        """Monotonic identity token across ``/new``, ``/resume``, ``A -> B -> A``, and direct transcript swaps."""
        conv = getattr(self.controller, 'conversation', None)
        conv_id = conv.get('conversation_id') if isinstance(conv, dict) else None
        return (
            getattr(self.controller, '_conversation_generation', 0),
            id(self.controller.transcript),
            conv_id,
            self._context_generation,
        )

    def _projected_entries(self, *, fresh: bool = False) -> list:
        proj = self.projections.setdefault(self.controller.transcript, ConversationProjection())
        if fresh and proj._cached_entries:
            proj._cache_key = None
        return proj.update(self.controller)

    def snapshot_projection_entries(self) -> list:
        """Capture an immutable shallow snapshot of projected ChatEntry items for one render frame."""
        return [replace(e) for e in self._projected_entries(fresh=True)]

    def is_projection_shortened(self, snapshot: list) -> bool:
        return len(self._projected_entries(fresh=True)) < len(snapshot)

    def is_projection_invalidated(self, snapshot: list) -> bool:
        latest = self._projected_entries(fresh=True)
        if len(latest) < len(snapshot):
            return True
        return any(old_e.key != new_e.key for old_e, new_e in zip(snapshot, latest))

    def has_settled_projection_drift(self, snapshot: list) -> bool:
        """Return True if any non-streaming entry's text changed while background prewarm was running."""
        latest = self._projected_entries(fresh=True)
        if len(latest) < len(snapshot):
            return False
        for old_e, new_e in zip(snapshot, latest):
            if old_e.key != new_e.key:
                return True
            if not new_e.streaming and (old_e.streaming or old_e.text != new_e.text):
                return True
        return any(not e.streaming for e in latest[len(snapshot):])

    def has_any_projection_drift(self, snapshot: list) -> bool:
        latest = self._projected_entries(fresh=True)
        if len(latest) != len(snapshot):
            return True
        return any(
            old_e.key != new_e.key or old_e.text != new_e.text or old_e.streaming != new_e.streaming
            for old_e, new_e in zip(snapshot, latest)
        )

    def pending_heavy_markdown_blocks(self, *, cols: int, entries: list | None = None) -> list[str]:
        """Collect uncommitted heavy Markdown blocks to prewarm on a worker thread before rendering."""
        if self.inspector.open:
            return []
        resolved = self._projected_entries() if entries is None else entries
        return self.committer.pending_heavy_blocks(resolved, width=max(24, int(cols)))

    def _fold_historical_burst(self, new_commits: list[FragmentLine]) -> list[FragmentLine]:
        if not self._context_switched_burst:
            return new_commits
        self._context_switched_burst = False
        if len(new_commits) <= self.MAX_HISTORICAL_COMMIT_LINES:
            return new_commits
        folded = len(new_commits) - self.MAX_HISTORICAL_COMMIT_LINES
        fold_notice: list[FragmentLine] = [
            [('class:text.muted', tr(
                f'  ⋯ 已折叠更早的 {folded} 行历史对话以保证终端流畅（按 Ctrl+O 检视台可查阅完整记录）',
                f'  ⋯ Folded {folded} earlier historical lines for smooth scrolling (press Ctrl+O for full log)',
            ))],
            [],
        ]
        return fold_notice + new_commits[-self.MAX_HISTORICAL_COMMIT_LINES:]

    def collect_scrollback_and_tail(
        self,
        *,
        cols: int,
        rows: int,
        now: float | None = None,
        entries: list | None = None,
        prerendered: dict | None = None,
        suspend_scrollback: bool = False,
        expected_token: tuple | None = None,
    ) -> list[FragmentLine]:
        """Collect newly committed scrollback lines and refresh elastic live tail."""
        vm = self.view_model(now=now, width=cols)
        self.sync_view_requests()
        if suspend_scrollback or self.inspector.open:
            return []
        if expected_token is not None and self.scrollback_context_token() != expected_token:
            return []

        commit_lines: list[FragmentLine] = []
        if not self.banner_printed:
            self.banner_printed = True
            commit_lines.extend(self.startup_banner_lines(cols=cols))

        resolved = self._projected_entries() if entries is None else entries
        self._prime_historical_milestones()
        chips = self.milestones.update(self.controller.state, self.controller.agents, now=time.time())
        max_live = max(3, min(18, (rows * 60) // 100))
        with bind_prerendered_markdown(prerendered):
            new_commits, live_tail = self.committer.collect(
                resolved,
                milestones=chips,
                zero_days=vm.zero_days,
                retracted_zero_days=vm.retracted_zero_days,
                track_zero_day_retractions=vm.has_active_task,
                causal_badges=vm.causal_badges,
                width=max(24, cols),
                max_live_lines=max_live,
            )
        commit_lines.extend(self._fold_historical_burst(new_commits))
        if self.ui_busy_label:
            live_tail = [*live_tail, [('class:work.active', f'  ⠋ {self.ui_busy_label}…')]]
        self._live_tail = live_tail
        return commit_lines

    def live_tail_fragments(self) -> list[Fragment]:
        return flatten_fragment_lines(self._live_tail)

    def live_tail_height(self) -> int:
        return len(self._live_tail)

    def card_deck_fragments(self, width: int) -> list[Fragment]:
        vm = self._resolve_cleanup_gate_vm(self.active_view_model(width=width))
        lines = render_card_deck_lines(self.deck, vm, width=width)
        return flatten_fragment_lines(lines)

    def card_deck_height(self, width: int) -> int:
        vm = self._resolve_cleanup_gate_vm(self.active_view_model(width=width))
        return len(render_card_deck_lines(self.deck, vm, width=width))

    def hud_fragments(self, cols: int, rows: int) -> list[Fragment]:
        vm = self.active_view_model(width=cols)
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

    def _has_open_completion(self, composer) -> bool:
        if composer is None:
            return False
        area = getattr(composer, 'area', None)
        buf = getattr(area, 'buffer', None)
        state = getattr(buf, 'complete_state', None)
        return bool(state is not None and getattr(state, 'completions', None))

    def handle_escape(self, *, composer=None, allow_sync_stop_reply: bool = True) -> str:
        """Strict 10-layer Z-Order single-layer Esc unwind.

        Z10 cleanup_gate (locked) -> Z8 ctrl_c_bar -> Z7 help -> Z6 completion_menu ->
        Z5 inspector_drawer -> Z4 resume_picker -> Z3 inline_form (incl. onboard Step 2 skip) ->
        Z2 focused_card_deck -> Z1 composer_edit_queued -> Z0 live_reply stop.
        """
        # Z10: cleanup gate is strictly locked against Esc dismissal
        if self.deck.cleanup_gate_active or self.controller.exiting:
            return 'cleanup_gate_locked'

        # Z8 & Z7: top-most inline modal overlays (ctrl_c_bar / help) ALWAYS unwind first,
        # never leaking through to an underlying onboard Step 2 form or resume picker!
        surface = self.deck.active_surface
        if surface in ('ctrl_c_bar', 'help'):
            self.deck.escape()
            return 'deck_dismissed'

        # Z6: completion menu dismisses cleanly even while inside the Inspector Drawer
        if self._has_open_completion(composer):
            composer.area.buffer.cancel_completion()
            return 'completion_closed'

        # Z5: Inspector Drawer (search -> zoom -> preview -> close drawer)
        if self.inspector.open:
            return self.inspector.handle_escape()

        # Z3 special case: Onboard Step [2/3] skip ONLY when Step 2 form is the topmost active surface
        if surface == 'form' and self.deck.form is not None and self.deck.form.kind == 'onboard_check':
            configured = self._configured_roots_for_form()
            default_roots = shlex.join(configured) if configured else ''
            self.deck.open_onboard_scope_form(default_roots, verification_state='unverified')
            return 'onboard_skipped_check'

        # Z4 / Z3 / Z2: resume_picker -> other inline forms -> focused card deck
        if self.deck.escape():
            return 'deck_dismissed'

        # Z1: composer queued-message edit cancel
        if composer is not None and composer.escape():
            return 'composer_cancelled'

        # Z0: stop live Leader reply (offload off event loop when called from async ChatUI!)
        if self.controller.dialogue.working:
            if allow_sync_stop_reply:
                self.controller.stop_reply()
                return 'reply_stopped'
            return 'stop_reply_needed'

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
        validation_err = validate_inline_form(form, text)
        if validation_err:
            form.error = validation_err
            return 'validation_error'
        value = text.strip()
        try:
            if form.kind == 'authorize_path':
                self.controller.save_configuration_roots(value, action_metadata=form.metadata)
            elif form.kind == 'external_input':
                meta = form.metadata or {}
                self.controller.fulfill_external_input(meta['work_order_id'], meta['request_id'], value)
            elif form.kind == 'goal_input':
                self.controller.goal(value)
            elif form.kind == 'onboard_model':
                ep = self.controller.save_onboard_model(value)
                summary = (
                    f"{ep['base_url']} ({ep['model']} · {ep['protocol']})"
                    if isinstance(ep, dict) and ep.get('base_url')
                    else value
                )
                fingerprint = (
                    ep.get('fingerprint')
                    if isinstance(ep, dict) and ep.get('fingerprint') is not None
                    else (
                        (
                            ep.get('base_url', ''),
                            ep.get('model', ''),
                            ep.get('protocol', ''),
                            ep.get('auth_mode', ''),
                        )
                        if isinstance(ep, dict)
                        else (value,)
                    )
                )
                self.deck.open_onboard_check_form(summary, fingerprint=fingerprint, endpoint_spec=ep)
                return 'next_step'
            elif form.kind == 'onboard_check':
                configured = self._configured_roots_for_form()
                default_roots = shlex.join(configured) if configured else ''
                if value.lower() in ('s', 'skip'):
                    self.deck.open_onboard_scope_form(default_roots, verification_state='unverified')
                    return 'next_step'
                meta = form.metadata or {}
                if meta.get('probed') and meta.get('ok'):
                    self.deck.open_onboard_scope_form(default_roots, verification_state='verified')
                    return 'next_step'
                probe_fn = getattr(self.controller, 'probe_onboard_connectivity', None)
                if callable(probe_fn):
                    res = probe_fn()
                    ok = bool(res.get('ok'))
                    form.metadata = {
                        **meta,
                        'probed': True,
                        'ok': ok,
                        'verification_state': 'verified' if ok else 'failed',
                    }
                    if ok:
                        form.error = ''
                        form.status_line = str(res.get('message') or '')
                        self.deck.open_onboard_scope_form(default_roots, verification_state='verified')
                        return 'next_step'
                    form.status_line = ''
                    form.error = str(res.get('message') or tr('端点推理实测未通过', 'Model streaming probe failed'))
                    return 'error'
                self.deck.open_onboard_scope_form(default_roots, verification_state='unverified')
                return 'next_step'
            elif form.kind == 'onboard_scope':
                vstate = str((form.metadata or {}).get('verification_state') or 'unverified')
                if supports_kwarg(self.controller.save_onboard_scope, 'verification_state'):
                    self.controller.save_onboard_scope(value, verification_state=vstate)
                else:
                    self.controller.save_onboard_scope(value)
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

    def footer_hint_fragments(self, cols: int, *, rows: int = 30, newline_hint: str | None = None) -> list[Fragment]:
        nl_hint = newline_hint or tr('⌃J 换行', '⌃J newline')
        surface = self.deck.active_surface
        if surface == 'cleanup_gate':
            return [('class:state.danger', tr(
                ' 正在等待清理回执确认 · 若远端失联可再按 Ctrl+C 保留未确认账本退出本地终端',
                ' Awaiting cleanup receipts · press Ctrl+C again to detach locally if remote host is unreachable',
            ))]
        if surface == 'ctrl_c_bar':
            return [('class:state.warn', tr(
                ' P 暂停研究 · Q 或再按 Ctrl+C 安全清理并退出 · Esc 继续',
                ' P pause research · Q or Ctrl+C verify cleanup & exit · Esc resume',
            ))]
        if surface == 'help':
            return [('class:work.active', tr(' 按 Esc 或 ? 关闭快捷键提示', ' Press Esc or ? to dismiss shortcuts'))]
        if surface == 'resume_picker':
            return [('class:work.active', tr(
                ' ↑↓ 选择历史会话 · Enter 打开 · Esc 取消',
                ' ↑↓ select conversation · Enter open · Esc cancel',
            ))]
        if self.deck.focused and surface == 'card':
            return [('class:work.active', tr(
                ' ◀▶ 切卡片 · Enter 确认 · E 修改目录 · D 跳过 · Esc 回输入框',
                ' ◀▶ switch card · Enter confirm · E edit roots · D skip · Esc back to input',
            ))]
        vm = self.active_view_model(width=cols)
        items = [
            ('↵', tr('发送', 'send')),
            (nl_hint.split()[0], tr('换行', 'newline')),
        ]
        if vm.queued_messages:
            items.append(('↑', tr(f'改排队({vm.queued_messages})', f'edit({vm.queued_messages})')))
        if vm.has_active_task:
            items.append(('^T', tr('折叠专家', 'fold HUD') if self.hud_expanded(rows) else tr('展开专家', 'expand HUD')))
            items.append(('^O', tr('检视台', 'Inspector')))
        if self.deck.cards:
            items.append(('⇧Tab', tr(f'待确认({len(self.deck.cards)})', f'cards({len(self.deck.cards)})')))
        items.extend([
            ('Esc', tr('停回复', 'stop')),
            ('^C', tr('暂停/退出', 'pause/quit')),
            ('?', tr('快捷键', 'help')),
        ])

        out: list[Fragment] = [('', ' ')]
        used = 1
        for cap, desc in items:
            chunk_w = cell_width(cap) + 1 + cell_width(desc) + 2
            if used + chunk_w > cols and len(out) > 1:
                break
            out.append(('class:key.cap', cap))
            out.append(('class:key.desc', f' {desc}  '))
            used += chunk_w
        return out
