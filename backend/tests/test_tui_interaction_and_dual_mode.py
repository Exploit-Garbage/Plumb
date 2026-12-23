"""Tests for Layer 6: 9-command cleanup, non-hijacking CardDeck, InspectorDrawer, and EXIT_CLEANUP_GATE."""

from pathlib import Path
from types import SimpleNamespace
import unittest

from plumb.cli.card_deck import CardDeckController, render_card_deck_lines
from plumb.cli.chat_commands import COMMANDS, known_command
from plumb.cli.chat_ui import ChatUICore
from plumb.cli.inspector_drawer import InspectorDrawerState, VirtualViewport
from plumb.cli.markdown_ft import fragments_plain_text
from plumb.cli.terminal_chat import ChatController
from plumb.cli.terminal_render import Transcript
from plumb.contracts.ui_stream import CardAction, PendingInteractionCard


class CommandCleanupAndLegacyRemovalTest(unittest.TestCase):
    def test_exact_nine_core_commands_and_legacy_commands_removed(self):
        self.assertEqual(
            set(COMMANDS),
            {'/new', '/resume', '/goal', '/inspect', '/report', '/config', '/continue', '/stop', '/exit'},
        )
        for removed in (
            '/queue', '/edit', '/withdraw', '/apply', '/dismiss', '/retry',
            '/agents', '/experts', '/agent', '/tools', '/questions', '/trace',
            '/reply-stop', '/pause', '/status', '/retry-publication', '/quit', '/help', '/configure',
        ):
            self.assertFalse(known_command(removed), f'Legacy command should be removed: {removed}')

    def test_deprecated_tui_modules_physically_deleted(self):
        cli_dir = Path(__file__).resolve().parents[1] / 'src' / 'plumb' / 'cli'
        for name in ('pinned_conversation.py', 'queued_reader.py', 'streaming_tail.py', 'expert_reader.py'):
            self.assertFalse((cli_dir / name).exists(), f'Deprecated module still exists: {name}')


class NonHijackingCardDeckAndCleanupGateTest(unittest.TestCase):
    def _card(self, card_id, kind='authorization', title='授权读取目录'):
        return PendingInteractionCard(
            card_id=card_id,
            kind=kind,
            title=title,
            summary='请求读取 /workspace/app',
            detail_lines=('确认前不读文件',),
            actions=(
                CardAction('enter', '同意并开始', 'authorize_confirm', primary=True),
                CardAction('e', '修改目录', 'authorize_edit'),
                CardAction('d', '暂不执行', 'dismiss_message', destructive=True),
            ),
            metadata={'message_id': 'msg-1', 'action': 'start', 'text': 'audit'},
        )

    def test_incoming_cards_never_steal_focus_and_esc_never_exits_config(self):
        deck = CardDeckController()
        deck.sync_cards([self._card('auth:1'), self._card('ext:2', kind='external_input', title='补充信息')])
        # Invariant: focus remains in Composer until user explicitly shifts focus!
        self.assertFalse(deck.focused)
        self.assertTrue(deck.focus_deck())
        self.assertEqual(deck.current_card.card_id, 'auth:1')
        deck.next_card()
        self.assertEqual(deck.current_card.card_id, 'ext:2')

        # Opening /config form and pressing Esc cleanly dismisses without exiting or keeping pending
        deck.open_config_form(('/workspace/app',))
        self.assertIsNotNone(deck.form)
        self.assertTrue(deck.escape())
        self.assertIsNone(deck.form)
        self.assertFalse(deck.focused)

    def test_ctrl_c_two_step_and_strict_cleanup_gate_exit_code_1(self):
        service = SimpleNamespace(
            pause=lambda tid, **kw: {'task_id': tid, 'status': 'pausing', 'cleanup_pending': {
                'blocked': True,
                'reason': 'waiting remote cleanup',
                'ownership_note': 'owned',
                'operations': [{'operation_id': 'op-1', 'operation': 'stop container', 'status': 'running', 'cleanup_confirmed': False}],
                'session_ids': [],
                'recovery': 'wait',
            }},
            open_conversation=lambda cid: {'conversation_id': cid, 'task_id': 'task-1', 'messages': []},
            cancel_conversation_response=lambda *a, **kw: {'cancel_requested': False},
            pending_interaction_cards=lambda *a, **kw: (),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-1', 'messages': []}
        ctrl.state = {'task_id': 'task-1', 'status': 'running'}
        core = ChatUICore(ctrl)

        # 1st Ctrl+C opens 16ms confirmation bar without immediately pausing or exiting
        self.assertEqual(core.handle_ctrl_c(), 'bar_opened')
        self.assertTrue(core.deck.ctrl_c_open)
        self.assertFalse(ctrl.exiting)
        self.assertEqual(ctrl.state['status'], 'running')

        # 2nd Ctrl+C (or pressing Q) enters EXIT_CLEANUP_GATE & triggers pause/cleanup
        self.assertEqual(core.handle_ctrl_c(), 'exiting')
        self.assertTrue(core.deck.cleanup_gate_active)
        self.assertTrue(ctrl.exiting)
        # Esc MUST NOT bypass cleanup gate
        self.assertFalse(core.deck.escape())
        self.assertTrue(core.deck.cleanup_gate_active)
        # Unconfirmed cleanup MUST report exit_code == 1 (redline!)
        self.assertTrue(ctrl.cleanup_unconfirmed)
        self.assertEqual(ctrl.exit_code, 1)

        # Render cleanup gate checklist and verify operation_id visibility
        vm = core.view_model(now=10.0)
        rendered = fragments_plain_text(render_card_deck_lines(core.deck, vm, width=88))
        self.assertIn('op-1', rendered)
        self.assertIn('等待确认回执', rendered)


class InspectorDrawerVirtualViewportAndSingleEscTest(unittest.TestCase):
    def test_o_viewport_virtual_slicing_and_single_esc_return(self):
        vp = VirtualViewport()
        blocks = [{'key': f'b-{i}', 'markdown': f'Line number {i} content'} for i in range(2000)]
        vp.set_blocks(blocks, width=80)
        # Strictly O(viewport_rows): never inflates with '\n' * start
        sliced = vp.visible_slice(viewport_rows=20)
        self.assertEqual(len(sliced), 20)
        vp.scroll(-500, viewport_rows=20)
        sliced2 = vp.visible_slice(viewport_rows=20)
        self.assertEqual(len(sliced2), 20)
        self.assertTrue(vp.find('Line number 42'))

        ctrl = SimpleNamespace(task_id=None, agents=[], state={}, transcript=Transcript())
        drawer = InspectorDrawerState(ctrl)
        drawer.open_drawer(section='experts')
        self.assertTrue(drawer.open)
        drawer.searching = True
        self.assertEqual(drawer.handle_escape(), 'search_closed')
        self.assertTrue(drawer.open)
        self.assertEqual(drawer.handle_escape(), 'drawer_closed')
        self.assertFalse(drawer.open)

    def test_resume_command_opens_inline_picker_without_30s_countdown(self):
        convs = [
            {'conversation_id': 'conv-1', 'title': '第一次排查', 'status': 'paused'},
            {'conversation_id': 'conv-2', 'title': '第二次排查', 'status': 'completed'},
        ]
        opened = []
        service = SimpleNamespace(
            list_conversations=lambda: convs,
            open_conversation=lambda cid: (opened.append(cid) or {'conversation_id': cid, 'task_id': None, 'messages': []}),
            conversation_stream=lambda cid, cursors=None: {'events': [], 'cursors': {}},
            pending_interaction_cards=lambda *a, **kw: (),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-0', 'task_id': None, 'messages': []}
        core = ChatUICore(ctrl)

        ctrl.submit('/resume')
        core.sync_view_requests()
        self.assertEqual(len(core.deck.resume_items), 2)
        core.deck.move_resume(1)
        self.assertEqual(core.submit_resume_selection(), 'resumed')
        self.assertEqual(opened[-1], 'conv-2')

    def test_no_blind_authorization_under_overlays_and_shlex_join_paths_with_spaces(self):
        saved_paths = []
        service = SimpleNamespace(pending_interaction_cards=lambda *a, **kw: ())
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=SimpleNamespace(read_roots=('/workspace/My Project App',)),
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': None, 'messages': []}
        ctrl.save_configuration_roots = lambda text, **kw: saved_paths.append(text)
        core = ChatUICore(ctrl)
        auth_card = PendingInteractionCard(
            card_id='auth:1',
            kind='authorization',
            title='授权读取目录',
            summary='audit',
            actions=(CardAction('enter', '同意并开始', 'authorize_confirm', primary=True),),
            metadata={'action': 'start', 'text': 'audit'},
        )
        core.deck.sync_cards([auth_card])

        # Open Ctrl+C overlay -> active_surface != 'card' -> Enter MUST NOT blindly authorize!
        core.handle_ctrl_c()
        self.assertEqual(core.deck.active_surface, 'ctrl_c_bar')
        self.assertEqual(core.execute_card_action('enter'), 'blocked_by_overlay')
        self.assertEqual(saved_paths, [])

        # Dismiss overlay -> now card is visible -> authorize uses shlex.join preserving spaces!
        core.handle_escape()
        self.assertEqual(core.deck.active_surface, 'card')
        self.assertEqual(core.execute_card_action('enter'), 'authorized')
        self.assertEqual(saved_paths, ["'/workspace/My Project App'"])

        # Card primary action must NOT use emerald green verdict.ok
        rendered_frags = render_card_deck_lines(core.deck, core.view_model(now=1.0), width=80)
        styles = [s for line in rendered_frags for s, _t in line]
        self.assertNotIn('class:verdict.ok', styles)

    def test_inspector_open_artifact_survives_sync_and_caches_report_reads(self):
        report_calls = []
        art_calls = []
        service = SimpleNamespace(
            report=lambda tid: (report_calls.append(tid) or {'task_id': tid, 'status': 'running', 'work_orders_by_status': {}}),
            agent_artifact=lambda tid, aid, ref: (art_calls.append((tid, aid, ref)) or {'content': 'artifact body'}),
            pending_interaction_cards=lambda *a, **kw: (),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-1', 'messages': []}
        ctrl.agents = [
            {'agent_id': 'ag-1', 'expert_id': 'a1', 'label': 'A1', 'role': 'expert', 'lane': 'w1', 'status': 'running', 'work_orders': []},
            {'agent_id': 'ag-2', 'expert_id': 'a2', 'label': 'A2', 'role': 'expert', 'lane': 'w2', 'status': 'completed',
             'work_orders': [{'work_order_id': 'w2', 'artifacts': [{'artifact_ref': 'ref-2', 'relative_path': 'out.md'}]}]},
        ]
        core = ChatUICore(ctrl)
        core.inspector.open_drawer(section='artifacts')
        core.inspector.selected_agent_id = 'ag-1'
        core.inspector.refresh(detail_width=60)
        # Open artifact belonging to ag-2 while selected_agent_id is ag-1
        core.inspector.open_artifact({'reference': 'ref-2', 'name': 'out.md', 'status': 'accepted', 'agent_id': 'ag-2'})
        self.assertEqual(art_calls, [('task-1', 'ag-2', 'ref-2')])
        self.assertIsNotNone(core.inspector.artifact_preview)
        # Must survive subsequent sync_view_requests (no details_request='timeline' self-destruct!)
        core.sync_view_requests()
        self.assertIsNotNone(core.inspector.artifact_preview)
        self.assertEqual(core.inspector.section, 'artifacts')

        # Report section refresh must cache across repeated 60fps frames when poll_version is unchanged
        core.inspector.select_section('report')
        core.inspector.refresh(detail_width=60)
        core.inspector.refresh(detail_width=60)
        core.inspector.refresh(detail_width=60)
        self.assertEqual(len(report_calls), 1)

    def test_terminal_input_decodes_modify_other_keys_and_kitty_csi_u(self):
        from plumb.cli.terminal_input import _TerminalReplies, decode_extended_key

        shift_enter_mok = decode_extended_key('\x1b[27;2;13~')
        self.assertEqual(shift_enter_mok.data, '\n')
        shift_enter_csi = decode_extended_key('\x1b[13;2u')
        self.assertEqual(shift_enter_csi.data, '\n')
        ctrl_c_csi = decode_extended_key('\x1b[99;5u')
        self.assertEqual(ctrl_c_csi.data, '\x03')
        ctrl_o_csi = decode_extended_key('\x1b[111;5u')
        self.assertEqual(ctrl_o_csi.data, '\x0f')
        esc_csi = decode_extended_key('\x1b[27u')
        self.assertEqual(esc_csi.data, '\x1b')
        self.assertIs(decode_extended_key('\x1b[57441u'), False)

        parser = _TerminalReplies()
        seq = [SimpleNamespace(key='escape', data='\x1b')] + [
            SimpleNamespace(key=ch, data=ch) for ch in '[27;2;13~'
        ]
        out = parser.read(seq)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].data, '\n')

        # prompt_toolkit >= 3.0.38 Vt100Parser emits Shift+Enter as a SINGLE ControlM KeyPress!
        single_ptk_keypress = [SimpleNamespace(key='c-m', data='\x1b[27;2;13~')]
        out_single = parser.read(single_ptk_keypress)
        self.assertEqual(len(out_single), 1)
        self.assertEqual(out_single[0].data, '\n')
        self.assertNotEqual(out_single[0].key, 'c-m')

    def test_inspector_linear_nav_25_experts_binary_empty_preview_and_evidence_refs(self):
        ev_calls = []
        art_calls = []

        def _read_art(tid, aid, ref):
            art_calls.append((tid, aid, ref))
            if ref == 'bin-1':
                return {'binary': True, 'text': '', 'bytes': 2048, 'media_type': 'application/octet-stream'}
            if ref == 'empty-1':
                return {'binary': False, 'text': '', 'bytes': 0, 'media_type': 'text/plain'}
            return {'binary': False, 'text': 'Nested fence:\n```python\nprint(1)\n```', 'media_type': 'text/markdown'}

        service = SimpleNamespace(
            agent_artifact=_read_art,
            agent_evidence=lambda tid, aid, ref: (ev_calls.append((tid, aid, ref)) or {'binary': False, 'text': 'raw evidence payload'}),
            pending_interaction_cards=lambda *a, **kw: (),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=SimpleNamespace(read_roots=()),  # Remote SSH empty read_roots!
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-1', 'messages': []}
        ctrl.agents = [
            {
                'agent_id': f'ag-{i}',
                'expert_id': f'vuln_{i}',
                'label': f'专家{i}',
                'role': 'expert',
                'lane': f'w-{i}',
                'status': 'running',
                'evidence_references': [{'reference': f'ev-{i}', 'source': 'port_bus'}] if i == 1 else [],
                'work_orders': [{
                    'work_order_id': f'w-{i}',
                    'artifacts': [
                        {'artifact_ref': 'bin-1', 'relative_path': 'dump.bin'},
                        {'artifact_ref': 'empty-1', 'relative_path': 'empty.txt'},
                        {'artifact_ref': 'doc-1', 'relative_path': 'notes.md', 'media_type': 'text/markdown'},
                    ] if i == 1 else [],
                }],
            }
            for i in range(1, 26)
        ]
        core = ChatUICore(ctrl)

        # 1. /inspect @ag-3 must strip '@' and select ag-3 cleanly
        ctrl.submit('/inspect @ag-3')
        core.sync_view_requests()
        self.assertTrue(core.inspector.open)
        self.assertEqual(core.inspector.selected_agent_id, 'ag-3')

        # 2. 25 experts on 16-row viewport must keep all 4 section headers visible & traverse out of 'experts'
        core.inspector.refresh(detail_width=64)
        nav_lines = core.inspector.render_nav_lines(26, 16)
        nav_plain = fragments_plain_text(nav_lines)
        for sec_title in ('全部专家', '产物与证据', '结算与完整报告', '耗时与调用链'):
            self.assertIn(sec_title, nav_plain)

        core.inspector.expert_index = 24
        core.inspector.move_nav(1)
        self.assertEqual(core.inspector.section, 'artifacts')
        core.inspector.move_nav(1)
        self.assertEqual(core.inspector.section, 'report')
        core.inspector.move_nav(-1)
        self.assertEqual(core.inspector.section, 'artifacts')
        core.inspector.move_nav(-1)
        self.assertEqual(core.inspector.section, 'experts')
        self.assertEqual(core.inspector.expert_index, 24)

        # 3. Artifacts section lists both work-order artifacts AND evidence_references, and never dumps Python dict!
        core.inspector.select_section('artifacts')
        core.inspector.refresh(detail_width=64, force=True)
        art_md = '\n'.join(b['markdown'] for b in core.inspector.viewport.blocks_by_key.values())
        self.assertIn('dump.bin', art_md)
        self.assertIn('ev-1', art_md)

        core.inspector.open_artifact({'reference': 'bin-1', 'name': 'dump.bin', 'agent_id': 'ag-1'})
        self.assertIn('2048 字节', core.inspector.artifact_preview[1])
        self.assertNotIn("{'binary':", core.inspector.artifact_preview[1])

        core.inspector.open_artifact({'reference': 'empty-1', 'name': 'empty.txt', 'agent_id': 'ag-1'})
        self.assertIn('空文件', core.inspector.artifact_preview[1])
        self.assertNotIn("{'binary':", core.inspector.artifact_preview[1])

        core.inspector.open_artifact({'reference': 'ev-1', 'source': 'port_bus', 'agent_id': 'ag-1'})
        self.assertEqual(ev_calls, [('task-1', 'ag-1', 'ev-1')])
        self.assertIn('raw evidence payload', core.inspector.artifact_preview[1])

        # 4. Remote SSH empty read_roots == () must NOT pre-fill Path.cwd() in /config form!
        ctrl.submit('/config')
        core.sync_view_requests()
        self.assertEqual(core.deck.form.value, '')

    def test_stateful_cleanup_gate_tracks_confirmed_receipts_without_fabricating_on_failure(self):
        ops_state = {
            'task_id': 'task-cl',
            'status': 'pausing',
            'cleanup_pending': {
                'blocked': True,
                'operations': [{'operation_id': 'op-a', 'operation': 'stop app', 'status': 'running'}],
                'session_ids': ['sess-b'],
            },
        }
        service = SimpleNamespace(pending_interaction_cards=lambda *a, **kw: ())
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-cl', 'messages': []}
        ctrl.state = ops_state
        ctrl.worker = object()  # Still working -> cleanup_unconfirmed is False while waiting
        core = ChatUICore(ctrl)
        core.deck.enter_cleanup_gate()

        core.view_model(now=1.0)
        plain0 = ''.join(t for _s, t in core.card_deck_fragments(88))
        self.assertIn('已确认 0/2', plain0)
        self.assertIn('op-a', plain0)
        self.assertIn('sess-b', plain0)

        # op-a receives durable cleanup receipt and disappears from cleanup_pending['operations']
        ctrl.state = {
            'task_id': 'task-cl',
            'status': 'pausing',
            'cleanup_pending': {
                'blocked': True,
                'operations': [],
                'session_ids': ['sess-b'],
            },
        }
        core.view_model(now=2.0)
        plain1 = ''.join(t for _s, t in core.card_deck_fragments(88))
        self.assertIn('已确认 1/2', plain1)
        self.assertIn('已收到清理回执', plain1)

        # If worker exits while task is STILL pausing (cleanup_unconfirmed == True), sess-b MUST NOT be marked confirmed!
        ctrl.worker = None
        ctrl.state = {'task_id': 'task-cl', 'status': 'pausing', 'cleanup_pending': None}
        self.assertTrue(ctrl.cleanup_unconfirmed)
        core.view_model(now=3.0)
        resolved_vm = core._resolve_cleanup_gate_vm(core._cached_vm)
        by_id = {item.operation_id: item for item in resolved_vm.cleanup_items}
        self.assertFalse(by_id['sess-b'].confirmed)

    def test_chat_ui_instantiation_atomic_dec2026_redraw_and_single_enter_completion(self):
        import asyncio
        import sys
        from unittest.mock import patch

        events_order = []

        class _Filter:
            def __init__(self, fn=lambda: True):
                self.fn = fn

            def __and__(self, other):
                return _Filter(lambda: self.fn() and other.fn())

            def __or__(self, other):
                return _Filter(lambda: self.fn() or other.fn())

        class _EventHook:
            def __iadd__(self, _cb):
                return self

        class _FakeBuffer:
            def __init__(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None
                self.on_text_changed = _EventHook()

            def reset(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None

            def append_to_history(self):
                pass

            def insert_text(self, s):
                self.text += s
                self.cursor_position = len(self.text)

            def apply_completion(self, comp):
                self.text = comp.text
                self.cursor_position = len(self.text)

        class _FakeTextArea:
            def __init__(self, **_kw):
                self.buffer = _FakeBuffer()

            @property
            def text(self):
                return self.buffer.text

            @text.setter
            def text(self, val):
                self.buffer.text = val
                self.buffer.cursor_position = 0

        class _FakeKeyBindings:
            def __init__(self):
                self.handlers = []

            def add(self, *keys, filter=None):
                def _dec(fn):
                    self.handlers.append((keys, filter, fn))
                    return fn
                return _dec

        class _FakeOutput:
            def get_size(self):
                return SimpleNamespace(rows=32, columns=100)

            def write_raw(self, data):
                events_order.append(('write_raw', data))

            def flush(self):
                events_order.append(('flush', None))

        class _FakeRenderer:
            full_screen = False

            def erase(self, leave_alternate_screen=True):
                events_order.append(('erase', leave_alternate_screen))

            def reset(self):
                events_order.append(('reset', None))

        class _FakeApp:
            def __init__(self, **kw):
                self.kw = kw
                self.output = _FakeOutput()
                self.renderer = _FakeRenderer()
                self.style = kw.get('style')
                self.color_depth = kw.get('color_depth')
                self.input = SimpleNamespace()
                self.is_done = False
                self.layout = SimpleNamespace(
                    focus=lambda _el: None,
                    has_focus=lambda _el: True,
                )

            def _redraw(self):
                events_order.append(('redraw', None))

            def invalidate(self):
                events_order.append(('invalidate', None))

        pt_modules = {
            'prompt_toolkit': SimpleNamespace(),
            'prompt_toolkit.application': SimpleNamespace(Application=_FakeApp),
            'prompt_toolkit.completion': SimpleNamespace(
                Completer=object,
                Completion=lambda text, start_position=0, display_meta='': SimpleNamespace(
                    text=text, start_position=start_position, display_meta=display_meta,
                ),
            ),
            'prompt_toolkit.filters': SimpleNamespace(Condition=_Filter, has_focus=lambda _el: _Filter()),
            'prompt_toolkit.history': SimpleNamespace(InMemoryHistory=lambda: object()),
            'prompt_toolkit.key_binding': SimpleNamespace(KeyBindings=_FakeKeyBindings),
            'prompt_toolkit.layout': SimpleNamespace(
                ConditionalContainer=lambda content, filter=None: SimpleNamespace(content=content, filter=filter),
                Float=lambda **kw: SimpleNamespace(**kw),
                FloatContainer=lambda **kw: SimpleNamespace(**kw),
                HSplit=lambda children: SimpleNamespace(children=children),
                Layout=lambda container, focused_element=None: SimpleNamespace(container=container, focused_element=focused_element),
                VSplit=lambda children: SimpleNamespace(children=children),
                Window=lambda *a, **kw: SimpleNamespace(args=a, kw=kw),
            ),
            'prompt_toolkit.layout.controls': SimpleNamespace(FormattedTextControl=type('FTC', (), {'__init__': lambda self, *a, **kw: None})),
            'prompt_toolkit.layout.menus': SimpleNamespace(CompletionsMenu=lambda **kw: SimpleNamespace(**kw)),
            'prompt_toolkit.output.color_depth': SimpleNamespace(
                ColorDepth=SimpleNamespace(
                    DEPTH_24_BIT='24bit', DEPTH_8_BIT='8bit', DEPTH_4_BIT='4bit', DEPTH_1_BIT='1bit',
                ),
            ),
            'prompt_toolkit.renderer': SimpleNamespace(
                print_formatted_text=lambda _out, _frags, _style, color_depth=None: events_order.append(('print_ft', color_depth)),
            ),
            'prompt_toolkit.styles': SimpleNamespace(Style=SimpleNamespace(from_dict=lambda d: d)),
            'prompt_toolkit.widgets': SimpleNamespace(TextArea=_FakeTextArea),
        }

        with patch.dict(sys.modules, pt_modules):
            sys.modules.pop('plumb.cli.composer', None)
            from plumb.cli.chat_ui import ChatUI
            from plumb.cli.sync_renderer import BEGIN_SYNC, END_SYNC

            service = SimpleNamespace(pending_interaction_cards=lambda *a, **kw: ())
            terminal = SimpleNamespace(
                _service=lambda: service,
                settings=None,
                args=SimpleNamespace(workspace='/workspace/demo', product='default'),
            )
            ctrl = ChatController(terminal)
            ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': None, 'messages': []}
            ui = ChatUI(ctrl)

            # 1. Initial subscription cursor must use repo_version == 0
            cur = ui._initial_cursor_for(service, 'conv-1')
            self.assertEqual(cur.repo_version, 0)

            # 2. DEC Mode 2026 scrollback commit MUST synchronously call app._redraw() BEFORE END_SYNC!
            asyncio.run(ui._write_scrollback_sync([[('class:text.primary', 'hello scrollback')]]))
            names = [ev[0] for ev in events_order]
            self.assertEqual(events_order[0], ('write_raw', BEGIN_SYNC))
            self.assertLess(names.index('redraw'), len(events_order) - 2)
            self.assertEqual(events_order[-2], ('write_raw', END_SYNC))
            self.assertEqual(events_order[-1], ('flush', None))

            # 3. Single-Enter slash command completion executes immediately (returns False), @mention appends space (returns True)
            ui.composer.area.buffer.text = '/res'
            ui.composer.area.buffer.complete_state = SimpleNamespace(
                current_completion=SimpleNamespace(text='/resume'),
                completions=[SimpleNamespace(text='/resume')],
            )
            self.assertFalse(ui.composer.select_completion())
            self.assertEqual(ui.composer.area.text, '/resume')

            ui.composer.area.buffer.text = '@ag'
            ui.composer.area.buffer.complete_state = SimpleNamespace(
                current_completion=SimpleNamespace(text='@ag-1'),
                completions=[SimpleNamespace(text='@ag-1')],
            )
            self.assertTrue(ui.composer.select_completion())
            self.assertEqual(ui.composer.area.text, '@ag-1 ')


if __name__ == '__main__':
    unittest.main()
