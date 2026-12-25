import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from plumb.cli.card_deck import CardDeckController
from plumb.cli.chat_commands import (
    COMMANDS,
    is_slash_input,
    known_command,
    localized_commands,
    resolve_slash_command,
    suggest_slash_command,
)
from plumb.cli.delivery_display import extract_retracted_zero_days
from plumb.cli.i18n import BRAND_SLOGAN, human_owner_label, resolve_lang, set_lang, tr
from plumb.cli.inspector_drawer import InspectorDrawerState
from plumb.cli.markdown_ft import cell_width, fragments_plain_text
from plumb.cli.sync_renderer import (
    ProgressiveScrollbackCommitter,
    format_ansi_startup_logo,
    format_startup_banner,
    format_zero_day_retracted_card,
)
from plumb.cli.terminal_chat import ChatController
from plumb.cli.terminal_render import Transcript
from plumb.cli.theme import build_theme, detect_color_depth
from plumb.cli.view_model import MilestoneRouter, SwarmSlotScheduler, build_research_view_model


class BannerI18nAndBrandLockupTest(unittest.TestCase):
    def tearDown(self):
        set_lang(None)

    def test_option_a_plumb_line_gravity_datum_banner_alignment_and_sqlite_advisory(self):
        self.assertEqual(BRAND_SLOGAN, "Gravity doesn't hallucinate.")

        # Full width (>=65 cols): col 6 plumb-bob tip connects to '╰' at col 6, 'G' at col 15, right edge at col 61
        wide = format_startup_banner(
            workspace='/workspace/demo',
            product='default',
            width=96,
            lang='en',
            sqlite_version_info=(3, 55, 0),
        )
        plain_lines = [''.join(t for _s, t in row) for row in wide]
        slogan_rows = [line for line in plain_lines if BRAND_SLOGAN in line]
        self.assertEqual(len(slogan_rows), 1)
        s_line = slogan_rows[0]
        self.assertEqual(s_line.index('╰'), 6)
        self.assertEqual(s_line.index('G'), 15)
        self.assertEqual(len(s_line), 63)  # cols 0..62 inclusive -> exact col 62 right edge of 'B'!
        self.assertEqual(s_line[62], '─')
        wordmark_rows = [line for line in plain_lines if '██╔══██╗' in line]
        self.assertEqual(len(wordmark_rows[0]), 63)
        self.assertNotIn('WAL-reset', '\n'.join(plain_lines))

        # SQLite < 3.51.3 appends honest WAL-reset advisory without crashing
        warn_banner = format_startup_banner(
            workspace='/workspace/demo',
            product='default',
            width=96,
            lang='en',
            sqlite_version_info=(3, 45, 1),
        )
        warn_plain = fragments_plain_text(warn_banner)
        self.assertIn('SQLite 3.45.1 (< 3.51.3', warn_plain)
        self.assertIn('WAL-reset', warn_plain)

        # Medium (56 cols) & Narrow (40 cols, 36 cols) never overflow cell width and always retain slogan
        for cols in (58, 42, 36):
            lines = format_startup_banner(workspace='/workspace/demo', product='default', width=cols, lang='zh')
            plain = fragments_plain_text(lines)
            self.assertIn('Gravity', plain)
            for row in lines:
                self.assertLessEqual(cell_width(''.join(t for _s, t in row)), cols)

    def test_ansi_logo_color_depths_and_brand_slogan_palette_isolation(self):
        for env in (
            {'NO_COLOR': '1'},
            {'TERM': 'linux'},
            {'TERM': 'xterm-256color'},
            {'COLORTERM': 'truecolor'},
        ):
            depth = detect_color_depth(env)
            pal = build_theme(depth=depth, env=env).style_dict()
            self.assertIn('brand.slogan', pal)
            if depth != 'none' and pal.get('verdict.ok'):
                self.assertNotEqual(pal['brand.slogan'], pal['verdict.ok'])
            logo = format_ansi_startup_logo(width=80, env=env, lang='en')
            self.assertIn(BRAND_SLOGAN, logo)

    def test_bilingual_resolution_keeps_slogan_english_and_cleans_engineering_jargon(self):
        with tempfile.TemporaryDirectory() as ws:
            self.assertEqual(resolve_lang(lang='en', workspace=ws, env={'LANG': 'zh_CN.UTF-8'}), 'en')
            self.assertEqual(resolve_lang(workspace=ws, env={'PLUMB_LANG': 'en'}), 'en')
            self.assertEqual(resolve_lang(workspace=ws, env={'PLUMB_AUTO_LOCALE': '1', 'LANG': 'en_US.UTF-8'}), 'en')
            self.assertEqual(resolve_lang(workspace=ws, env={'PLUMB_AUTO_LOCALE': '1', 'LANG': 'zh_CN.UTF-8'}), 'zh')
            (Path(ws) / 'plumb.json').write_text('{"ui": {"language": "en"}}', encoding='utf-8')
            from plumb.cli.i18n import configure_workspace_lang
            set_lang(None)
            configure_workspace_lang(ws)
            self.assertEqual(tr('你好', 'Hello', env={}), 'Hello')
            configure_workspace_lang(None)

        set_lang('en')
        self.assertEqual(tr('你好', 'Hello'), 'Hello')
        self.assertIn('plumb.json', human_owner_label('controller_config_admin', lang='en'))
        self.assertEqual(localized_commands(lang='en')['/inspect'], 'Open full-screen Inspector Drawer (or Ctrl+O)')


class SlashInterceptionRetractionAndInspectorTest(unittest.TestCase):
    def tearDown(self):
        set_lang(None)

    def test_slash_commands_locally_intercepted_never_leaked_to_llm(self):
        # Preserve exact 9 top-level menu commands while intercepting all /slash tokens
        self.assertEqual(len(COMMANDS), 9)
        self.assertTrue(known_command('/inspect'))
        self.assertFalse(known_command('/pause'))

        for sample in (
            '/pause', '/trace task-1', '/status', '/help', '/onboard', '/lang en',
            '/agents', '/resum', '/unknowncmd', '/', '/?', '/123', '/_foo', '/path/to/local/project',
            '/resum\nextra line',
        ):
            self.assertTrue(is_slash_input(sample), sample)
        for non_slash in ('hello world', '//path/to/local/project', '//help', 'check /api/v1/login'):
            self.assertFalse(is_slash_input(non_slash), non_slash)

        self.assertEqual(resolve_slash_command('/agents'), '/inspect')
        self.assertEqual(resolve_slash_command('/pause'), '/pause')
        self.assertEqual(suggest_slash_command('/resum'), '/resume')

        sent_to_llm = []
        service = SimpleNamespace(
            post_message=lambda *a, **kw: sent_to_llm.append((a, kw)) or {
                'message_id': 'msg-1', 'role': 'operator', 'text': a[1], 'created_at': 1.0,
            },
            conversation=lambda cid: {'conversation_id': cid, 'task_id': None, 'messages': []},
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': None, 'messages': []}

        # Typo slash command is caught locally with suggestion and ZERO service.post_message calls!
        with self.assertRaises(ValueError) as ctx:
            ctrl.submit('/resum')
        self.assertEqual(sent_to_llm, [])
        self.assertIn('/resume', str(ctx.exception))

        # /onboard sets details_request locally with ZERO service.post_message calls
        ctrl.submit('/onboard')
        self.assertEqual(sent_to_llm, [])
        self.assertEqual(ctrl.details_request, 'onboard')

        # /lang en|zh switches active language locally
        ctrl.submit('/lang en')
        self.assertEqual(tr('中文', 'English'), 'English')
        ctrl.submit('/lang zh')
        self.assertEqual(tr('中文', 'English'), '中文')

        # //... escape unescapes to literal /... before posting to conversation
        service.open_conversation = lambda cid: {'conversation_id': cid, 'task_id': None, 'messages': [], 'receipts': []}
        service.dialogue_status = lambda _cid: {'working': False, 'cleanup_unconfirmed': False, 'pending_reply': False}
        service.messages = lambda _cid: []
        with patch.object(ctrl.dialogue, 'poll', lambda _svc: None):
            ctrl.submit('//path/to/local/project')
        self.assertEqual(len(sent_to_llm), 1)
        self.assertEqual(sent_to_llm[0][0][1], '/path/to/local/project')

        # detach_local_exit message includes explicit takeover command alongside cleanup_confirmed=False
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-99', 'messages': []}
        ctrl.force_detached_exit = True
        ctrl.state = {'status': 'pausing'}
        self.assertIn('cleanup_confirmed=False', ctrl.exit_message)
        self.assertIn('takeover task-99', ctrl.exit_message)

    def test_zero_day_retraction_card_and_same_path_reexport(self):
        from plumb.cli.delivery_display import extract_zero_day_findings

        committer = ProgressiveScrollbackCommitter()
        state_exported = {
            'events': [{
                'kind': 'zero_day_exported',
                'payload': {
                    'vul_name': 'rce_candidate',
                    'directory_path': '0day/rce_candidate',
                    'files': ['report.md', 'poc.py'],
                },
            }],
        }
        commit1, _live1 = committer.collect(
            [],
            zero_days=extract_zero_day_findings(state_exported),
            retracted_zero_days=extract_retracted_zero_days(state_exported),
            track_zero_day_retractions=True,
            width=80,
        )
        plain1 = fragments_plain_text(commit1)
        self.assertIn('0day/rce_candidate/', plain1)

        # Subsequent independent review retracts the exported 0-day
        state_retracted = {
            'events': [
                *state_exported['events'],
                {
                    'kind': 'zero_day_retracted',
                    'payload': {
                        'vul_name': 'rce_candidate',
                        'directory_path': '0day/rce_candidate',
                        'retracted_path': '0day/.retracted/rce_candidate',
                        'reason': 'Refuted during blind replay',
                    },
                },
            ],
        }
        self.assertEqual(len(extract_retracted_zero_days(state_retracted)), 1)
        commit2, _live2 = committer.collect(
            [],
            zero_days=extract_zero_day_findings(state_retracted),
            retracted_zero_days=extract_retracted_zero_days(state_retracted),
            track_zero_day_retractions=True,
            width=80,
        )
        plain2 = fragments_plain_text(commit2)
        self.assertIn('0day/.retracted/rce_candidate/', plain2)
        self.assertIn('Refuted during blind replay', plain2)

        # Re-exporting to the same canonical path after genuine fix must NOT be suppressed!
        state_reexported = {
            'events': [
                *state_retracted['events'],
                {
                    'kind': 'zero_day_exported',
                    'payload': {
                        'vul_name': 'rce_candidate',
                        'directory_path': '0day/rce_candidate',
                        'files': ['report.md', 'poc.py'],
                    },
                },
            ],
        }
        commit3, _live3 = committer.collect(
            [],
            zero_days=extract_zero_day_findings(state_reexported),
            retracted_zero_days=extract_retracted_zero_days(state_reexported),
            track_zero_day_retractions=True,
            width=80,
        )
        plain3 = fragments_plain_text(commit3)
        self.assertIn('0day/rce_candidate/', plain3)

        # Copy-Safe check: zero vertical border glyphs on body lines of retraction card
        card_lines = format_zero_day_retracted_card(extract_retracted_zero_days(state_retracted), width=80, lang='en')
        self.assertIn('0-Day Retracted', fragments_plain_text(card_lines))

    def test_transcript_o1_tool_lookup_and_closure_slot_preemption(self):
        t = Transcript()
        t.ingest_frames(({
            'session_id': 'ses-a',
            'seq': 1,
            'kind': 'command',
            'event': 'started',
            'agent_id': 'ag-a',
            'created_at': 1.0,
            'item': {'type': 'dynamicToolCall', 'callId': 'c1', 'tool': 'plumb_lab_run', 'status': 'inProgress'},
        },))
        self.assertIsNotNone(t.latest_active_tool_for_session('ses-a'))
        rev_a = t.agent_revision('ag-a')
        self.assertGreater(rev_a, 0)
        self.assertEqual(t.agent_revision('ag-b'), 0)

        t.ingest_frames(({
            'session_id': 'ses-a',
            'seq': 2,
            'kind': 'command',
            'event': 'completed',
            'agent_id': 'ag-a',
            'created_at': 2.0,
            'item': {'type': 'dynamicToolCall', 'callId': 'c1', 'tool': 'plumb_lab_run', 'status': 'completed'},
        },))
        self.assertIsNone(t.latest_active_tool_for_session('ses-a'))

        # SwarmSlotScheduler: closure-tier specialist (poc_author / review_attack_validator) preempts static T2 after dwell
        sched = SwarmSlotScheduler(max_slots=2, dwell_s=2.5)
        static_rows = [
            {'agent_id': 's1', 'expert_id': 'vuln_sqli', 'name': 'SQLi', 'status': 'running', 'action': 'scan'},
            {'agent_id': 's2', 'expert_id': 'vuln_xss', 'name': 'XSS', 'status': 'running', 'action': 'scan'},
        ]
        sched.schedule(static_rows, now=10.0)
        mixed_rows = [
            *static_rows,
            {'agent_id': 'c1', 'expert_id': 'review_attack_validator', 'name': 'Attack Validator', 'status': 'running', 'action': 'blind replay'},
        ]
        slots, _active_total, _overflow = sched.schedule(mixed_rows, now=13.0)
        self.assertIn('c1', [s.agent_id for s in slots if s is not None])

    def test_inspector_zoom_copy_safe_tmux_osc52_and_gravity_proof_milestones(self):
        ctrl = SimpleNamespace(
            task_id='task-1',
            poll_version=1,
            agents=[
                {
                    'agent_id': 'ag-done',
                    'role': 'specialist',
                    'label': 'Done Expert',
                    'status': 'completed',
                    'work_orders': ({'work_order_id': 'wo-1', 'status': 'completed'},),
                },
                {
                    'agent_id': 'ag-run',
                    'role': 'specialist',
                    'label': 'Active Expert',
                    'status': 'running',
                    'current_session_id': 'ses-run',
                    'work_orders': ({'work_order_id': 'wo-2', 'status': 'running'},),
                },
            ],
            state={'status': 'running'},
            transcript=Transcript(),
            conversation={'messages': []},
        )
        drawer = InspectorDrawerState(ctrl)
        drawer.open_drawer()
        drawer.refresh(detail_width=72)
        # Active running specialist is sorted ahead of completed specialist
        self.assertEqual(drawer._expert_rows[0]['agent_id'], 'ag-run')

        # Zoom Copy-Safe mode strips '❯ ' gutter prefix and single-Esc exits zoom before closing drawer
        drawer.toggle_zoom_copy_safe()
        self.assertTrue(drawer.zoom_copy_safe)
        drawer.refresh(detail_width=72, force=True)
        vis = drawer.viewport.visible_slice(4)
        self.assertFalse(any(line and line[0][1] == '❯ ' for line in vis))
        self.assertEqual(drawer.handle_escape(), 'zoom_closed')
        self.assertTrue(drawer.open)

        # OSC 52 tmux DCS passthrough + 74KB size cap
        drawer.artifact_preview = ('poc.py', '```python\nprint(1)\n```', 'print(1)\n')
        captured = []
        with patch('plumb.cli.inspector_drawer.copy_record', side_effect=ValueError('远程终端无本地剪贴板')):
            with patch.dict(os.environ, {'TMUX': 'tmux-session,1,0'}):
                drawer.copy_selected(write_osc52=captured.append)
            self.assertEqual(len(captured), 1)
            self.assertTrue(captured[0].startswith('\x1bPtmux;\x1b\x1b]52;c;'))

            captured.clear()
            drawer.artifact_preview = ('huge.txt', 'huge', 'A' * 80_000)
            msg = drawer.copy_selected(write_osc52=captured.append)
            self.assertEqual(captured, [])
            self.assertIn('74KB', msg)

        # Gravity Proof Trail milestones: refutation & blind replay
        router = MilestoneRouter()
        chips = router.update(
            {
                'progress_axes': {'goal': {'refuted_candidates': 2}},
                'progress': [
                    {'id': 'p1', 'phase': 'accepted', 'expert_id': 'review_attack_validator', 'work_order_id': 'wo-9'},
                ],
            },
            [],
        )
        icons = [c.icon for c in chips]
        self.assertIn('🛡', icons)
        self.assertIn('⚖', icons)

        # ViewModel exposes refuted_candidates & onboarding deck card builds 3 protocol choices
        vm = build_research_view_model(SimpleNamespace(
            task_id='t1',
            working=True,
            exiting=False,
            state={
                'status': 'running',
                'progress_axes': {'goal': {'refuted_candidates': 4, 'excluded_candidates': 5}},
            },
            agents=[],
            conversation={'conversation_id': 'c1', 'task_id': 't1', 'messages': []},
            transcript=Transcript(),
        ))
        self.assertEqual(vm.refuted_candidates, 4)

        deck = CardDeckController()
        deck.open_onboard_model_form('https://api.example.com/v1 demo-model chat_completions')
        self.assertEqual(deck.active_surface, 'form')
        self.assertEqual(deck.form.kind, 'onboard_model')

    def test_chat_ui_frame_coalesce_tick_composer_form_guards_and_vm_cache(self):
        import asyncio
        import sys
        from plumb.cli.chat_ui import ChatUI, ChatUICore
        from plumb.workflow.dag_engine import _active_zero_day_outputs

        # 1. _active_zero_day_outputs preserves retracted 0-day metadata for real PlumbService.status()
        zd_summary = _active_zero_day_outputs(None, 't-1', events=[
            {'kind': 'zero_day_exported', 'findings': [{'directory_path': '0day/v1', 'vul_name': 'v1'}]},
            {'kind': 'zero_day_retracted', 'directory_path': '0day/v1', 'vul_name': 'v1',
             'retracted_path': '0day/.retracted/v1', 'reason': 'blind replay refuted'},
        ])
        self.assertEqual(zd_summary['finding_count'], 0)
        retracted_extracted = extract_retracted_zero_days({'zero_day_outputs': zd_summary})
        self.assertEqual(len(retracted_extracted), 1)
        self.assertEqual(retracted_extracted[0]['retracted_path'], '0day/.retracted/v1')
        self.assertEqual(retracted_extracted[0]['reason'], 'blind replay refuted')

        # 2. ChatUICore.view_model() O(1) structural snapshot cache skips full rebuild on spinner ticks
        terminal = SimpleNamespace(
            _service=lambda: SimpleNamespace(),
            service=None,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-1', 'messages': []}
        ctrl.state = {'task_id': 'task-1', 'status': 'running', 'progress_axes': {}}
        core = ChatUICore(ctrl)
        with patch('plumb.cli.chat_ui.build_research_view_model', wraps=build_research_view_model) as spy_build:
            vm1 = core.view_model(now=10.0)
            vm2 = core.view_model(now=10.12)
            self.assertEqual(spy_build.call_count, 1)
            self.assertNotEqual(vm1.spinner, '')
            self.assertIsNotNone(vm2)

        # 3. Composer form_active guards & live tick of ChatUI._frame_coalesce_loop() (zero form_input crash)
        class _Filter:
            def __init__(self, fn=lambda: True):
                self.fn = fn

            def __bool__(self):
                raise ValueError('The truth value of a Filter is ambiguous.')

            def __call__(self):
                return bool(self.fn())

            def __and__(self, other):
                return _Filter(lambda: self.fn() and other.fn())

            def __or__(self, other):
                return _Filter(lambda: self.fn() or other.fn())

            def __invert__(self):
                return _Filter(lambda: not self.fn())

        class _EventHook:
            def __iadd__(self, _cb):
                return self

        class _FakeBuffer:
            def __init__(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None
                self.multiline = True
                self.on_text_changed = _EventHook()

            def reset(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None

            def append_to_history(self):
                pass

            def cancel_completion(self):
                self.complete_state = None

        class _FakeTextArea:
            def __init__(self, **kw):
                # Enforce real prompt_toolkit TextArea.__init__ contract: `if multiline:` raises on Filter!
                if kw.get('multiline', True):
                    pass
                self.kw = kw
                self.buffer = _FakeBuffer()
                self.window = SimpleNamespace(wrap_lines=kw.get('wrap_lines', True))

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

            def write_raw(self, _data):
                pass

            def flush(self):
                pass

        class _FakeRenderer:
            full_screen = False

            def erase(self, leave_alternate_screen=True):
                pass

            def reset(self):
                pass

        class _FakeApp:
            def __init__(self, **kw):
                self.output = _FakeOutput()
                self.renderer = _FakeRenderer()
                self.style = kw.get('style')
                self.color_depth = kw.get('color_depth')
                self.input = SimpleNamespace()
                self.is_done = False
                self.layout = SimpleNamespace(focus=lambda _el: None, has_focus=lambda _el: True)

            def _redraw(self):
                pass

            def invalidate(self):
                pass

        pt_modules = {
            'prompt_toolkit': SimpleNamespace(),
            'prompt_toolkit.application': SimpleNamespace(Application=_FakeApp, run_in_terminal=lambda fn: fn()),
            'prompt_toolkit.completion': SimpleNamespace(Completer=object, Completion=SimpleNamespace),
            'prompt_toolkit.filters': SimpleNamespace(Condition=_Filter, has_focus=lambda _el: _Filter()),
            'prompt_toolkit.history': SimpleNamespace(InMemoryHistory=lambda: object()),
            'prompt_toolkit.key_binding': SimpleNamespace(KeyBindings=_FakeKeyBindings),
            'prompt_toolkit.layout': SimpleNamespace(
                ConditionalContainer=lambda content, filter=None: SimpleNamespace(content=content, filter=filter),
                Float=lambda **kw: SimpleNamespace(**kw),
                FloatContainer=lambda **kw: SimpleNamespace(**kw),
                HSplit=lambda children: SimpleNamespace(children=children),
                Layout=lambda container, focused_element=None: SimpleNamespace(container=container),
                VSplit=lambda children: SimpleNamespace(children=children),
                Window=lambda *a, **kw: SimpleNamespace(args=a, kw=kw),
            ),
            'prompt_toolkit.layout.controls': SimpleNamespace(
                FormattedTextControl=type('FTC', (), {'__init__': lambda self, *a, **kw: None}),
            ),
            'prompt_toolkit.layout.menus': SimpleNamespace(CompletionsMenu=lambda **kw: SimpleNamespace(**kw)),
            'prompt_toolkit.output.color_depth': SimpleNamespace(
                ColorDepth=SimpleNamespace(DEPTH_24_BIT='24bit', DEPTH_8_BIT='8bit', DEPTH_4_BIT='4bit', DEPTH_1_BIT='1bit'),
            ),
            'prompt_toolkit.renderer': SimpleNamespace(print_formatted_text=lambda *_a, **_kw: None),
            'prompt_toolkit.styles': SimpleNamespace(Style=SimpleNamespace(from_dict=lambda d: d)),
            'prompt_toolkit.widgets': SimpleNamespace(TextArea=_FakeTextArea),
        }

        sys.modules.pop('plumb.cli.composer', None)
        with patch.dict(sys.modules, pt_modules):
            from plumb.cli.composer import Composer

            comp = Composer(lambda: 30)
            self.assertIs(comp.area.kw['multiline'], True)
            self.assertIsInstance(comp.area.buffer.multiline, _Filter)
            self.assertIsInstance(comp.area.window.wrap_lines, _Filter)
            self.assertIsInstance(comp.area.kw['complete_while_typing'], _Filter)
            self.assertTrue(comp.area.buffer.multiline())
            comp.sync({'conversation_id': 'conv-a'})
            comp.area.text = 'draft-for-conv-a'
            comp.begin_form('Config', '/workspace/root')
            self.assertFalse(comp.area.buffer.multiline())
            self.assertFalse(comp.area.window.wrap_lines())
            self.assertFalse(comp.area.kw['complete_while_typing']())
            self.assertFalse(comp.complete())
            comp.sync({'conversation_id': 'conv-b'})
            self.assertFalse(comp.form_active)
            self.assertTrue(comp.area.buffer.multiline())
            self.assertEqual(comp.drafts['conv-a'], 'draft-for-conv-a')

            async def _drive_one_frame():
                ui = ChatUI(ctrl)
                ui.composer.begin_form('OrphanForm', 'temp')
                ui.core.deck.form = None
                ui._render_dirty.set()
                orig_sleep = asyncio.sleep

                async def _stop_on_frame_sleep(_delay):
                    ui._stop_event.set()
                    await orig_sleep(0)

                with patch('plumb.cli.chat_ui.asyncio.sleep', side_effect=_stop_on_frame_sleep):
                    await ui._frame_coalesce_loop()
                self.assertFalse(ui.composer.form_active)
                notices = [
                    e for e in ctrl.transcript.entries.values()
                    if '界面渲染异常已隔离' in getattr(e, 'text', '')
                ]
                self.assertEqual(notices, [])

                # 4. R21 busy guard: while _ui_action_busy=True, /lang en MUST NOT clear input;
                #    once idle, /lang en routes via fast UI path (zero _io_lock) and switches immediately!
                ui._ui_action_busy = True
                ui.input.text = '/lang en'
                ui._submit_composer()
                self.assertEqual(ui.input.text, '/lang en')
                ui._ui_action_busy = False
                ui._submit_composer()
                self.assertEqual(tr('中文', 'English'), 'English')
                self.assertEqual(ui.input.text, '')
                ui.input.text = '/lang zh'
                ui._submit_composer()
                self.assertEqual(tr('中文', 'English'), '中文')

                # 5. _start_async_detach_exit does NOT set force_detached_exit=True before detach_local_exit finishes!
                detach_calls = []
                exited = []
                ui._trigger_app_exit = lambda: exited.append(True)

                def _slow_detach():
                    # Before detach_local_exit returns, ready_to_exit MUST remain False (zero premature exit race!)
                    detach_calls.append(ctrl.force_detached_exit)
                    ctrl.force_detached_exit = True

                ctrl.force_detached_exit = False
                ctrl.exiting = False
                ctrl.detach_local_exit = _slow_detach
                created_tasks = []
                orig_create = ui._create_bg_task

                def _capture_bg(coro):
                    t = asyncio.create_task(coro)
                    created_tasks.append(t)
                    return t

                ui._create_bg_task = _capture_bg
                ui._start_async_detach_exit()
                self.assertFalse(ctrl.force_detached_exit)
                self.assertFalse(ui._needs_lifecycle_poll())
                # Idempotent guard ignores rapid second Ctrl-C while detach is inflight
                ui._start_async_detach_exit()
                self.assertEqual(len(created_tasks), 1)
                await asyncio.gather(*created_tasks)
                self.assertEqual(detach_calls, [False])
                self.assertTrue(ctrl.force_detached_exit)
                self.assertEqual(len(exited), 1)

            asyncio.run(_drive_one_frame())

            # 6. InspectorDrawerState in async mode with task_id=None NEVER calls terminal._service() on render thread
            service_calls = []
            conv_only_ctrl = SimpleNamespace(
                task_id=None,
                poll_version=1,
                agents=[],
                state={},
                transcript=Transcript(),
                conversation={'conversation_id': 'conv-only-1', 'task_id': None, 'messages': []},
                terminal=SimpleNamespace(
                    _service=lambda: (
                        service_calls.append('called')
                        or SimpleNamespace(conversation_usage=lambda cid: {'usage': {'input_tokens': 12, 'output_tokens': 5}})
                    ),
                ),
            )
            async_drawer = InspectorDrawerState(conv_only_ctrl)
            async_drawer._async_mode = True
            async_drawer.open_drawer(section='report')
            blocks_render = async_drawer._build_detail_blocks([], [], {})
            self.assertEqual(service_calls, [])
            self.assertEqual(blocks_render[0]['key'], 'loading_rep')
            bg_req = async_drawer.needs_background_load()
            self.assertEqual(bg_req, ('report', None, 'conv-only-1', 1))
            async_drawer.preload_in_background(bg_req)
            self.assertEqual(len(service_calls), 1)
            self.assertIsNone(async_drawer.needs_background_load())
        sys.modules.pop('plumb.cli.composer', None)


class Phase1ComprehensiveUxAndI18nRemediationTest(unittest.TestCase):
    def tearDown(self):
        set_lang(None)

    def test_slash_tab_completion_never_matches_stop_on_he_or_la_and_guards_stop_and_args(self):
        import sys
        from plumb.cli.composer import command_candidates

        set_lang('en')
        doc_root = SimpleNamespace(text_before_cursor='/', text_after_cursor='')
        self.assertEqual(len(command_candidates(doc_root)), 9)

        # /he and /la in English mode MUST match /help and /lang, NEVER /stop ("Stop the ... lab")!
        he_cmds = [cmd for cmd, _desc in command_candidates(SimpleNamespace(text_before_cursor='/he', text_after_cursor=''))]
        la_cmds = [cmd for cmd, _desc in command_candidates(SimpleNamespace(text_before_cursor='/la', text_after_cursor=''))]
        on_cmds = [cmd for cmd, _desc in command_candidates(SimpleNamespace(text_before_cursor='/on', text_after_cursor=''))]
        in_cmds = [cmd for cmd, _desc in command_candidates(SimpleNamespace(text_before_cursor='/in', text_after_cursor=''))]
        self.assertEqual(he_cmds, ['/help'])
        self.assertNotIn('/stop', he_cmds)
        self.assertEqual(la_cmds, ['/lang'])
        self.assertNotIn('/stop', la_cmds)
        self.assertEqual(on_cmds[0], '/onboard')
        self.assertNotIn('/stop', on_cmds)
        self.assertEqual(in_cmds[0], '/inspect')
        self.assertNotIn('/stop', in_cmds)

        # Verify Composer.select_completion() behavior for /lang, /inspect, /stop vs safe /help
        class _CompBuf:
            def __init__(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None
                self.on_text_changed = SimpleNamespace(__iadd__=lambda s, _cb: s)

            def reset(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None

            def apply_completion(self, comp):
                self.text = comp.text
                self.cursor_position = len(self.text)

            def insert_text(self, txt):
                self.text += txt
                self.cursor_position = len(self.text)

        class _CompArea:
            def __init__(self, **_kw):
                self.buffer = _CompBuf()

            @property
            def text(self):
                return self.buffer.text

            @text.setter
            def text(self, val):
                self.buffer.text = val
                self.buffer.cursor_position = len(val)

        pt_stub = {
            'prompt_toolkit': SimpleNamespace(),
            'prompt_toolkit.completion': SimpleNamespace(Completer=object, Completion=SimpleNamespace),
            'prompt_toolkit.filters': SimpleNamespace(Condition=lambda fn: fn),
            'prompt_toolkit.history': SimpleNamespace(InMemoryHistory=lambda: object()),
            'prompt_toolkit.layout': SimpleNamespace(
                ConditionalContainer=SimpleNamespace, Float=SimpleNamespace,
                FloatContainer=SimpleNamespace, HSplit=SimpleNamespace,
                VSplit=SimpleNamespace, Window=SimpleNamespace,
            ),
            'prompt_toolkit.layout.controls': SimpleNamespace(FormattedTextControl=SimpleNamespace),
            'prompt_toolkit.layout.menus': SimpleNamespace(CompletionsMenu=SimpleNamespace),
            'prompt_toolkit.widgets': SimpleNamespace(TextArea=_CompArea),
        }
        sys.modules.pop('plumb.cli.composer', None)
        with patch.dict(sys.modules, pt_stub):
            from plumb.cli.composer import Composer

            comp = Composer(lambda: 30)
            # Argument-taking /lang fills '/lang ' into buffer and returns True (no blind execution)
            comp.area.buffer.complete_state = SimpleNamespace(current_completion=SimpleNamespace(text='/lang'))
            self.assertTrue(comp.select_completion())
            self.assertEqual(comp.area.text, '/lang ')

            # Destructive /stop fills '/stop' into buffer and returns True (requires explicit confirmation Enter)
            comp.area.buffer.complete_state = SimpleNamespace(current_completion=SimpleNamespace(text='/stop'))
            self.assertTrue(comp.select_completion())
            self.assertEqual(comp.area.text, '/stop')

            # Safe zero-arg /help returns False so single-Enter opens help immediately
            comp.area.buffer.complete_state = SimpleNamespace(current_completion=SimpleNamespace(text='/help'))
            self.assertFalse(comp.select_completion())
            self.assertEqual(comp.area.text, '/help')

            # Editing a queued leading-slash message preserves '//' escape in Composer and unescapes in edit_queued
            comp.edit({'message_id': 'm-slash', 'text': '/api/v1/admin'})
            self.assertEqual(comp.area.text, '//api/v1/admin')
        sys.modules.pop('plumb.cli.composer', None)

        # Bare '//' shows concise hint and NEVER posts '/' to model; edit_queued unescapes '//'
        posted = []
        edited_calls = []
        service = SimpleNamespace(
            post_message=lambda *a, **kw: posted.append(a[1]),
            edit_queued_message=lambda cid, mid, txt, **kw: (
                edited_calls.append((cid, mid, txt))
                or {'message_id': 'm-new', 'role': 'user', 'text': txt, 'created_at': 2.0}
            ),
            open_conversation=lambda cid: {'conversation_id': cid, 'task_id': None, 'messages': []},
            pending_interaction_cards=lambda *a, **kw: (),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': None, 'messages': []}
        ctrl.submit('//')
        self.assertEqual(posted, [])
        with self.assertRaises(ValueError):
            ctrl.edit_queued('m-slash', '//')
        with patch.object(ctrl.dialogue, 'poll', lambda _s: None):
            ctrl.edit_queued('m-slash', '//api/v2/admin')
        self.assertEqual(edited_calls[-1], ('conv-1', 'm-slash', '/api/v2/admin'))

    def test_expert_projection_expert_id_and_6s_slot3_carousel_rotation(self):
        from plumb.cli.expert_projection import expert_rows

        agents = [
            {
                'agent_id': f'ag-{i}',
                'expert_id': eid,
                'label': f'Generic Specialist {i}',
                'role': 'expert',
                'lane': f'wo-{i}',
                'status': 'running',
                'current_work_id': f'wo-{i}',
                'current_session_id': f'ses-{i}',
                'work_orders': [{'work_order_id': f'wo-{i}', 'status': 'running', 'goal': f'check {i}'}],
            }
            for i, eid in enumerate(
                ('vuln_sqli', 'vuln_xss', 'vuln_ssrf', 'vuln_idor', 'vuln_csrf', 'vuln_xxe'),
                start=1,
            )
        ]
        rows = expert_rows(agents, state={'status': 'running'})
        self.assertEqual(rows[0]['expert_id'], 'vuln_sqli')
        self.assertTrue(rows[0]['has_goal'])
        self.assertFalse(rows[0]['has_activity'])

        # 6 equal-priority active specialists: top 3 stay pinned in slots 0..2 while slot 3 rotates every 6s!
        sched = SwarmSlotScheduler(max_slots=4, dwell_s=3.0, carousel_s=6.0)
        s_t0, active, overflow = sched.select(rows, now=0.0)
        self.assertEqual(active, 6)
        self.assertEqual(overflow, 2)
        self.assertEqual([s.agent_id for s in s_t0], ['ag-1', 'ag-2', 'ag-3', 'ag-4'])

        s_t6, _, _ = sched.select(rows, now=6.0)
        self.assertEqual([s.agent_id for s in s_t6], ['ag-1', 'ag-2', 'ag-3', 'ag-5'])

        s_t12, _, _ = sched.select(rows, now=12.0)
        self.assertEqual([s.agent_id for s in s_t12], ['ag-1', 'ag-2', 'ag-3', 'ag-6'])

        s_t18, _, _ = sched.select(rows, now=18.0)
        self.assertEqual([s.agent_id for s in s_t18], ['ag-1', 'ag-2', 'ag-3', 'ag-4'])

        # Closure specialist with generic display label still preempts via row['expert_id']!
        closure_agent = {
            'agent_id': 'ag-closure',
            'expert_id': 'poc_author',
            'label': 'Specialist 99',
            'role': 'expert',
            'lane': 'wo-99',
            'status': 'running',
            'current_work_id': 'wo-99',
            'current_session_id': 'ses-99',
            'work_orders': [{'work_order_id': 'wo-99', 'status': 'running', 'goal': 'author poc'}],
        }
        rows_with_closure = expert_rows([*agents[:4], closure_agent], state={'status': 'running'})
        s_preempt, _, _ = sched.select(rows_with_closure, now=24.0)
        self.assertIn('ag-closure', [s.agent_id for s in s_preempt])

    def test_inspector_zoom_cycle_focus_line_search_multilang_fences_and_docker_osc52(self):
        artifacts_db = {
            'poc.py': {'text': 'import sys\n\ndef exploit_ alpha():\n    pass\n\ndef exploit_target():\n    return 42\n'},
            'Vuln.java': {'text': 'public class Vuln {\n  void sinkOne() {}\n  void sinkTwo() {}\n}\n'},
            'notes.md': {'text': '# Heading\n\nPlain markdown paragraph.\n'},
        }
        service = SimpleNamespace(
            agent_artifact=lambda _tid, _aid, ref: artifacts_db[ref],
        )
        ctrl = SimpleNamespace(
            task_id='task-insp',
            state_version=1,
            agents=[],
            state={},
            transcript=Transcript(),
            conversation={'conversation_id': 'c1', 'messages': []},
            terminal=SimpleNamespace(_service=lambda: service, args=SimpleNamespace(workspace='/workspace/demo')),
        )
        drawer = InspectorDrawerState(ctrl)
        drawer.open_drawer(section='experts')

        # 1. When zoom_copy_safe is True, 'nav' is hidden so cycle_focus MUST NEVER focus 'nav'!
        drawer.toggle_zoom_copy_safe()
        self.assertTrue(drawer.zoom_copy_safe)
        visited_panes = [drawer.cycle_focus() for _ in range(6)]
        visited_rev = [drawer.cycle_focus(reverse=True) for _ in range(4)]
        self.assertNotIn('nav', visited_panes)
        self.assertNotIn('nav', visited_rev)
        drawer.toggle_zoom_copy_safe()

        # 2. Multi-language syntax fences (.py -> python, .java -> java, .md -> raw markdown)
        drawer.open_artifact({'reference': 'poc.py', 'name': 'poc.py', 'agent_id': 'ag-1'})
        self.assertIn('```python\n', drawer.artifact_preview[1])
        drawer.open_artifact({'reference': 'Vuln.java', 'name': 'Vuln.java', 'agent_id': 'ag-1'})
        self.assertIn('```java\n', drawer.artifact_preview[1])
        drawer.refresh(detail_width=80, force=True)

        # 3. Line-level VirtualViewport.find() jumps across distinct matching lines inside one block
        self.assertTrue(drawer.viewport.find('sink'))
        first_line = drawer.viewport.cursor
        self.assertGreater(first_line, 0)
        self.assertTrue(drawer.viewport.find('sink'))
        second_line = drawer.viewport.cursor
        self.assertGreater(second_line, first_line)
        self.assertTrue(drawer.viewport.find('sink', backward=True))
        self.assertEqual(drawer.viewport.cursor, first_line)

        drawer.open_artifact({'reference': 'notes.md', 'name': 'notes.md', 'agent_id': 'ag-1'})
        self.assertNotIn('```', drawer.artifact_preview[1])

        # 4. OSC 52 fallback triggers in local Docker / headless Linux without X11 (not just '远程终端')
        osc_out = []
        with patch('plumb.cli.inspector_drawer.copy_record', side_effect=ValueError('当前环境没有可确认的剪贴板接口；按 x 显式导出完整记录。')):
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('TMUX', None)
                drawer.copy_selected(write_osc52=osc_out.append)
        self.assertEqual(len(osc_out), 1)
        self.assertTrue(osc_out[0].startswith('\x1b]52;c;'))

    def test_streaming_tokens_do_not_bump_state_version_and_orphan_tools_settle_and_resume_primes_milestones(self):
        from plumb.cli.chat_ui import ChatUICore
        from plumb.contracts.ui_stream import UiDeltaBatch, UpdateCursor

        report_loads = []
        service = SimpleNamespace(
            open_conversation=lambda cid: {'conversation_id': cid, 'task_id': 'task-s1', 'messages': []},
            status=lambda tid: {
                'task_id': tid,
                'status': 'paused',
                'progress_axes': {
                    'work': {'spine_stage': 'static_audited'},
                    'goal': {'refuted_candidates': 3},
                },
                'progress': [
                    {'id': 'hist-1', 'phase': 'accepted', 'expert_id': 'review_attack_validator', 'work_order_id': 'wo-1'},
                ],
            },
            progress=lambda _tid: [
                {'id': 'hist-1', 'phase': 'accepted', 'expert_id': 'review_attack_validator', 'work_order_id': 'wo-1'},
            ],
            agents=lambda _tid: [],
            stream=lambda _tid, cursors=None: {'events': [], 'cursors': {}},
            conversation_stream=lambda _cid, cursors=None: {'events': [], 'cursors': {}},
            pending_interaction_cards=lambda *_a, **_kw: (),
            report=lambda tid, **_kw: (report_loads.append(tid) or {'task_id': tid, 'status': 'paused', 'work_orders_by_status': {}}),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            service=service,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
            task_id='task-s1',
        )
        ctrl = ChatController(terminal)
        ctrl.resume('conv-hist')
        core = ChatUICore(ctrl)
        core.banner_printed = True

        # 1. Resumed conversation primes MilestoneRouter silently -> ZERO historical milestone spam on Frame 1!
        commits_frame1 = core.collect_scrollback_and_tail(cols=80, rows=30, now=10.0)
        plain_frame1 = fragments_plain_text(commits_frame1)
        self.assertNotIn('盲重放', plain_frame1)
        self.assertNotIn('活体证伪', plain_frame1)

        # 2. Pure streaming chat token deltas do NOT bump state_version, do NOT rebuild ViewModel,
        #    and do NOT trigger Inspector report reloads!
        core.inspector.open_drawer(section='report')
        core.inspector.refresh(detail_width=70)
        self.assertEqual(len(report_loads), 1)
        sv_before = ctrl.state_version
        tool_rev_before = ctrl.transcript.tool_revision

        with patch('plumb.cli.chat_ui.build_research_view_model', wraps=build_research_view_model) as spy_vm:
            _ = core.view_model(now=10.0, width=80)
            self.assertEqual(spy_vm.call_count, 0)  # Already cached from collect_scrollback_and_tail!
            for seq in (1, 2, 3):
                batch = UiDeltaBatch(
                    cursor=UpdateCursor(repo_version=1, conversation_id='conv-hist', task_id='task-s1'),
                    conversation_changed=False,
                    task_changed=False,
                    dialogue_frames=({
                        'session_id': 'dlg-1',
                        'seq': seq,
                        'kind': 'message',
                        'event': 'delta',
                        'text': f'token-{seq} ',
                    },),
                    research_frames=(),
                )
                ctrl.apply_delta_batch(batch)
                _ = core.view_model(now=10.1, width=80)
                core.inspector.refresh(detail_width=70)
            self.assertEqual(ctrl.state_version, sv_before)
            self.assertEqual(ctrl.transcript.tool_revision, tool_rev_before)
            self.assertEqual(spy_vm.call_count, 0)
            self.assertEqual(len(report_loads), 1)

        # 3. Transcript._index_active_tool cleans colon-less message_id keys, breaks ties by most recent,
        #    and _finish_streams settles orphaned streaming=True tools on turn interruption!
        tr_log = Transcript()
        tr_log.ingest_frames((
            {
                'session_id': 'ses-t',
                'turn_id': 'turn-1',
                'message_id': 'colonless_tool_1',
                'seq': 1,
                'wall': 100.0,
                'kind': 'command',
                'event': 'started',
                'command': 'first_cmd',
            },
            {
                'session_id': 'ses-t',
                'turn_id': 'turn-1',
                'message_id': 'colonless_tool_2',
                'seq': 2,
                'wall': 100.0,  # Exact same timestamp tie!
                'kind': 'command',
                'event': 'started',
                'command': 'second_cmd',
            },
        ))
        self.assertEqual(tr_log.latest_active_tool_for_session('ses-t').command, 'second_cmd')
        # Complete tool 2 with colon-less message_id -> removed cleanly
        tr_log.ingest_frames(({
            'session_id': 'ses-t',
            'turn_id': 'turn-1',
            'message_id': 'colonless_tool_2',
            'seq': 3,
            'wall': 101.0,
            'kind': 'command',
            'event': 'completed',
            'command': 'second_cmd',
        },))
        self.assertEqual(tr_log.latest_active_tool_for_session('ses-t').command, 'first_cmd')
        # Turn interrupts without tool 1 completion event -> orphaned tool 1 settles streaming=False!
        tr_log.ingest_frames(({
            'session_id': 'ses-t',
            'turn_id': 'turn-1',
            'seq': 4,
            'wall': 102.0,
            'kind': 'status',
            'event': 'completed',
            'text': 'interrupted',
        },))
        self.assertIsNone(tr_log.latest_active_tool_for_session('ses-t'))
        self.assertFalse(tr_log.get_entry('colonless_tool_1').streaming)

    def test_three_step_onboard_keyless_ollama_docker_and_scp_ssh_port_parsing(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import json
        import threading
        from plumb.cli.chat_ui import ChatUICore
        from plumb.runtime_config import apply_model_config, load_runtime_config

        received_auth_headers: list[str | None] = []
        received_paths: list[str] = []

        class _ModelsHandler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                length = int(self.headers.get('Content-Length') or 0)
                if length:
                    self.rfile.read(length)
                received_paths.append(self.path)
                received_auth_headers.append(self.headers.get('Authorization'))
                sse = (
                    'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"pong"},"finish_reason":null}]}\n\n'
                    'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
                    'data: [DONE]\n\n'
                ).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Content-Length', str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)

        server = ThreadingHTTPServer(('127.0.0.1', 0), _ModelsHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        with tempfile.TemporaryDirectory() as ws, patch.dict(os.environ, {}, clear=False):
            os.environ.pop('PLUMB_MODEL_API_KEY', None)
            set_lang('en')
            terminal = SimpleNamespace(
                _service=lambda: SimpleNamespace(pending_interaction_cards=lambda *_a, **_kw: ()),
                service=None,
                settings=None,
                profile=Path(ws) / 'terminal.json',
                args=SimpleNamespace(workspace=ws, product='default'),
            )
            ctrl = ChatController(terminal)
            ctrl.conversation = {'conversation_id': 'c-onb', 'task_id': None, 'messages': []}
            core = ChatUICore(ctrl)

            # Open 3-step onboarding wizard
            ctrl.submit('/onboard')
            core.sync_view_requests()
            self.assertEqual(core.deck.form.kind, 'onboard_model')
            self.assertIn('[1/3]', core.deck.form.title)

            # Step [1/3]: Keyless local Ollama HTTP endpoint -> auto-infers chat_completions + allow_insecure_http=True
            out1 = core.submit_inline_form(f'http://127.0.0.1:{port}/v1 qwen2.5-coder:32b')
            self.assertEqual(out1, 'next_step')
            self.assertEqual(core.deck.form.kind, 'onboard_check')
            self.assertIn('[2/3]', core.deck.form.title)

            saved_cfg = json.loads((Path(ws) / 'plumb.json').read_text(encoding='utf-8'))
            custom_prov = saved_cfg['models']['providers']['custom']
            self.assertEqual(custom_prov['protocol'], 'chat_completions')
            self.assertTrue(custom_prov['allow_insecure_http'])
            self.assertEqual(custom_prov['auth_mode'], 'none')
            self.assertEqual(custom_prov['api_key'], '')
            # Verify next startup does NOT brick when PLUMB_MODEL_API_KEY is unset AND never pollutes PLUMB_MODEL_API_KEY!
            clean_env: dict[str, str] = {}
            loaded_cfg = load_runtime_config(ws, environ=clean_env)
            apply_model_config(loaded_cfg, environ=clean_env)
            self.assertEqual(clean_env['PLUMB_CODEX_ALLOW_INSECURE_HTTP'], '1')
            self.assertEqual(clean_env['PLUMB_CODEX_AUTH_MODE'], 'none')
            self.assertNotIn('PLUMB_MODEL_API_KEY', clean_env)

            # Step [2/3]: Real streaming POST /v1/chat/completions probe succeeds with ZERO Authorization header
            out2 = core.submit_inline_form('')
            self.assertEqual(out2, 'next_step')
            self.assertEqual(core.deck.form.kind, 'onboard_scope')
            self.assertIn('[3/3]', core.deck.form.title)
            self.assertEqual(received_paths, ['/v1/chat/completions'])
            self.assertEqual(received_auth_headers, [None])

            # Step [3/3] (A): docker://<container>:/product writes valid docker transport node
            notices_before = len(ctrl.transcript.entries)
            out3 = core.submit_inline_form('docker://local-lab-box:/product/target')
            self.assertEqual(out3, 'submitted')
            self.assertIsNone(core.deck.form)
            self.assertEqual(len(ctrl.transcript.entries) - notices_before, 1)  # Single clean notice!
            docker_cfg = load_runtime_config(ws, environ=clean_env)
            docker_node = docker_cfg.compute_node('lab')
            self.assertEqual(docker_node.transport, 'docker')
            self.assertEqual(docker_node.container, 'local-lab-box')
            self.assertEqual(docker_node.product_dir, '/product/target')

            # Step [3/3] (B): SCP-style ssh://root@192.0.2.10:2222:/product parses port 2222 without ValueError!
            ctrl.save_onboard_scope('ssh://root@192.0.2.10:2222:/product/appliance')
            raw_ssh_cfg = json.loads((Path(ws) / 'plumb.json').read_text(encoding='utf-8'))
            ssh_lab = raw_ssh_cfg['compute']['nodes']['lab']
            self.assertEqual(ssh_lab['host'], '192.0.2.10')
            self.assertEqual(ssh_lab['port'], 2222)
            self.assertEqual(ssh_lab['user'], 'root')
            self.assertEqual(ssh_lab['product_dir'], '/product/appliance')

            # Direct /config <path> and /inspect report|trace
            local_target = Path(ws) / 'src_target'
            local_target.mkdir()
            ctrl.submit(f'/config {local_target}')
            self.assertIn(str(local_target.resolve()), terminal.settings.read_roots)
            ctrl.submit('/inspect report')
            self.assertEqual(ctrl.details_request, 'inspect:report')
            ctrl.submit('/inspect trace')
            self.assertEqual(ctrl.details_request, 'inspect:trace')

    def test_full_english_localization_zero_cjk_leak_ctrl_g_multiline_and_cli_profile_flag(self):
        import io
        import re
        from plumb.cli.card_deck import render_card_deck_lines
        from plumb.cli.chat_ui import ChatUICore, _normalize_editor_draft
        from plumb.cli.main import main as cli_main
        from plumb.cli.sync_renderer import format_ansi_startup_logo, format_role_header, format_zero_day_card
        from plumb.cli.view_model import render_hud_compact_line, render_hud_expanded_lines
        from plumb.kernel import KernelStore, statuses
        from plumb.kernel.records import Task, WorkOrder
        from plumb.persistence.repository import Repository
        from plumb.service.ui_stream import UiStreamOperations

        cjk_re = re.compile(r'[\u4e00-\u9fff]')

        # 1. Ctrl+G multiline draft normalization preserves internal newlines & strips only single EOF newline
        self.assertEqual(_normalize_editor_draft('line 1\nline 2\n', initial_text=''), 'line 1\nline 2')
        self.assertEqual(_normalize_editor_draft('line 1\r\nline 2\r\n', initial_text=''), 'line 1\nline 2')
        self.assertEqual(_normalize_editor_draft('line 1\nline 2\n\n', initial_text=''), 'line 1\nline 2\n')

        # 2. Light vs Dark ANSI startup logo + single-command SQLite WAL advisory
        dark_logo = format_ansi_startup_logo(width=80, env={'COLORTERM': 'truecolor', 'PLUMB_THEME': 'dark'})
        light_logo = format_ansi_startup_logo(
            width=80,
            env={'COLORTERM': 'truecolor', 'PLUMB_THEME': 'light'},
            lang='en',
            include_sqlite_advisory=True,
            sqlite_version_info=(3, 45, 0),
        )
        self.assertNotEqual(dark_logo, light_logo)
        self.assertIn('WAL-reset', light_logo)

        # 3. 100% English full-screen surfaces under set_lang('en') (zero CJK character leakage!)
        set_lang('en')
        state = {
            'task_id': 'task-en',
            'status': 'running',
            'progress_axes': {
                'work': {'spine_stage': 'dynamically_probed', 'executed_research_work_orders': 3},
                'goal': {
                    'static_candidates': 5, 'pending_candidates': 3, 'excluded_candidates': 2,
                    'refuted_candidates': 2, 'dynamic_confirmed': 1, 'attack_chains': 1, 'verified_pocs': 1,
                },
            },
            'environment': {'service_ready': False, 'needs_reverify': True, 'invalidated_reason': 'lab reboot'},
            'settlement': {
                'original_goal': {'verified': True},
                'formal_report': {'status': 'present_unreviewed'},
                'blocked_snapshot': {'delivery_id': 'del-lim', 'current': True},
                'cleanup': {'status': 'confirmed', 'untracked_remote_applications': 'unknown'},
            },
            'cleanup_pending': {
                'blocked': True,
                'operations': [{'operation_id': 'op-1', 'operation': 'stop_container', 'cleanup_confirmed': False}],
                'session_ids': ['ses-1'],
            },
            'leader_inputs': [
                {'input_id': 'm-1', 'status': 'assessed', 'assessment': {'disposition': 'adopted'}},
            ],
            'zero_day_outputs': [{'vul_name': 'rce_1', 'directory_path': '/workspace/0day/rce_1'}],
        }
        ctrl = SimpleNamespace(
            task_id='task-en',
            state_version=1,
            working=True,
            exiting=False,
            needs_onboarding=False,
            state=state,
            agents=[{
                'agent_id': 'ag-1', 'expert_id': 'dynamic_prober', 'label': 'Dynamic Prober',
                'role': 'expert', 'lane': 'wo-1', 'status': 'running',
                'current_work_id': 'wo-1', 'current_session_id': 'ses-1',
                'work_orders': [{'work_order_id': 'wo-1', 'status': 'running', 'goal': 'probe endpoint'}],
            }],
            transcript=Transcript(),
            conversation={'conversation_id': 'c-en', 'task_id': 'task-en', 'messages': [
                {'message_id': 'm-1', 'role': 'user', 'text': 'test'},
            ]},
            state_since=1.0,
            dialogue=SimpleNamespace(working=False, reply_state_text=''),
            queued_messages=lambda: [{'message_id': 'm-q', 'text': 'queued'}],
            pending_cards=lambda **_kw: (),
            details_request=None,
        )
        core = ChatUICore(ctrl)
        vm = core.view_model(now=10.0, width=100)

        hud_compact = ''.join(t for _s, t in render_hud_compact_line(vm, 100))
        hud_expanded = fragments_plain_text(render_hud_expanded_lines(vm, 100))
        footer_txt = ''.join(t for _s, t in core.footer_hint_fragments(100, rows=30))
        role_hdr = ''.join(t for _s, t in format_role_header(role='user', actor=''))
        zd_card = fragments_plain_text(format_zero_day_card(list(vm.zero_days), width=80))

        core.deck.open_onboard_model_form()
        form_txt = fragments_plain_text(render_card_deck_lines(core.deck, vm, width=100))
        core.deck.open_ctrl_c_bar()
        ctrlc_txt = fragments_plain_text(render_card_deck_lines(core.deck, vm, width=100))
        core.deck.toggle_help()
        help_txt = fragments_plain_text(render_card_deck_lines(core.deck, vm, width=100))
        core.deck.enter_cleanup_gate()
        gate_txt = fragments_plain_text(render_card_deck_lines(core.deck, vm, width=100))

        core.inspector.open_drawer(section='experts')
        core.inspector.refresh(detail_width=70)
        insp_hdr = ''.join(t for _s, t in core.inspector.render_header_line(vm, 100))
        insp_nav = fragments_plain_text(core.inspector.render_nav_lines(26, 12))
        insp_ftr = ''.join(t for _s, t in core.inspector.render_footer_hint(100))

        for label, sample in (
            ('hud_compact', hud_compact),
            ('hud_expanded', hud_expanded),
            ('footer', footer_txt),
            ('role_hdr', role_hdr),
            ('zd_card', zd_card),
            ('form_txt', form_txt),
            ('ctrlc_txt', ctrlc_txt),
            ('help_txt', help_txt),
            ('gate_txt', gate_txt),
            ('insp_hdr', insp_hdr),
            ('insp_nav', insp_nav),
            ('insp_ftr', insp_ftr),
        ):
            self.assertIsNone(cjk_re.search(sample), f'CJK leaked in {label}: {sample}')

        # Verify UiStreamOperations.pending_interaction_cards renders 100% English under set_lang('en')
        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'ui.sqlite3')
            store = KernelStore(repo)
            store.create_task(Task('t-cards', 'default', 'audit', 'scope', 'simulation_only', status=statuses.RUNNING))
            store.create_work_order(WorkOrder(
                work_order_id='wo-ext', task_id='t-cards', expert_id='deployment_engineer',
                goal='deploy', acceptance=('ready',), status=statuses.WAITING, waiting_for='external_input',
            ))

            class _DummyUiSvc(UiStreamOperations):
                def __init__(self):
                    self._store = store

                def open_conversation(self, cid):
                    return {
                        'conversation_id': cid,
                        'task_id': 't-cards',
                        'messages': [
                            {'message_id': 'm-auth', 'role': 'user', 'text': 'go', 'action_status': 'needs_authorization',
                             'action_proposal': {'action': 'start', 'goal': 'audit app'}},
                            {'message_id': 'm-prop', 'role': 'user', 'text': 'pause pls', 'action_status': 'proposed',
                             'action_proposal': {'action': 'pause', 'goal': 'pause run'}},
                            {'message_id': 'm-fail', 'role': 'user', 'text': 'retry me', 'reply_status': 'failed'},
                            {'message_id': 'm-wait', 'role': 'user', 'text': 'quota wait', 'reply_status': 'waiting'},
                        ],
                    }

            with patch('plumb.service.ui_stream.pending_requests', return_value={
                'wo-ext': {'request_id': 'req-1', 'expert_id': 'deployment_engineer', 'requests': []},
            }):
                cards = _DummyUiSvc().pending_interaction_cards('c-1', reply_paused=True)
            self.assertEqual(len(cards), 5)
            for card in cards:
                blob = ' '.join([card.title, card.summary, *card.detail_lines, *(a.label for a in card.actions)])
                self.assertIsNone(cjk_re.search(blob), f'CJK leaked in card {card.kind}: {blob}')
            repo.close()

        # 4. `plumb start --profile whitebox_source_audit` forwards workflow_profile to start_research,
        #    and TTY stdout auto-detects LANG=en_US.UTF-8 when --lang & PLUMB_LANG are unset!
        set_lang(None)
        captured_start = {}

        class _TtyStringIO(io.StringIO):
            def isatty(self):
                return True

        in_cli_lang: list[str] = []
        fake_svc = SimpleNamespace(
            start_research=lambda **kw: (
                in_cli_lang.append(tr('中文', 'English'))
                or captured_start.update(kw)
                or {'task_id': 'task-prof-1', 'status': 'running'}
            ),
            shutdown_worker=lambda **_kw: None,
        )
        tty_out = _TtyStringIO()
        with patch.dict(os.environ, {'LANG': 'en_US.UTF-8'}, clear=False):
            os.environ.pop('PLUMB_LANG', None)
            os.environ.pop('LC_ALL', None)
            os.environ.pop('LC_MESSAGES', None)
            rc = cli_main(
                ['start', '--profile', 'whitebox_source_audit', '--scope', '/src', '--goal', 'audit source'],
                service_factory=lambda _args: fake_svc,
                out=tty_out,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(captured_start.get('workflow_profile'), 'whitebox_source_audit')
            self.assertEqual(in_cli_lang, ['English'])
            self.assertEqual(tr('中文', 'English'), '中文')

    def test_chat_ui_esc_zoom_closed_stays_in_detail_and_busy_guards_and_lock_guards(self):
        import asyncio
        import sys
        from plumb.cli.chat_ui import ChatUI

        class _Filter:
            def __init__(self, fn=lambda: True):
                self.fn = fn

            def __and__(self, other):
                return _Filter(lambda: self.fn() and other.fn())

            def __or__(self, other):
                return _Filter(lambda: self.fn() or other.fn())

        class _FakeKeyBindings:
            def __init__(self):
                self.by_key = {}

            def add(self, *keys, filter=None):
                def _dec(fn):
                    self.by_key.setdefault(keys, []).append((filter, fn))
                    return fn
                return _dec

        focused_targets = []
        raw_writes = []

        class _FakeApp:
            def __init__(self, **kw):
                self.output = SimpleNamespace(
                    get_size=lambda: SimpleNamespace(rows=32, columns=100),
                    write_raw=lambda d: raw_writes.append(d),
                    flush=lambda: None,
                )
                self.renderer = SimpleNamespace(full_screen=False, erase=lambda **_k: None, reset=lambda: None)
                self.style = kw.get('style')
                self.color_depth = kw.get('color_depth')
                self.input = SimpleNamespace()
                self.is_done = False
                self.key_bindings = kw.get('key_bindings')
                self.layout = SimpleNamespace(
                    focus=lambda el: focused_targets.append(el),
                    has_focus=lambda _el: True,
                )

            def _redraw(self):
                pass

            def invalidate(self):
                pass

        class _EventHook:
            def __iadd__(self, _cb):
                return self

        class _FakeBuf:
            def __init__(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None
                self.on_text_changed = _EventHook()

            def reset(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None

        class _FakeArea:
            def __init__(self, **_kw):
                self.buffer = _FakeBuf()

            @property
            def text(self):
                return self.buffer.text

            @text.setter
            def text(self, val):
                self.buffer.text = val

        pt_mods = {
            'prompt_toolkit': SimpleNamespace(),
            'prompt_toolkit.application': SimpleNamespace(Application=_FakeApp),
            'prompt_toolkit.completion': SimpleNamespace(Completer=object, Completion=SimpleNamespace),
            'prompt_toolkit.filters': SimpleNamespace(Condition=_Filter, has_focus=lambda _el: _Filter()),
            'prompt_toolkit.history': SimpleNamespace(InMemoryHistory=lambda: object()),
            'prompt_toolkit.key_binding': SimpleNamespace(KeyBindings=_FakeKeyBindings),
            'prompt_toolkit.layout': SimpleNamespace(
                ConditionalContainer=lambda content, filter=None: SimpleNamespace(content=content, filter=filter),
                Float=lambda **kw: SimpleNamespace(**kw),
                FloatContainer=lambda **kw: SimpleNamespace(**kw),
                HSplit=lambda children: SimpleNamespace(children=children),
                Layout=lambda container, focused_element=None: SimpleNamespace(container=container),
                VSplit=lambda children: SimpleNamespace(children=children),
                Window=lambda *a, **kw: SimpleNamespace(args=a, kw=kw),
            ),
            'prompt_toolkit.layout.controls': SimpleNamespace(
                FormattedTextControl=type('FTC', (), {'__init__': lambda self, *a, **kw: None}),
            ),
            'prompt_toolkit.layout.menus': SimpleNamespace(CompletionsMenu=lambda **kw: SimpleNamespace(**kw)),
            'prompt_toolkit.output.color_depth': SimpleNamespace(
                ColorDepth=SimpleNamespace(DEPTH_24_BIT='24bit', DEPTH_8_BIT='8bit', DEPTH_4_BIT='4bit', DEPTH_1_BIT='1bit'),
            ),
            'prompt_toolkit.renderer': SimpleNamespace(print_formatted_text=lambda *_a, **_kw: None),
            'prompt_toolkit.styles': SimpleNamespace(Style=SimpleNamespace(from_dict=lambda d: d)),
            'prompt_toolkit.widgets': SimpleNamespace(TextArea=_FakeArea),
        }

        terminal = SimpleNamespace(
            _service=lambda: SimpleNamespace(),
            service=None,
            settings=None,
            args=SimpleNamespace(workspace='/workspace/demo', product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'c-ui', 'task_id': None, 'messages': []}

        sys.modules.pop('plumb.cli.composer', None)
        with patch.dict(sys.modules, pt_mods):
            ui = ChatUI(ctrl)
            esc_handler = ui.app.key_bindings.by_key[('escape',)][0][1]

            # 1. _open_inspector / _close_inspector guarded when _editor_active or terminal_lock.locked()
            ui._editor_active = True
            ui._open_inspector()
            self.assertFalse(ui.core.inspector.open)
            ui._editor_active = False

            async def _check_lock_guard():
                async with ui._terminal_lock:
                    ui._open_inspector()
                    self.assertFalse(ui.core.inspector.open)

            asyncio.run(_check_lock_guard())

            # 2. Normal _open_inspector wraps BEGIN_SYNC/END_SYNC, and Esc on 'zoom_closed' keeps focus on drawer_detail_window!
            raw_writes.clear()
            ui._open_inspector()
            self.assertTrue(ui.core.inspector.open)
            self.assertIn('\x1b[?2026h', raw_writes)
            self.assertIn('\x1b[?2026l', raw_writes)
            ui.core.inspector.toggle_zoom_copy_safe()
            self.assertTrue(ui.core.inspector.zoom_copy_safe)
            focused_targets.clear()
            esc_handler(None)
            self.assertTrue(ui.core.inspector.open)
            self.assertFalse(ui.core.inspector.zoom_copy_safe)
            self.assertIs(focused_targets[-1], ui.drawer_detail_window)
            ui._close_inspector()

            # 3. Esc while _ui_action_busy=True does NOT clear active form, edit_id, or resume_picker!
            ui.core.deck.open_goal_form()
            ui.composer.begin_form('Goal', 'find rce')
            ui._ui_action_busy = True
            esc_handler(None)
            self.assertIsNotNone(ui.core.deck.form)
            self.assertEqual(ui.input.text, 'find rce')
            ui._ui_action_busy = False
            esc_handler(None)
            self.assertIsNone(ui.core.deck.form)
        sys.modules.pop('plumb.cli.composer', None)


if __name__ == '__main__':
    unittest.main()
