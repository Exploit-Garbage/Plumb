"""Comprehensive TUI widget contract, exit safety, 120s streaming probe, focus stack & Zero-CJK tests.

Covers R01, R10, R11, R12, R14, R15, R16, R19, R20, R21, R22, R23, R24, R25, R26, H-TUI1/2, H-UX1/2.
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plumb.cli.card_deck import render_card_deck_lines
from plumb.cli.chat_ui import ChatUICore
from plumb.cli.i18n import configure_tty_locale, current_lang, detect_locale_lang, set_lang, tr
from plumb.cli.markdown_ft import cell_width, prewarm_markdown_cache
from plumb.cli.onboarding_wizard import (
    ONBOARD_PROBE_TIMEOUT_SECONDS,
    probe_model_streaming,
    workspace_model_readiness,
)
from plumb.cli.sync_renderer import format_ansi_startup_logo, format_startup_banner
from plumb.cli.terminal import Terminal, terminal_main
from plumb.cli.terminal_chat import ChatController, help_text
from plumb.cli.terminal_render import report_text, status_text
from plumb.cli.trace_display import trace_text
from plumb.cli.view_model import render_hud_compact_line, render_hud_expanded_lines
from plumb.kernel import KernelStore, statuses
from plumb.kernel.records import Task
from plumb.persistence.repository import Repository


CJK_RE = re.compile(r'[\u4e00-\u9fff]')


def _strict_ptk_stubs():
    """Prompt-toolkit stub enforcing real Filter.__bool__ ValueError & TextArea bool contract."""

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
        def __init__(self):
            self.cbs = []

        def __iadd__(self, cb):
            self.cbs.append(cb)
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

        def insert_text(self, s):
            self.text += s
            self.cursor_position = len(self.text)

        def append_to_history(self):
            pass

        def cancel_completion(self):
            self.complete_state = None

        def start_completion(self, select_first=False):
            pass

        def complete_next(self):
            pass

        def complete_previous(self):
            pass

        def apply_completion(self, _c):
            pass

    class _FakeTextArea:
        def __init__(self, **kw):
            # Exactly mirrors real prompt_toolkit.widgets.base.TextArea: `if multiline:`!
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
            self.buffer.cursor_position = len(val)

    class _FakeKeyBindings:
        def __init__(self):
            self.by_key = {}

        def add(self, *keys, filter=None):
            def _dec(fn):
                self.by_key.setdefault(keys, []).append((filter, fn))
                return fn
            return _dec

    class _FakeOutput:
        def __init__(self):
            self.writes = []

        def get_size(self):
            return SimpleNamespace(rows=32, columns=100)

        def write_raw(self, data):
            self.writes.append(data)

        def flush(self):
            pass

    class _FakeRenderer:
        full_screen = False

        def erase(self, leave_alternate_screen=True):
            pass

        def reset(self):
            pass

    class _FakeLayout:
        def __init__(self, container, focused_element=None):
            self.container = container
            self.current = focused_element

        def focus(self, el):
            self.current = el

        def has_focus(self, el):
            return self.current is el

    class _FakeApp:
        def __init__(self, **kw):
            self.output = _FakeOutput()
            self.renderer = _FakeRenderer()
            self.layout = kw['layout']
            self.key_bindings = kw['key_bindings']
            self.style = kw.get('style')
            self.color_depth = kw.get('color_depth')
            self.input = SimpleNamespace()
            self.is_done = False
            self.exit_called_with = []
            self.bg_tasks = []

        def _redraw(self):
            pass

        def invalidate(self):
            pass

        def exit(self, result=None):
            self.is_done = True
            self.exit_called_with.append(result)

        def create_background_task(self, coro):
            task = asyncio.create_task(coro)
            self.bg_tasks.append(task)
            return task

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def _fake_in_terminal():
        yield

    return {
        'prompt_toolkit': SimpleNamespace(),
        'prompt_toolkit.application': SimpleNamespace(
            Application=_FakeApp,
            in_terminal=_fake_in_terminal,
            run_in_terminal=lambda fn, **_kw: fn(),
        ),
        'prompt_toolkit.completion': SimpleNamespace(Completer=object, Completion=SimpleNamespace),
        'prompt_toolkit.filters': SimpleNamespace(Condition=_Filter, has_focus=lambda _el: _Filter()),
        'prompt_toolkit.history': SimpleNamespace(InMemoryHistory=lambda: object()),
        'prompt_toolkit.key_binding': SimpleNamespace(KeyBindings=_FakeKeyBindings),
        'prompt_toolkit.keys': SimpleNamespace(Keys=SimpleNamespace(BracketedPaste='<paste>')),
        'prompt_toolkit.layout': SimpleNamespace(
            ConditionalContainer=lambda content, filter=None: SimpleNamespace(content=content, filter=filter),
            Float=lambda **kw: SimpleNamespace(**kw),
            FloatContainer=lambda **kw: SimpleNamespace(**kw),
            HSplit=lambda children: SimpleNamespace(children=children),
            Layout=_FakeLayout,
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


def _make_controller(ws: str):
    terminal = SimpleNamespace(
        _service=lambda: SimpleNamespace(
            pending_interaction_cards=lambda *_a, **_kw: (),
            shutdown_worker=lambda **_kw: None,
        ),
        service=None,
        settings=None,
        profile=Path(ws) / 'terminal.json',
        args=SimpleNamespace(workspace=ws, product='default'),
    )
    ctrl = ChatController(terminal)
    ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': None, 'messages': []}
    return ctrl


class TuiRealWidgetsAndBilingualZeroCjkTests(unittest.TestCase):
    def tearDown(self):
        set_lang(None)
        configure_tty_locale(is_tty=False)

    def test_r01_composer_and_chat_ui_strict_bool_contract_and_real_ptk_when_available(self):
        # Always test with strict contract stubs where Filter.__bool__ raises ValueError
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            stubs = _strict_ptk_stubs()
            sys.modules.pop('plumb.cli.composer', None)
            with patch.dict(sys.modules, stubs):
                from plumb.cli.chat_ui import ChatUI

                ui = ChatUI(ctrl)
                self.assertIs(ui.composer.area.kw['multiline'], True)
                self.assertTrue(ui.composer.area.buffer.multiline())
                ui.composer.begin_form('Onboard', 'http://localhost:11434/v1')
                self.assertFalse(ui.composer.area.buffer.multiline())
                self.assertEqual(ui.composer.sanitize_form_paste('a\nb\r\nc'), 'a b c')
                ui.composer.end_form()
                self.assertTrue(ui.composer.area.buffer.multiline())

        # If real prompt_toolkit is installed in the environment, run zero-mock real widget construction!
        try:
            import prompt_toolkit  # noqa: F401
        except ImportError:
            return
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            sys.modules.pop('plumb.cli.composer', None)
            from plumb.cli.chat_ui import ChatUI

            ui = ChatUI(ctrl)
            ui.composer.begin_form('Onboard', 'test')
            ui.composer.end_form()

    def test_r10_and_r11_honest_detach_under_write_lock_timeout_and_settled_unconfirmed_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / 'lock.db'
            repo = Repository(db_path)
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            task = Task('task-r10', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING)
            store.create_task(task)

            terminal = SimpleNamespace(
                _service=lambda: SimpleNamespace(_store=store, _ids=SimpleNamespace(mint=lambda p, **_kw: f'{p}-1')),
                service=None,
                settings=None,
                profile=root / 'terminal.json',
                args=SimpleNamespace(workspace=str(root), product='default'),
            )
            ctrl = ChatController(terminal)
            ctrl.conversation = {'conversation_id': 'c-1', 'task_id': task.task_id, 'messages': []}
            ctrl.state = {'task_id': task.task_id, 'status': 'running'}

            # External SQLite connection holds BEGIN IMMEDIATE lock beyond 0.15s budget!
            locker = sqlite3.connect(str(db_path), isolation_level=None)
            self.addCleanup(locker.close)
            locker.execute('BEGIN IMMEDIATE')
            try:
                t0 = time.monotonic()
                ctrl.detach_local_exit()
                elapsed = time.monotonic() - t0
            finally:
                locker.execute('ROLLBACK')

            self.assertLess(elapsed, 1.0)
            self.assertTrue(ctrl.force_detached_exit)
            self.assertFalse(ctrl.detach_persist_confirmed)
            self.assertEqual(ctrl.state['status'], 'running')
            self.assertEqual(ctrl.exit_code, 1)
            set_lang('en')
            msg = ctrl.exit_message
            self.assertIn('NOT confirmed', msg)
            self.assertNotIn('stays in pausing', msg)
            # Re-read DB after releasing lock: DB status MUST still be running (honesty match!)
            self.assertEqual(store.load_task(task.task_id).record.status, statuses.RUNNING)

            # R11: Settled status (paused/blocked/completed) WITH own unconfirmed cleanup ops -> exit_code == 1!
            ctrl2 = ChatController(terminal)
            ctrl2.conversation = {'conversation_id': 'c-2', 'task_id': task.task_id, 'messages': []}
            for settled_status in ('paused', 'blocked', 'completed'):
                ctrl2.state = {
                    'task_id': task.task_id,
                    'status': settled_status,
                    'cleanup_pending': {
                        'blocked': True,
                        'dependency_only': False,
                        'operations': [{'operation_id': 'op-99', 'cleanup_confirmed': False}],
                    },
                }
                self.assertTrue(ctrl2.cleanup_unconfirmed, settled_status)
                self.assertEqual(ctrl2.exit_code, 1, settled_status)
                self.assertIn('op-99', ctrl2.exit_message)

            # Dependency-only cleanup owned by another task does NOT mark this task's exit as unconfirmed
            ctrl2.state = {
                'task_id': task.task_id,
                'status': 'paused',
                'cleanup_pending': {'blocked': True, 'dependency_only': True, 'operations': []},
            }
            self.assertFalse(ctrl2.cleanup_unconfirmed)
            self.assertEqual(ctrl2.exit_code, 0)

    def test_r12_and_h_tui2_app_exit_guaranteed_when_renderer_erase_raises_oserror(self):
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            stubs = _strict_ptk_stubs()
            sys.modules.pop('plumb.cli.composer', None)
            with patch.dict(sys.modules, stubs):
                from plumb.cli.chat_ui import ChatUI
                from plumb.cli.terminal_input import LEAVE_ALT_SCREEN

                ui = ChatUI(ctrl)
                ui._alt_screen_active = True

                def _boom_erase(*_a, **_kw):
                    raise OSError('Broken pipe on erase')

                ui.app.renderer.erase = _boom_erase
                ui._trigger_app_exit()
                self.assertTrue(ui.app.is_done)
                self.assertEqual(ui.app.exit_called_with, [0])
                self.assertIn(LEAVE_ALT_SCREEN, ui.app.output.writes)

    def test_r14_unified_slash_normalization_across_all_entrypoints(self):
        posted: list[str] = []
        edited: list[tuple[str, str]] = []
        fake_svc = SimpleNamespace(
            new_conversation=lambda **_kw: {'conversation_id': 'c-1', 'task_id': None, 'messages': [], 'pending_reply': False},
            open_conversation=lambda _cid: {'conversation_id': 'c-1', 'task_id': None, 'messages': [], 'pending_reply': False},
            post_message=lambda _cid, text, **_kw: (posted.append(text) or {'message_id': 'm-1', 'role': 'user', 'text': text, 'created_at': 1.0}),
            edit_queued_message=lambda _cid, mid, text, **_kw: (edited.append((mid, text)) or {'message_id': 'm-2', 'role': 'user', 'text': text, 'created_at': 2.0}),
            conversation_stream=lambda _cid, **_kw: {'events': [], 'cursors': {}},
            pending_interaction_cards=lambda *_a, **_kw: (),
            shutdown_worker=lambda **_kw: None,
        )
        with tempfile.TemporaryDirectory() as ws:
            # 1) One-shot CLI /resum -> fails with /resume suggestion, NEVER reaches post_message!
            out = io.StringIO()
            rc = terminal_main(['--workspace', ws, '/resum'], service_factory=lambda _a: fake_svc, out=out, input_stream=io.StringIO())
            self.assertEqual(rc, 1)
            self.assertIn('/resume', out.getvalue())
            self.assertEqual(posted, [])

            # 2) One-shot CLI /help -> handled locally, exit 0, NEVER reaches post_message!
            out_help = io.StringIO()
            rc_help = terminal_main(['--workspace', ws, '/help'], service_factory=lambda _a: fake_svc, out=out_help, input_stream=io.StringIO())
            self.assertEqual(rc_help, 0)
            self.assertIn('/resume', out_help.getvalue())
            self.assertEqual(posted, [])

            # 3) One-shot CLI //notes -> unescapes to literal '/notes'!
            out_esc = io.StringIO()
            rc_esc = terminal_main(['--workspace', ws, '//notes'], service_factory=lambda _a: fake_svc, out=out_esc, input_stream=io.StringIO())
            self.assertEqual(rc_esc, 0)
            self.assertEqual(posted, ['/notes'])

            # 4) Queued message edit rejects /resum while keeping edit_id & text intact!
            ctrl = _make_controller(ws)
            ctrl.terminal._service = lambda: fake_svc
            with self.assertRaises(ValueError):
                ctrl.edit_queued('m-1', '/resum')
            self.assertEqual(edited, [])

            # Verify ChatUI._submit_composer keeps composer.edit_id & draft text untouched on /resum error!
            stubs = _strict_ptk_stubs()
            sys.modules.pop('plumb.cli.composer', None)
            with patch.dict(sys.modules, stubs):
                from plumb.cli.chat_ui import ChatUI

                ui = ChatUI(ctrl)
                ui.composer.edit({'message_id': 'm-q1', 'text': 'initial'})
                ui.input.text = '/resum'
                ui._submit_composer()
                self.assertEqual(ui.composer.edit_id, 'm-q1')
                self.assertEqual(ui.input.text, '/resum')

    def test_r15_r16_readiness_120s_probe_cancel_html_401_404_reject_and_out_of_order_race(self):
        # 1) R15: Strict readiness — {"ui": {"lang": "en"}} alone MUST NOT report ready!
        with tempfile.TemporaryDirectory() as ws:
            (Path(ws) / 'plumb.json').write_text(json.dumps({'ui': {'lang': 'en'}}), encoding='utf-8')
            ready, reason = workspace_model_readiness(ws, environ={})
            self.assertFalse(ready, reason)

        # 2) Decision 2: Default wizard probe timeout constant is 120.0s
        self.assertEqual(ONBOARD_PROBE_TIMEOUT_SECONDS, 120.0)

        # 3) Fail-closed rejects 200 text/html, 401, 404 AND aborts slow endpoint in <= 250ms on cancel_event!
        slow_release = threading.Event()
        mode = ['html']

        class _ProbeServer(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                length = int(self.headers.get('Content-Length') or 0)
                if length:
                    self.rfile.read(length)
                cur = mode[0]
                if cur == 'html':
                    body = b'<html><body>Login</body></html>'
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/html')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif cur == '401':
                    self.send_response(401)
                    self.end_headers()
                elif cur == '404':
                    self.send_response(404)
                    self.end_headers()
                elif cur == 'slow':
                    slow_release.wait(timeout=5.0)

        srv = ThreadingHTTPServer(('127.0.0.1', 0), _ProbeServer)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(slow_release.set)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        spec_dict = {
            'base_url': f'http://127.0.0.1:{port}/v1',
            'model': 'nonexistent:99b',
            'protocol': 'chat_completions',
            'auth_mode': 'none',
        }
        for bad_mode in ('html', '401', '404'):
            mode[0] = bad_mode
            res = probe_model_streaming(spec_dict, timeout_s=5.0, environ={})
            self.assertFalse(res['ok'], f'mode {bad_mode} falsely passed: {res}')

        # Cooperative cancel aborts slow 120s probe promptly (well under 1s!)
        mode[0] = 'slow'
        cancel_ev = threading.Event()
        threading.Timer(0.15, cancel_ev.set).start()
        t0 = time.monotonic()
        res_cancel = probe_model_streaming(spec_dict, timeout_s=120.0, cancel_event=cancel_ev, environ={})
        elapsed = time.monotonic() - t0
        self.assertFalse(res_cancel['ok'])
        self.assertTrue(res_cancel.get('cancelled'))
        self.assertLess(elapsed, 0.8)

        # 4) R16: Out-of-order probe race — older slow success MUST NEVER overwrite newer fast failure!
        async def _run_race():
            gate_old = threading.Event()
            call_num = [0]

            def _racy_probe(cancel_event=None):
                call_num[0] += 1
                idx = call_num[0]
                if idx == 1:
                    gate_old.wait(timeout=3.0)
                    return {'ok': True, 'status': 200, 'message': 'STALE_OK'}
                return {'ok': False, 'status': 500, 'message': 'FRESH_FAIL'}

            with tempfile.TemporaryDirectory() as ws:
                ctrl = _make_controller(ws)
                ctrl.probe_onboard_connectivity = _racy_probe
                stubs = _strict_ptk_stubs()
                sys.modules.pop('plumb.cli.composer', None)
                with patch.dict(sys.modules, stubs):
                    from plumb.cli.chat_ui import ChatUI

                    ui = ChatUI(ctrl)
                    ui.core.deck.open_onboard_check_form('http://127.0.0.1:1/v1 m', fingerprint=('u', 'm', 'chat', 'none'))
                    ui._start_onboard_probe(ui.core.deck.form, force_retry=True)  # Probe #1 (hangs on gate_old)
                    await asyncio.sleep(0.02)
                    ui._start_onboard_probe(ui.core.deck.form, force_retry=True)  # Probe #2 (fast fails)
                    await asyncio.sleep(0.08)
                    self.assertFalse(ui.core.deck.form.metadata['ok'])
                    self.assertIn('FRESH_FAIL', ui.core.deck.form.error)
                    # Release Probe #1 now -> MUST be discarded!
                    gate_old.set()
                    await asyncio.sleep(0.08)
                    self.assertFalse(ui.core.deck.form.metadata['ok'])
                    self.assertIn('FRESH_FAIL', ui.core.deck.form.error)

        asyncio.run(_run_race())

    def test_r19_and_r20_ctrl_g_editor_and_heavy_markdown_never_block_event_loop(self):
        # R19: 10ms timer fires cleanly while a 150ms fake $EDITOR runs
        async def _run_r19():
            with tempfile.TemporaryDirectory() as ws:
                ctrl = _make_controller(ws)
                fake_ed = Path(ws) / 'slow_ed.py'
                fake_ed.write_text(
                    '#!/usr/bin/env python3\n'
                    'import sys, time\n'
                    'time.sleep(0.15)\n'
                    'open(sys.argv[1], "w", encoding="utf-8").write("edited line\\n")\n',
                    encoding='utf-8',
                )
                fake_ed.chmod(0o755)
                stubs = _strict_ptk_stubs()
                sys.modules.pop('plumb.cli.composer', None)
                with patch.dict(sys.modules, stubs), \
                     patch.dict(os.environ, {'EDITOR': f'{sys.executable} {fake_ed}', 'VISUAL': ''}, clear=False):
                    from plumb.cli.chat_ui import ChatUI

                    ui = ChatUI(ctrl)
                    ui.input.text = 'before'
                    timer_fired_at = []
                    t0 = time.monotonic()

                    async def _ticker():
                        await asyncio.sleep(0.01)
                        timer_fired_at.append(time.monotonic() - t0)

                    t_ed = asyncio.create_task(ui._launch_external_editor_async())
                    t_tk = asyncio.create_task(_ticker())
                    await asyncio.gather(t_ed, t_tk)
                    self.assertEqual(ui.input.text, 'edited line')
                    self.assertTrue(timer_fired_at)
                    self.assertLess(timer_fired_at[0], 0.08)

        asyncio.run(_run_r19())

        # R20: 3,000-line Python code block prewarms Pygments OFF the event loop thread!
        async def _run_r20():
            big_py = '```python\n' + '\n'.join(f'x_{i} = {i} + 1  # line {i}' for i in range(3000)) + '\n```'
            loop_tid = threading.get_ident()
            pygments_tids: list[int] = []
            from plumb.cli import markdown_ft

            orig_hi = markdown_ft._highlight_code_block_lines

            def _spy_hi(*a, **kw):
                pygments_tids.append(threading.get_ident())
                return orig_hi(*a, **kw)

            with patch.object(markdown_ft, '_highlight_code_block_lines', side_effect=_spy_hi):
                await asyncio.to_thread(prewarm_markdown_cache, [big_py], 80)
                # Subsequent event-loop call hits LRU cache -> zero Pygments work on loop thread!
                rendered = markdown_ft.render_markdown_lines(big_py, width=80)
                self.assertGreater(len(rendered), 100)
                self.assertTrue(pygments_tids)
                self.assertTrue(all(tid != loop_tid for tid in pygments_tids))

        asyncio.run(_run_r20())

    def test_r21_r22_h_ux1_h_ux2_busy_guards_and_10_layer_focus_stack(self):
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            stubs = _strict_ptk_stubs()
            sys.modules.pop('plumb.cli.composer', None)
            with patch.dict(sys.modules, stubs):
                from plumb.cli.chat_ui import ChatUI

                ui = ChatUI(ctrl)
                # R21: When _ui_action_busy is True, /help and /lang en MUST NOT clear input!
                ui._ui_action_busy = True
                for cmd in ('/help', '/lang en'):
                    ui.input.text = cmd
                    ui._submit_composer()
                    self.assertEqual(ui.input.text, cmd)
                ui._ui_action_busy = False

                # R22: Opening ctrl_c_bar OVER onboard_check + pressing Esc MUST dismiss ONLY ctrl_c_bar!
                ui.core.deck.open_onboard_check_form('http://127.0.0.1:1/v1 m', fingerprint=('u', 'm', 'chat', 'none'))
                ui.core.deck.open_ctrl_c_bar()
                self.assertEqual(ui.core.deck.active_surface, 'ctrl_c_bar')
                outcome = ui.core.handle_escape(composer=ui.composer, allow_sync_stop_reply=False)
                self.assertEqual(outcome, 'deck_dismissed')
                self.assertEqual(ui.core.deck.active_surface, 'form')
                self.assertEqual(ui.core.deck.form.kind, 'onboard_check')

                # H-UX2: Esc inside Inspector with completion menu open dismisses completion ONLY (keeps Inspector open!)
                ui.core.deck.form = None
                ui.core.inspector.open_drawer(section='experts')
                ui.input.buffer.complete_state = SimpleNamespace(completions=['/help'])
                outcome_c = ui.core.handle_escape(composer=ui.composer, allow_sync_stop_reply=False)
                self.assertEqual(outcome_c, 'completion_closed')
                self.assertTrue(ui.core.inspector.open)
                self.assertIsNone(ui.input.buffer.complete_state)

                # H-UX1: Unfocused card visible + live reply working + Esc -> returns 'stop_reply_needed' (offloaded!)
                ui.core.inspector.close_drawer()
                ui.core.deck.cards = (SimpleNamespace(card_id='c1', kind='proposal', title='t', summary='s', detail_lines=(), actions=(), metadata={}),)
                ui.core.deck.focused = False
                ctrl.dialogue.worker = object()
                stop_called = []
                ctrl.stop_reply = lambda: stop_called.append(True)
                outcome_s = ui.core.handle_escape(composer=ui.composer, allow_sync_stop_reply=False)
                self.assertEqual(outcome_s, 'stop_reply_needed')
                self.assertEqual(stop_called, [])  # Never ran synchronously inside handle_escape!

    def test_r23_r24_r25_r26_zero_cjk_english_gate_locales_narrow_banner_and_service_lock(self):
        # R24: Real TTY locale matrix (clearing LC_ALL & LC_MESSAGES!)
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(detect_locale_lang('zh_CN.UTF-8'), 'zh')
            self.assertEqual(detect_locale_lang('en_US.UTF-8'), 'en')
            self.assertEqual(detect_locale_lang('de_DE.UTF-8'), 'en')
            self.assertEqual(detect_locale_lang('C.UTF-8'), 'en')
            configure_tty_locale(is_tty=True, env={'LANG': 'zh_CN.UTF-8', 'LC_ALL': 'en_US.UTF-8'})
            self.assertEqual(current_lang(), 'en')
            configure_tty_locale(is_tty=True, env={'LANG': 'de_DE.UTF-8'})
            self.assertEqual(current_lang(), 'en')
            configure_tty_locale(is_tty=False, env={'LANG': 'de_DE.UTF-8'})
            self.assertEqual(current_lang(), 'zh')

        # R25: Narrow terminal widths (32, 36, 52) never overflow width and always preserve 'WAL-reset'!
        set_lang('en')
        for w in (32, 36, 52):
            banner = format_startup_banner(
                workspace='/tmp/ws', product='demo', width=w, sqlite_version_info=(3, 45, 1),
            )
            flat_lines = [''.join(chunk for _s, chunk in row) for row in banner]
            for line in flat_lines:
                self.assertLessEqual(cell_width(line), w, f'width={w} overflowed: {line!r} ({cell_width(line)})')
            self.assertIn('WAL-reset', '\n'.join(flat_lines))
            ansi = format_ansi_startup_logo(
                width=w, env={'NO_COLOR': '1'}, include_sqlite_advisory=True, sqlite_version_info=(3, 45, 1),
            )
            self.assertIn('WAL-reset', ansi)

        # R26: Concurrent Terminal._service() initializes factory strictly ONCE!
        created = []
        barrier = threading.Barrier(4)

        def _slow_factory(_args):
            time.sleep(0.03)
            obj = SimpleNamespace(shutdown_worker=lambda **_kw: None)
            created.append(obj)
            return obj

        with tempfile.TemporaryDirectory() as ws:
            args = SimpleNamespace(workspace=ws, product='demo', contract=None, workflow_profile=None)
            term = Terminal(args, _slow_factory, io.StringIO(), io.StringIO())
            results = []

            def _worker():
                barrier.wait()
                results.append(term._service())

            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)
            self.assertEqual(len(created), 1)
            self.assertEqual(len({id(r) for r in results}), 1)

        # R23: FULL Zero-CJK gate across English mode: main screen, HUD, cards after /lang en,
        #      /help, /status, /trace, /report, AND all 4 Ctrl+O Inspector tabs!
        with tempfile.TemporaryDirectory() as ws:
            set_lang('zh')
            ctrl = _make_controller(ws)
            ctrl.conversation = {'conversation_id': 'c-en', 'task_id': 'task-en', 'messages': []}
            ctrl.state = {
                'task_id': 'task-en',
                'status': 'running',
                'goal': 'Audit auth middleware',
                'work_orders_by_status': {'running': ['wo-1'], 'waiting': ['wo-2']},
                'scheduling': {'active_task': 1, 'max_inflight_per_task': 4, 'active_total': 1, 'max_inflight': 4, 'reviewing_count': 0, 'waiting': []},
                'progress_axes': {
                    'activity': {'lead_sessions': 1, 'research_sessions': 2, 'report_review_sessions': 0},
                    'work': {'spine_stage': 'static_audited', 'executed_research_work_orders': 2},
                    'goal': {'static_candidates': 3, 'pending_candidates': 2, 'excluded_candidates': 1, 'condition_blocked_candidates': 0, 'dynamic_confirmed': 1, 'attack_chains': 0, 'verified_pocs': 0, 'zero_days_exported': 0},
                },
                'settlement': {
                    'original_goal': {'verified': False},
                    'formal_report': {'status': 'absent'},
                    'blocked_snapshot': {},
                    'cleanup': {'status': 'unknown', 'untracked_remote_applications': 'unknown'},
                },
            }
            ctrl.agents = [
                {
                    'agent_id': 'agent-1',
                    'expert_id': 'vuln_sqli',
                    'role': 'expert',
                    'status': 'running',
                    'current_work_id': 'wo-1',
                    'current_session_id': 'sess-1',
                    'work_orders': [{
                        'work_order_id': 'wo-1',
                        'goal': 'Audit SQL queries',
                        'status': 'running',
                        'phase': 'running',
                        'session_ids': ['sess-1'],
                    }],
                },
            ]
            # Service returns bilingual card dynamically based on current_lang()
            from plumb.contracts.ui_stream import CardAction, PendingInteractionCard

            def _dyn_cards(*_a, **_kw):
                return (
                    PendingInteractionCard(
                        card_id='reply:m1',
                        kind='reply_failure',
                        title=tr('上一条消息回复中断', 'Previous Reply Interrupted'),
                        summary='hello',
                        detail_lines=(tr('网络超时', 'Network timeout'),),
                        actions=(CardAction('enter', tr('重试回复', 'Retry Reply'), 'retry_message', primary=True),),
                        metadata={'message_id': 'm1'},
                    ),
                )

            sample_report = {
                'task_id': 'task-en',
                'status': 'running',
                'research_summary': {'objective': 'Audit auth middleware', 'results': [], 'unresolved': [], 'outstanding': []},
                'usage': {'total_sessions': 1, 'observed_total_tokens': 100, 'complete': True, 'incomplete_sessions': 0, 'unknown_sessions': 0},
                'stage_deliveries': [],
                'expert_deliveries': [],
            }
            sample_trace = {
                'task_id': 'task-en',
                'task_status': 'running',
                'scope_note': 'Recorded sessions only.',
                'timing_note': 'Wall clock excludes waits.',
                'summary': {
                    'call_count': 1,
                    'observed_execution_count': 1,
                    'unstarted_count': 0,
                    'unknown_start_count': 0,
                    'known_elapsed_s_sum': 12.5,
                    'elapsed_missing_count': 0,
                    'expert_totals': [{'expert_id': 'vuln_sqli', 'role': 'expert', 'call_count': 1, 'known_elapsed_s_sum': 12.5, 'elapsed_missing_count': 0}],
                },
                'calls': [{
                    'session_id': 'sess-1',
                    'expert_id': 'vuln_sqli',
                    'role': 'expert',
                    'invocation_kind': 'model',
                    'work_order_id': 'wo-1',
                    'attempt': 1,
                    'attempt_source': 'runtime_registered',
                    'status': 'running',
                    'execution_state': 'observed',
                    'elapsed_s': 12.5,
                    'elapsed_source': 'runtime_result',
                    'repair_of_session_id': None,
                    'deliveries': [],
                    'failure': None,
                }],
                'work_orders': [{'work_order_id': 'wo-1', 'expert_id': 'vuln_sqli', 'status': 'running', 'goal': 'Audit SQL', 'research_stage': 'research', 'depends_on': [], 'planned_by_session_id': 'sess-0'}],
                'relations': [],
            }
            ctrl.terminal._service = lambda: SimpleNamespace(
                pending_interaction_cards=_dyn_cards,
                report=lambda _tid: sample_report,
                trace=lambda _tid: sample_trace,
                conversation_usage=lambda _cid: {'usage': sample_report['usage'], 'current_task_id': 'task-en'},
            )
            # Fetch card in Chinese first, then switch `/lang en` -> card cache MUST invalidate!
            zh_cards = ctrl.pending_cards(allow_io=True)
            self.assertIn('上一条消息回复中断', zh_cards[0].title)
            ctrl.switch_language('en')
            en_cards = ctrl.pending_cards(allow_io=True)
            self.assertEqual(en_cards[0].title, 'Previous Reply Interrupted')

            core = ChatUICore(ctrl)
            core.sync_view_requests()
            vm = core.view_model(width=100)

            surfaces: dict[str, str] = {
                'help_text': help_text(),
                'status_text': status_text(ctrl.state),
                'report_text': report_text(sample_report),
                'trace_text': trace_text(sample_trace),
                'hud_compact': ''.join(t for _s, t in render_hud_compact_line(vm, 100)),
                'hud_expanded': '\n'.join(''.join(t for _s, t in row) for row in render_hud_expanded_lines(vm, 100)),
                'card_deck': '\n'.join(''.join(t for _s, t in row) for row in render_card_deck_lines(core.deck, vm, width=100)),
                'footer': ''.join(t for _s, t in core.footer_hint_fragments(100)),
            }
            # Inspect ALL 4 Ctrl+O Inspector tabs in English mode!
            for sec in ('experts', 'artifacts', 'report', 'trace'):
                core.inspector.open_drawer(section=sec)
                core.inspector.refresh(detail_width=80)
                header_str = ''.join(t for _s, t in core.inspector.render_header_line(vm, 100))
                nav_str = '\n'.join(''.join(t for _s, t in row) for row in core.inspector.render_nav_lines(26, 20))
                detail_str = '\n'.join(''.join(t for _s, t in row) for row in core.inspector.viewport.visible_slice(40))
                footer_str = ''.join(t for _s, t in core.inspector.render_footer_hint(100))
                surfaces[f'inspector:{sec}'] = '\n'.join((header_str, nav_str, detail_str, footer_str))

            for surface_name, rendered in surfaces.items():
                match = CJK_RE.search(rendered)
                self.assertIsNone(
                    match,
                    f'CJK character leaked in English surface {surface_name!r}: {rendered!r}',
                )

    def _make_chat_ui_harness(self, ctrl, *, on_print=None):
        from contextlib import contextmanager

        @contextmanager
        def _ctx():
            try:
                from prompt_toolkit.input import create_pipe_input
                from prompt_toolkit.output import DummyOutput
                import prompt_toolkit.renderer as ptk_renderer
            except ImportError:
                stubs = _strict_ptk_stubs()
                if on_print is not None:
                    stubs['prompt_toolkit.renderer'] = SimpleNamespace(print_formatted_text=on_print)
                sys.modules.pop('plumb.cli.composer', None)
                sys.modules.pop('plumb.cli.chat_ui', None)
                with patch.dict(sys.modules, stubs):
                    from plumb.cli.chat_ui import ChatUI

                    yield ChatUI(ctrl)
                return

            from plumb.cli.chat_ui import ChatUI

            with create_pipe_input() as pipe_in:
                if on_print is not None:
                    with patch.object(ptk_renderer, 'print_formatted_text', side_effect=on_print):
                        ui = ChatUI(ctrl)
                        ui.app.input = pipe_in
                        ui.app.output = DummyOutput()
                        yield ui
                else:
                    ui = ChatUI(ctrl)
                    ui.app.input = pipe_in
                    ui.app.output = DummyOutput()
                    yield ui

        return _ctx()

    def test_report02_r15_onboarding_gateway_url_and_four_streams_parity_and_offloop_prefill(self):
        import http.server
        import socketserver
        from plumb.cli.onboarding_wizard import EndpointSpec, probe_model_streaming
        from plumb.executor.gateway_consumers import consume_chat_response
        from plumb.executor.gateway_sse_assembler import ResponsesSSEAssembler
        from plumb.executor.gateway_translate import resolve_upstream_target_path
        from plumb.executor.protocol_gateway import ProtocolGatewayServer
        from plumb.executor.provider import CodexProvider

        # 1) Exact path parity between onboarding wizard, ProtocolGatewayServer, and CodexProvider
        for base in ('http://localhost:11434', 'http://localhost:11434/', 'http://localhost:11434/v1'):
            gw = ProtocolGatewayServer(protocol='chat_completions', upstream_url=base, api_key='')
            gw._server.server_close()
            self.assertEqual(resolve_upstream_target_path(base, 'chat_completions'), gw._upstream_target_path())
            self.assertEqual(gw._upstream_target_path(), '/v1/chat/completions')

        prov_resp = CodexProvider('custom', 'https://api.openai.com/v1/responses', 'PLUMB_MODEL_API_KEY', protocol='responses')
        self.assertEqual(prov_resp.wire_base_url({}), 'https://api.openai.com/v1')

        # 2) Cross-validate 5 byte payloads identically across sync onboard, async ChatUI onboard, and gateway consumer
        stream_cases = [
            ('null_choice_json', 'application/json', b'{"choices":[null]}', False),
            ('null_choice_sse', 'text/event-stream', b'data: {"choices":[null]}\n\ndata: [DONE]\n\n', False),
            ('missing_finish_reason', 'text/event-stream', b'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":null}]}\n\ndata: [DONE]\n\n', False),
            ('missing_done', 'text/event-stream', b'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}\n\n', False),
            ('valid_json_with_data_colon', 'application/json', b'{"choices":[{"message":{"role":"assistant","content":"data: 42"},"finish_reason":"stop"}]}', True),
            ('valid_sse', 'text/event-stream', b'data: {"choices":[{"delta":{"content":"pong"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n', True),
        ]
        active_case = {'ctype': 'text/event-stream', 'payload': b''}
        seen_paths: list[str] = []

        class _ProbeStub(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get('Content-Length') or '0'))
                seen_paths.append(self.path)
                body = active_case['payload']
                self.send_response(200)
                self.send_header('Content-Type', active_case['ctype'])
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _TCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        srv = _TCPServer(('127.0.0.1', 0), _ProbeStub)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        for name, ctype, raw_bytes, expected_ok in stream_cases:
            active_case['ctype'] = ctype
            active_case['payload'] = raw_bytes

            asm = ResponsesSSEAssembler(model='qwen2.5:7b', want_json=True)
            consume_chat_response(io.BytesIO(raw_bytes), ctype, asm, None, want_json=True)
            gw_ok = asm.failed_error is None and asm.terminal_status == 'completed'
            self.assertEqual(gw_ok, expected_ok, name)

            spec = EndpointSpec(
                base_url=f'http://127.0.0.1:{port}',
                model='qwen2.5:7b',
                protocol='chat_completions',
                auth_mode='none',
                allow_insecure_http=True,
            )
            probe_res = probe_model_streaming(spec, timeout_s=3.0, environ={})
            self.assertEqual(bool(probe_res.get('ok')), expected_ok, (name, probe_res))
            self.assertEqual(seen_paths[-1], '/v1/chat/completions')

            # Async ChatUI Step 2 parity
            with tempfile.TemporaryDirectory() as ws:
                ctrl = _make_controller(ws)
                ctrl._last_onboard_endpoint = spec.as_dict()

                async def _run_async_step2():
                    with self._make_chat_ui_harness(ctrl) as ui:
                        ui.core.deck.open_onboard_check_form('local', fingerprint=spec.fingerprint(), endpoint_spec=spec.as_dict())
                        ui._sync_focus_for_deck()
                        deadline = time.monotonic() + 3.0
                        while ui._onboard_probe_inflight and time.monotonic() < deadline:
                            await asyncio.sleep(0.02)
                        ui._submit_onboard_check_form('')
                        return ui.core.deck.form.kind

                resulting_kind = asyncio.run(_run_async_step2())
                self.assertEqual(
                    resulting_kind,
                    'onboard_scope' if expected_ok else 'onboard_check',
                    f'Async wizard diverged from gateway on {name}',
                )

        # 3) Item 7: Opening /onboard via _submit_composer() MUST NOT read plumb.json on asyncio loop thread
        with tempfile.TemporaryDirectory() as ws:
            ws_path = Path(ws)
            ctrl = _make_controller(ws)
            cfg_file = ws_path / 'plumb.json'
            cfg_file.write_text(json.dumps({
                'models': {
                    'default': 'custom',
                    'providers': {
                        'custom': {
                            'base_url': 'http://127.0.0.1:11434/v1',
                            'model': 'llama3:8b',
                            'protocol': 'chat_completions',
                            'auth_mode': 'none',
                            'allow_insecure_http': True,
                        },
                    },
                },
            }), encoding='utf-8')
            ctrl._last_onboard_endpoint = None
            read_threads: list[int] = []
            orig_read_text = Path.read_text

            def _slow_read_text(self_path, *a, **kw):
                if self_path.name == 'plumb.json':
                    read_threads.append(threading.get_ident())
                    time.sleep(0.10)
                return orig_read_text(self_path, *a, **kw)

            async def _open_onboard_under_slow_disk():
                loop_tid = threading.get_ident()
                with patch.object(Path, 'read_text', _slow_read_text), self._make_chat_ui_harness(ctrl) as ui:
                    ui.input.text = '/onboard'
                    t0 = time.monotonic()
                    ui._submit_composer()
                    await asyncio.sleep(0.01)
                    timer_elapsed = time.monotonic() - t0
                    deadline = time.monotonic() + 2.0
                    while ui._ui_action_busy and time.monotonic() < deadline:
                        await asyncio.sleep(0.01)
                    return loop_tid, timer_elapsed, ui.core.deck.form, ui.input.text

            loop_tid, timer_dt, form, input_val = asyncio.run(_open_onboard_under_slow_disk())
            self.assertTrue(read_threads)
            self.assertNotIn(loop_tid, read_threads)
            self.assertLess(timer_dt, 0.06)
            self.assertIsNotNone(form)
            self.assertEqual(form.kind, 'onboard_model')
            self.assertIn('llama3:8b', input_val)

    def test_report02_r19_r20_r21_r23_real_frame_loop_editor_markdown_draft_and_lang_lock(self):
        import plumb.cli.markdown_ft as md_mod
        from plumb.contracts.ui_stream import CardAction, PendingInteractionCard

        # 1) Item 4 (R19 adjacent) + H-TUI1 (Ctrl+O /help close): replies during editor/inspector flush once on return
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            ctrl.conversation = {'conversation_id': 'c-ed', 'task_id': None, 'messages': []}
            written_scrollback: list[str] = []

            def _capture_print(_out, fragments, *_a, **_kw):
                written_scrollback.append(''.join(txt for _s, txt in fragments))

            async def _exercise_editor_and_inspector_scrollback():
                with self._make_chat_ui_harness(ctrl, on_print=_capture_print) as ui:
                    ui.core.banner_printed = True
                    frame_task = asyncio.create_task(ui._frame_coalesce_loop())
                    try:
                        ui._editor_active = True
                        ctrl.transcript.message({
                            'message_id': 'reply-during-editor',
                            'role': 'assistant',
                            'kind': 'reply',
                            'text': 'Editor background reply payload',
                            'created_at': 10.0,
                        })
                        ui._render_dirty.set()
                        await asyncio.sleep(0.06)
                        self.assertEqual(len(written_scrollback), 0)

                        ui._editor_active = False
                        ui._render_dirty.set()
                        await asyncio.sleep(0.06)
                        matching = [chunk for chunk in written_scrollback if 'Editor background reply payload' in chunk]
                        self.assertEqual(len(matching), 1)

                        # Ctrl+O inspector open -> message arrives -> /help closes inspector in same frame
                        ui.core.inspector.open_drawer(section='experts')
                        ui._render_dirty.set()
                        await asyncio.sleep(0.05)
                        self.assertTrue(ui._alt_screen_active)
                        ctrl.transcript.message({
                            'message_id': 'reply-during-inspector',
                            'role': 'assistant',
                            'kind': 'reply',
                            'text': 'Inspector background reply payload',
                            'created_at': 11.0,
                        })
                        ui.input.text = '/help'
                        ui._submit_composer()
                        await asyncio.sleep(0.08)
                        insp_matches = [chunk for chunk in written_scrollback if 'Inspector background reply payload' in chunk]
                        self.assertEqual(len(insp_matches), 1)
                    finally:
                        ui._stop_event.set()
                        ui._render_dirty.set()
                        await frame_task

            asyncio.run(_exercise_editor_and_inspector_scrollback())

        # 2) Item 6 (R20): >262,144 char Markdown & mid-prewarm mutated 90,221->90,227 char Markdown NEVER parse on loop thread
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            ctrl.conversation = {'conversation_id': 'c-md', 'task_id': None, 'messages': []}
            parse_threads: list[int] = []
            flushed_chunks: list[str] = []
            orig_uncached = md_mod._render_markdown_lines_uncached

            async def _exercise_heavy_markdown():
                loop_tid = threading.get_ident()
                mutated_once = [False]

                def _hooked_uncached(clean, limit):
                    parse_threads.append(threading.get_ident())
                    if len(clean) == 90_221 and not mutated_once[0]:
                        mutated_once[0] = True
                        ctrl.transcript.message({
                            'message_id': 'msg-90k',
                            'role': 'assistant',
                            'kind': 'reply',
                            'text': ('A' * 89) + '\n\n' + (('B' * 89 + '\n') * 1001) + ('C' * 40) + 'EXTRA6',
                            'created_at': 21.0,
                        })
                    return orig_uncached(clean, limit)

                def _cap_md(_o, frags, *_a, **_k):
                    flushed_chunks.append(''.join(t for _s, t in frags))

                with patch.object(md_mod, '_render_markdown_lines_uncached', side_effect=_hooked_uncached), \
                     self._make_chat_ui_harness(ctrl, on_print=_cap_md) as ui:
                    ui.core.banner_printed = True
                    frame_task = asyncio.create_task(ui._frame_coalesce_loop())
                    try:
                        big_275k = '# Heading\n\n' + (('word ' * 15 + '\n') * 3700)
                        self.assertGreater(len(big_275k), 275_000)
                        ctrl.transcript.message({
                            'message_id': 'msg-275k',
                            'role': 'assistant',
                            'kind': 'reply',
                            'text': big_275k,
                            'created_at': 20.0,
                        })
                        ui._render_dirty.set()
                        await asyncio.sleep(0.35)

                        base_90k = ('A' * 89) + '\n\n' + (('B' * 89 + '\n') * 1001) + ('C' * 40)
                        self.assertEqual(len(base_90k), 90_221)
                        ctrl.transcript.message({
                            'message_id': 'msg-90k',
                            'role': 'assistant',
                            'kind': 'reply',
                            'text': base_90k,
                            'created_at': 21.0,
                        })
                        ui._render_dirty.set()
                        await asyncio.sleep(0.35)
                    finally:
                        ui._stop_event.set()
                        ui._render_dirty.set()
                        await frame_task
                return loop_tid

            loop_tid = asyncio.run(_exercise_heavy_markdown())
            self.assertTrue(parse_threads)
            self.assertNotIn(loop_tid, parse_threads)
            self.assertIn('EXTRA6', ''.join(flushed_chunks))

        # 3) Item 5 (R21): First message from conversation=None blocked in post_message preserves 'second draft'
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            ctrl.conversation = None
            entered_post = threading.Event()
            release_post = threading.Event()

            def _new_conv():
                return {'conversation_id': 'first', 'task_id': None, 'messages': [], 'pending_reply': False, 'active_turn_id': None}

            def _open_conv(_cid):
                return {'conversation_id': 'first', 'task_id': None, 'messages': [], 'pending_reply': False, 'active_turn_id': None}

            def _slow_post(cid, txt, **_kw):
                entered_post.set()
                release_post.wait(timeout=3.0)
                return {'message_id': 'msg-1', 'conversation_id': cid, 'role': 'user', 'text': txt, 'status': 'delivered'}

            ctrl.terminal._service = lambda: SimpleNamespace(
                new_conversation=_new_conv,
                open_conversation=_open_conv,
                post_message=_slow_post,
                pending_interaction_cards=lambda *_a, **_k: (),
            )
            ctrl.dialogue.poll = lambda *_a, **_k: None

            async def _exercise_first_conv_draft():
                with self._make_chat_ui_harness(ctrl) as ui:
                    ui.core.banner_printed = True
                    frame_task = asyncio.create_task(ui._frame_coalesce_loop())
                    try:
                        ui.input.text = 'first prompt'
                        ui._submit_composer()
                        while not entered_post.is_set():
                            await asyncio.sleep(0.01)
                        ui.input.text = 'second draft'
                        ui.input.buffer.cursor_position = 6
                        ui._render_dirty.set()
                        await asyncio.sleep(0.08)
                        # Before post_message completes: draft MUST stay visible and bound to 'first'!
                        self.assertEqual(ui.input.text, 'second draft')
                        self.assertEqual(ui.input.buffer.cursor_position, 6)
                        self.assertEqual(ui.composer.context, 'first')
                        self.assertNotIn(None, ui.composer.drafts)

                        release_post.set()
                        while ui._ui_action_busy:
                            await asyncio.sleep(0.01)
                        await asyncio.sleep(0.05)
                        self.assertEqual(ctrl.message_ack_count, 1)
                        self.assertEqual(ui.composer.context, 'first')
                        self.assertEqual(ui.input.text, 'second draft')
                    finally:
                        release_post.set()
                        ui._stop_event.set()
                        ui._render_dirty.set()
                        await frame_task

            asyncio.run(_exercise_first_conv_draft())

        # 4) Item 13 (R23): /lang en with held _io_lock renders English on Frame 1 & auto-converges once lock releases
        with tempfile.TemporaryDirectory() as ws:
            set_lang('zh')
            ctrl = _make_controller(ws)
            ctrl.conversation = {'conversation_id': 'c-lang', 'task_id': None, 'messages': []}

            def _cards_svc(*_a, **_kw):
                return (PendingInteractionCard(
                    card_id='reply:m1',
                    kind='reply_failure',
                    title=tr('上一条消息回复中断', 'Previous Reply Interrupted'),
                    summary='hello',
                    detail_lines=(tr('本次回复未能完成', 'Reply interrupted before completion'),),
                    actions=(
                        CardAction('enter', tr('重试回复', 'Retry Reply'), 'retry_message', primary=True),
                        CardAction('d', tr('跳过这条', 'Skip'), 'dismiss_message', destructive=True),
                    ),
                    metadata={'message_id': 'm1'},
                ),)

            ctrl.terminal._service = lambda: SimpleNamespace(
                pending_interaction_cards=_cards_svc,
                open_conversation=lambda _cid: ctrl.conversation,
            )
            ctrl.pending_cards(allow_io=True)
            self.assertEqual(ctrl._cached_pending_cards[0].title, '上一条消息回复中断')

            lock_held = threading.Event()
            release_lock = threading.Event()

            def _hold_io_lock():
                with ctrl._io_lock:
                    lock_held.set()
                    release_lock.wait(timeout=3.0)

            holder = threading.Thread(target=_hold_io_lock, daemon=True)
            holder.start()
            lock_held.wait(timeout=2.0)

            async def _exercise_lang_switch_under_lock():
                with self._make_chat_ui_harness(ctrl) as ui:
                    ui.core.banner_printed = True
                    frame_task = asyncio.create_task(ui._frame_coalesce_loop())
                    try:
                        ui.input.text = '/lang en'
                        ui._submit_composer()
                        frame1_deck = ''.join(t for _s, t in ui.core.card_deck_fragments(100))
                        self.assertIn('Action Required', frame1_deck)
                        self.assertIn('Previous Reply Interrupted', frame1_deck)
                        self.assertIsNone(CJK_RE.search(frame1_deck), frame1_deck)
                        self.assertTrue(ctrl.pending_cards_stale())
                        self.assertTrue(ui._needs_spinner_tick())

                        await asyncio.sleep(0.08)
                        release_lock.set()
                        deadline = time.monotonic() + 1.0
                        while ctrl.pending_cards_stale() and time.monotonic() < deadline:
                            await asyncio.sleep(0.02)
                        self.assertFalse(ctrl.pending_cards_stale())
                        self.assertEqual(ctrl._cached_pending_cards[0].title, 'Previous Reply Interrupted')
                    finally:
                        release_lock.set()
                        ui._stop_event.set()
                        ui._render_dirty.set()
                        await frame_task

            asyncio.run(_exercise_lang_switch_under_lock())
            holder.join(timeout=1.0)

    def test_report02_r11_r16_r24_r25_settlement_exit_code_single_retry_main_lang_and_narrow_banner(self):
        from plumb.cli.main import main as cli_main
        from plumb.cli.sync_renderer import BRAND_SLOGAN
        from plumb.service.cleanup_progress import cleanup_projection
        from plumb.service.task_health import build_task_observability

        # 1) Item 12 (R11): dependency_only=True + real _settlement_cleanup MUST keep exit_code == 0
        with tempfile.TemporaryDirectory() as ws:
            ws_path = Path(ws)
            repo = Repository(ws_path / 'r11.db')
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            store.create_task(Task('task-peer', 'demo', 'audit', 'scope', 'sim', status=statuses.PAUSED))
            shared_node = {'node_id': 'shared-lab', 'host': '127.0.0.1', 'port': 2222}
            repo.save('lab_operations', 'op-peer', {
                'operation_id': 'op-peer',
                'task_id': 'task-peer',
                'node_id': 'shared-lab',
                'operation': 'run',
                'cleanup_confirmed': False,
                'status': 'failed',
            }, 0)
            for st_idx, st_val in enumerate((statuses.PAUSED, statuses.BLOCKED, statuses.COMPLETED)):
                tid = f'task-cur-{st_idx}'
                task_cur = Task(tid, 'demo', 'audit', 'scope', 'sim', status=st_val)
                store.create_task(task_cur)
                repo.save('lab_authorizations', tid, {'task_id': tid, 'node': shared_node}, 0)
                cp_proj = cleanup_projection(store, task_cur)
                cp = cp_proj['cleanup']
                self.assertIsNotNone(cp)
                self.assertTrue(cp['dependency_only'])
                self.assertTrue(cp['blocked'])
                obs = build_task_observability(store, tid, execution=cp_proj)
                self.assertNotEqual(obs['settlement']['cleanup']['status'], 'unconfirmed')

                ctrl = _make_controller(ws)
                ctrl.terminal._service = lambda: SimpleNamespace(_store=store, pending_interaction_cards=lambda *_a, **_k: (), shutdown_worker=lambda **_k: None)
                ctrl.conversation = {'conversation_id': 'c1', 'task_id': tid}
                ctrl.state = {'task_id': tid, 'status': st_val, 'cleanup_pending': cp, 'settlement': obs['settlement']}
                self.assertEqual(ctrl.exit_code, 0, (st_val, obs['settlement']))

            # Own unconfirmed operation MUST still exit 1
            repo.save('lab_operations', 'op-own', {
                'operation_id': 'op-own',
                'task_id': 'task-cur-0',
                'node_id': 'shared-lab',
                'operation': 'run',
                'cleanup_confirmed': False,
                'status': 'failed',
            }, 0)
            cp_own_proj = cleanup_projection(store, store.load_task('task-cur-0').record)
            obs_own = build_task_observability(store, 'task-cur-0', execution=cp_own_proj)
            ctrl_own = _make_controller(ws)
            ctrl_own.terminal._service = lambda: SimpleNamespace(_store=store, pending_interaction_cards=lambda *_a, **_k: (), shutdown_worker=lambda **_k: None)
            ctrl_own.conversation = {'conversation_id': 'c1', 'task_id': 'task-cur-0'}
            ctrl_own.state = {'task_id': 'task-cur-0', 'status': statuses.PAUSED, 'cleanup_pending': cp_own_proj['cleanup'], 'settlement': obs_own['settlement']}
            self.assertEqual(ctrl_own.exit_code, 1)
            self.assertEqual(ctrl_own._own_unconfirmed_cleanup_ops(), ['op-own'])

        # 2) Item 14 (R16 adjacent): ValueError-raising probe callback with cancel_event is called ONCE per attempt
        with tempfile.TemporaryDirectory() as ws:
            ctrl = _make_controller(ws)
            calls: list[object] = []

            def _raising_probe(*, cancel_event=None):
                calls.append(cancel_event)
                raise ValueError('probe boom')

            ctrl.probe_onboard_connectivity = _raising_probe

            async def _run_single_retry():
                with self._make_chat_ui_harness(ctrl) as ui:
                    ui.core.deck.open_onboard_check_form('ep', fingerprint=('u', 'm', 'chat_completions', 'none'))
                    ui._sync_focus_for_deck()
                    while ui._onboard_probe_inflight:
                        await asyncio.sleep(0.01)
                    first_count = len(calls)
                    ui._submit_onboard_check_form('')
                    while ui._onboard_probe_inflight:
                        await asyncio.sleep(0.01)
                    return first_count, len(calls), ui.core.deck.form.error

            c1, c2, err_msg = asyncio.run(_run_single_retry())
            self.assertEqual(c1, 1)
            self.assertEqual(c2, 2)
            self.assertTrue(all(isinstance(ev, threading.Event) for ev in calls))
            self.assertIn('probe boom', err_msg)

        # 3) Item 15 (R24 adjacent) + Interaction review regressions:
        #    - negative hex chunk size fails closed immediately (no infinite OOM loop)
        #    - carry_live_draft clears previously archived stale draft on old_ctx
        #    - second main() restores _RUNTIME_LANG and PLUMB_CODEX_MODEL_CATALOG cleanly
        from plumb.cli.onboarding_wizard import _decode_chunked_status
        from plumb.executor.provider import CodexProvider

        body_neg, complete_neg = _decode_chunked_status(b'-6\r\nxx-6\r\n')
        self.assertEqual(body_neg, b'')
        self.assertFalse(complete_neg)

        with tempfile.TemporaryDirectory() as ws_draft:
            ctrl_d = _make_controller(ws_draft)
            with self._make_chat_ui_harness(ctrl_d) as ui_d:
                ui_d.composer.sync({'conversation_id': 'c-old'})
                ui_d.input.text = 'stale old draft'
                ui_d.composer.sync({'conversation_id': 'c-mid'})
                self.assertEqual(ui_d.composer.drafts['c-old'], 'stale old draft')
                # Return to c-old, send/clear the draft, then switch to c-new with carry_live_draft=True
                ui_d.composer.sync({'conversation_id': 'c-old'})
                ui_d.composer.accepted()
                ui_d.input.text = 'typed during switch'
                ui_d.composer.sync({'conversation_id': 'c-new'}, carry_live_draft=True)
                self.assertEqual(ui_d.input.text, 'typed during switch')
                self.assertEqual(ui_d.composer.drafts['c-old'], '')

        with tempfile.TemporaryDirectory() as ws, tempfile.TemporaryDirectory() as ws2, patch.dict(os.environ, {}, clear=False):
            for k in ('PLUMB_LANG', 'PLUMB_AUTO_LOCALE', 'LC_ALL', 'LC_MESSAGES', 'LANG', 'PLUMB_CODEX_MODEL_CATALOG'):
                os.environ.pop(k, None)
            cat_file = Path(ws) / 'catalog.json'
            cat_file.write_text(json.dumps({'models': [{'slug': 'qwen2.5:7b'}]}), encoding='utf-8')
            (Path(ws) / 'plumb.json').write_text(json.dumps({
                'models': {
                    'default': 'custom',
                    'providers': {
                        'custom': {
                            'base_url': 'http://127.0.0.1:11434/v1',
                            'model': 'qwen2.5:7b',
                            'protocol': 'chat_completions',
                            'auth_mode': 'none',
                            'allow_insecure_http': True,
                            'model_catalog': str(cat_file.resolve()),
                        },
                    },
                },
            }), encoding='utf-8')
            out1 = io.StringIO()
            out_exec = io.StringIO()
            out2 = io.StringIO()
            self.assertEqual(cli_main(['--workspace', ws, '--lang', 'en', '/lang'], out=out1), 0)
            self.assertIn('Current interface language: en', out1.getvalue())
            # Immediately after main(--lang en) returns: no residual _RUNTIME_LANG!
            self.assertEqual(current_lang(), 'zh')
            # Running a command that boots configure_runtime(ws) sets PLUMB_CODEX_MODEL_CATALOG during run
            # and MUST restore/remove it on exit so CodexProvider.from_env() never crashes on ws2!
            _ = cli_main(['--workspace', ws, 'executor', 'status'], out=out_exec)
            self.assertNotIn('PLUMB_CODEX_MODEL_CATALOG', os.environ)
            self.assertIsNone(CodexProvider.from_env())
            self.assertEqual(cli_main(['--workspace', ws2, '/lang'], out=out2), 0)
            self.assertIn('当前界面语言：zh', out2.getvalue())

        # 4) Item 16 (R25) & B7: Narrow viewports (16..110) zero overflow, 1-line SQLite for >=23 cols, 2-line for 16/20
        for lang_code in ('en', 'zh'):
            for w in (16, 20, 24, 28, 32, 36, 52, 64, 65, 80, 96, 110):
                banner_rows = format_startup_banner(
                    workspace='ws',
                    product='demo',
                    width=w,
                    lang=lang_code,
                    sqlite_version_info=(3, 51, 0),
                )
                plain_rows = [''.join(chunk for _s, chunk in row) for row in banner_rows if row]
                for ln in plain_rows:
                    self.assertLessEqual(cell_width(ln), w, f'TUI overflow at width={w} ({lang_code}): {ln!r}')
                full_banner = ' '.join(ln.strip() for ln in plain_rows)
                self.assertIn('WAL-reset', full_banner)
                self.assertIn(BRAND_SLOGAN, ' '.join(full_banner.split()))
                if lang_code == 'en':
                    self.assertIsNone(CJK_RE.search(full_banner), full_banner)
                warn_rows = [
                    row for row in banner_rows
                    if any(style == 'class:state.warn' for style, _txt in row)
                ]
                expected_warn_lines = 1 if w >= 23 else 2
                self.assertEqual(
                    len(warn_rows),
                    expected_warn_lines,
                    f'Expected {expected_warn_lines}-line SQLite advisory at width={w} ({lang_code}), got {warn_rows}',
                )

                ansi_plain = format_ansi_startup_logo(
                    width=w,
                    env={'NO_COLOR': '1'},
                    lang=lang_code,
                    include_sqlite_advisory=True,
                    sqlite_version_info=(3, 51, 0),
                )
                for ln in ansi_plain.splitlines():
                    self.assertLessEqual(cell_width(ln), w, f'ANSI overflow at width={w} ({lang_code}): {ln!r}')
                self.assertIn('WAL-reset', ansi_plain)
                self.assertIn(BRAND_SLOGAN, ' '.join(ansi_plain.split()))
                ansi_warn_lines = [ln for ln in ansi_plain.splitlines() if 'WAL-reset' in ln or '<3.51.3' in ln]
                self.assertEqual(len(ansi_warn_lines), expected_warn_lines, (w, lang_code, ansi_warn_lines))

    def test_report03_a2_prewarm_new_session_isolation_and_b6_alt_screen_blocking_io(self):
        import asyncio
        from unittest import mock
        import plumb.cli.markdown_ft as md_mod
        from plumb.cli.sync_renderer import BEGIN_SYNC, END_SYNC
        from plumb.cli.terminal_chat import ChatController
        from plumb.cli.terminal_input import LEAVE_ALT_SCREEN
        from plumb.service.facade import build_service

        _noop_exec = SimpleNamespace(runtime_protocol='executor/v1', supports_host_tools=False, run=lambda _r: None)
        with tempfile.TemporaryDirectory() as tmp:
            svc = build_service(
                db_path=Path(tmp) / 'plumb.db',
                evidence_root=Path(tmp) / 'evidence',
                executor=_noop_exec,
                product_id='demo',
            )
            self.addCleanup(svc.shutdown_worker)
            term = SimpleNamespace(
                _service=lambda: svc,
                args=SimpleNamespace(workspace=tmp, product='demo'),
                settings=SimpleNamespace(read_roots=(), workflow_profile='full_research'),
                out=io.StringIO(),
            )
            ctrl = ChatController(term)
            ctrl.submit('/new')

            entered_prewarm = threading.Event()
            release_prewarm = threading.Event()
            printed_scrollback: list[str] = []
            orig_uncached = md_mod._render_markdown_lines_uncached

            def _capture_print(_out, frags, *_a, **_kw):
                printed_scrollback.append(''.join(txt for _s, txt in frags))

            def _controlled_uncached(clean, limit):
                if 'secret_from_conv_A' in clean:
                    entered_prewarm.set()
                    release_prewarm.wait(timeout=3.0)
                return orig_uncached(clean, limit)

            with self._make_chat_ui_harness(ctrl, on_print=_capture_print) as ui:
                ui.core.banner_printed = True

                # 1) A2: Pause inside worker-thread Markdown parser while controller switches via /new!
                async def _drive_a2():
                    with mock.patch.object(md_mod, '_render_markdown_lines_uncached', side_effect=_controlled_uncached):
                        ctrl.transcript.message({
                            'message_id': 'from-A',
                            'role': 'assistant',
                            'kind': 'dialogue_reply',
                            'text': '```python\n' + ('x = "secret_from_conv_A"\n' * 1800) + '```\n',
                            'created_at': 1.0,
                            'content_format': 'plain_text',
                            'response_format': 'native_text_v3',
                        })
                        loop_task = asyncio.create_task(ui._frame_coalesce_loop())
                        ui._render_dirty.set()
                        await asyncio.to_thread(entered_prewarm.wait, 2.0)
                        self.assertTrue(entered_prewarm.is_set())
                        # Switch to empty conversation B via /new while prewarm for A is still running!
                        ctrl.submit('/new')
                        release_prewarm.set()
                        await asyncio.sleep(0.08)
                        ui._stop_event.set()
                        ui._render_dirty.set()
                        await asyncio.wait_for(loop_task, timeout=2.0)

                asyncio.run(_drive_a2())
                joined_out = ''.join(printed_scrollback)
                self.assertNotIn('secret_from_conv_A', joined_out)
                self.assertNotIn('from-A', ui.core.committer.finalized)
                self.assertEqual(ui._pending_scrollback, [])

                # 2) B6: Inspector open (_alt_screen_active=True); first write_raw(BEGIN_SYNC) raises BlockingIOError.
                # LEAVE_ALT_SCREEN MUST still be written, no orphan END_SYNC, _alt_screen_active cleared, exit called once!
                ui._stop_event.clear()
                ui._open_inspector(section='experts')
                self.assertTrue(ui._alt_screen_active)
                raw_writes: list[str] = []
                exit_calls: list[object] = []
                orig_write_raw = ui.app.output.write_raw
                injected = [False]

                def _faulty_write_raw(data: str):
                    if data == BEGIN_SYNC and not injected[0]:
                        injected[0] = True
                        raise BlockingIOError('transient EAGAIN on BEGIN_SYNC')
                    raw_writes.append(data)
                    return orig_write_raw(data)

                with mock.patch.object(ui.app.output, 'write_raw', side_effect=_faulty_write_raw), \
                     mock.patch.object(ui.app, 'exit', side_effect=lambda result=None, **_kw: exit_calls.append(result)):
                    ui._trigger_app_exit()
                self.assertTrue(injected[0])
                self.assertIn(LEAVE_ALT_SCREEN, raw_writes)
                self.assertNotIn(END_SYNC, raw_writes)
                self.assertFalse(ui._alt_screen_active)
                self.assertEqual(len(exit_calls), 1)

                # H-TUI-5: If LEAVE_ALT_SCREEN itself hits transient BlockingIOError, _alt_screen_active stays True
                # and subsequent exit retries and succeeds!
                ui._stop_event.clear()
                ui._open_inspector(section='experts')
                self.assertTrue(ui._alt_screen_active)
                with mock.patch.object(ui.app.output, 'write_raw', side_effect=BlockingIOError('EAGAIN all')):
                    ui._close_inspector(force=True)
                self.assertTrue(ui._alt_screen_active)
                raw_writes2: list[str] = []
                with mock.patch.object(ui.app.output, 'write_raw', side_effect=lambda d: (raw_writes2.append(d), orig_write_raw(d))), \
                     mock.patch.object(ui.app, 'exit', side_effect=lambda result=None, **_kw: None):
                    ui._trigger_app_exit()
                self.assertIn(LEAVE_ALT_SCREEN, raw_writes2)
                self.assertFalse(ui._alt_screen_active)

    def test_report03_a3_b4_emdash_failure_b2_async_onboard_b5_roundtrip_and_b8_tty_embed(self):
        import asyncio
        import http.server
        import socketserver
        from plumb.cli.card_deck import render_card_deck_lines
        from plumb.cli.main import main as cli_main
        from plumb.cli.onboarding_wizard import load_onboard_prefill, parse_and_save_onboard_model
        from plumb.cli.scrollback import ScrollbackTranscript
        from plumb.cli.terminal_chat import ChatController
        from plumb.cli.ui_core import ChatUICore
        from plumb.cli.view_model import build_research_view_model
        from plumb.contracts.i18n import configure_tty_locale, current_lang, set_lang, snapshot_lang_state
        from plumb.persistence.dialogue_state import TURNS
        from plumb.service.dialogue_settlement import fail_reply
        from plumb.service.facade import build_service

        _noop_exec = SimpleNamespace(runtime_protocol='executor/v1', supports_host_tools=False, run=lambda _r: None)
        # 1) A3 & B4: English mode failure with Unicode em-dash 'HTTP 429 — retry in 30s'
        with tempfile.TemporaryDirectory() as tmp:
            set_lang('en')
            svc = build_service(
                db_path=Path(tmp) / 'plumb.db',
                evidence_root=Path(tmp) / 'evidence',
                executor=_noop_exec,
                product_id='demo',
            )
            self.addCleanup(svc.shutdown_worker)
            conv = svc.new_conversation(title='en-session')
            cid = conv['conversation_id']
            user_msg = svc.post_message(cid, 'hello', submission_id='sub-b4-1')
            turn = {
                'turn_id': 'turn-b4-1',
                'conversation_id': cid,
                'reply_id': 'msg-99',
                'task_id': None,
                'task_revision': 0,
                'message_ids': [user_msg['message_id']],
                'status': 'claimed',
                'cancel_requested': False,
                'owner_id': 'cli-test',
            }
            svc._store._repo.save(TURNS, 'turn-b4-1', turn, 0)
            err_detail = 'HTTP 429 — retry in 30s'
            fail_reply(svc, turn, err_detail, {'reply_text': 'Partial chunk', 'response_format': 'native_text_v3'})

            term = SimpleNamespace(
                _service=lambda: svc,
                args=SimpleNamespace(workspace=tmp, product='demo'),
                settings=SimpleNamespace(read_roots=(), workflow_profile='full_research'),
                out=io.StringIO(),
            )
            ctrl = ChatController(term)
            ctrl._open(svc.open_conversation(cid))
            ui_core = ChatUICore(ctrl)
            ui_core.banner_printed = True
            commits = ui_core.collect_scrollback_and_tail(cols=90, rows=28)
            scroll_txt = '\n'.join(''.join(t for _s, t in ln) for ln in commits)
            self.assertIn('Reply interrupted before completion: HTTP 429 — retry in 30s', scroll_txt)
            self.assertIsNone(CJK_RE.search(scroll_txt), scroll_txt)

            sb = ScrollbackTranscript()
            sb_txt = sb.render(ctrl.transcript.visible(), flush=True)
            self.assertIn('Reply interrupted before completion: HTTP 429 — retry in 30s', sb_txt)
            self.assertIsNone(CJK_RE.search(sb_txt), sb_txt)

            card_lines = render_card_deck_lines(ui_core.deck, ui_core.view_model(width=90), width=90)
            card_txt = '\n'.join(''.join(t for _s, t in ln) for ln in card_lines)
            self.assertIn('HTTP 429 — retry in 30s', card_txt)
            self.assertIsNone(CJK_RE.search(card_txt), card_txt)

            # Hot-switch zh -> en while _io_lock is held (allow_io=False path) MUST ALSO preserve em-dash detail!
            ctrl.switch_language('zh')
            ctrl.pending_cards(allow_io=True)
            ctrl._io_lock.acquire()
            try:
                set_lang('en')
                locked_cards = ctrl.pending_cards(allow_io=False)
                self.assertEqual(locked_cards[0].detail_lines, ('HTTP 429 — retry in 30s',))
            finally:
                ctrl._io_lock.release()

            # H-WF-1: Mixed own unconfirmed cleanup + sibling dependency_only MUST show red 'Cleanup unconfirmed' pill
            ctrl.terminal.task_id = 'task-own-1'
            ctrl.conversation['task_id'] = 'task-own-1'
            ctrl.state = {
                'task_id': 'task-own-1',
                'status': 'paused',
                'cleanup_pending': {
                    'dependency_only': True,
                    'blocked': True,
                    'operations': [{'operation_id': 'op-peer', 'task_id': 'task-other', 'cleanup_confirmed': False}],
                },
                'settlement': {'cleanup': {'status': 'unconfirmed', 'cleanup_confirmed': False}},
            }
            vm_mix = ChatUICore(ctrl).view_model(width=96)
            cl_pills = [p for p in vm_mix.settlement_pills if p.key == 'cleanup']
            self.assertEqual(len(cl_pills), 1)
            self.assertIn('Cleanup unconfirmed', cl_pills[0].label)

            # DialogueController._settled() notices in English mode MUST have zero CJK on waiting & failure!
            from plumb.contracts.card_copy import localize_dialogue_error_text

            notice_log: list[str] = []
            ctrl.notice = notice_log.append
            ctrl.dialogue.result = {
                'status': 'waiting',
                'reason': '模型服务商 default 配额已耗尽，熔断至 2026-12-24 12:00:00 后继续（HTTP 429 — quota）。',
            }
            for _ in range(3):
                ctrl.dialogue._settled(svc)
            ctrl.dialogue.result = {
                'status': 'failed',
                'reason': '回答已输出，但尚未记录完整输入评估；可重试或忽略原消息。',
            }
            ctrl.dialogue._settled(svc)
            self.assertGreaterEqual(len(notice_log), 2)
            for nt in notice_log:
                self.assertIsNone(CJK_RE.search(nt), nt)
            self.assertIn('HTTP 429 — quota', notice_log[0])

            # Legacy multi-paragraph dialogue_error fallback
            legacy_mp = localize_dialogue_error_text('Partial\n\n本次回答未完成：Line 1\n\nLine 2')
            self.assertEqual(legacy_mp, 'Partial\n\nReply interrupted before completion: Line 1\n\nLine 2')

        # 2) B5 & H-UX-2: 4-parameter /onboard roundtrip (env -> env without env key; none -> none with env key + custom fields)
        with tempfile.TemporaryDirectory() as ws_tmp:
            ws_p = Path(ws_tmp)
            parse_and_save_onboard_model(
                ws_p,
                'http://127.0.0.1:11434/v1 qwen2.5 chat_completions env',
                environ={},
            )
            prefill_env = load_onboard_prefill(ws_p)
            self.assertEqual(prefill_env, 'http://127.0.0.1:11434/v1 qwen2.5 chat_completions env')
            saved_spec = parse_and_save_onboard_model(ws_p, prefill_env, environ={})
            self.assertEqual(saved_spec.auth_mode, 'env')
            disk_cfg = json.loads((ws_p / 'plumb.json').read_text(encoding='utf-8'))
            self.assertEqual(disk_cfg['models']['providers']['custom']['auth_mode'], 'env')

            # Reverse direction: explicit 'none' + custom extra field preserved even when PLUMB_MODEL_API_KEY is set!
            disk_cfg['models']['providers']['custom']['output_schema_mode'] = 'prompt_only'
            (ws_p / 'plumb.json').write_text(json.dumps(disk_cfg), encoding='utf-8')
            parse_and_save_onboard_model(
                ws_p,
                'http://127.0.0.1:11434/v1 qwen2.5 chat_completions none',
                environ={'PLUMB_MODEL_API_KEY': 'sk-cloud-secret'},
            )
            prefill_none = load_onboard_prefill(ws_p)
            self.assertEqual(prefill_none, 'http://127.0.0.1:11434/v1 qwen2.5 chat_completions none')
            saved_none = parse_and_save_onboard_model(
                ws_p, prefill_none, environ={'PLUMB_MODEL_API_KEY': 'sk-cloud-secret'},
            )
            self.assertEqual(saved_none.auth_mode, 'none')
            disk_cfg2 = json.loads((ws_p / 'plumb.json').read_text(encoding='utf-8'))
            self.assertEqual(disk_cfg2['models']['providers']['custom']['auth_mode'], 'none')
            self.assertEqual(disk_cfg2['models']['providers']['custom']['output_schema_mode'], 'prompt_only')

            # Reserved KEYLESS_TOKEN_ENV ('PLUMB_CODEX_KEYLESS_TOKEN') resets safely to PLUMB_MODEL_API_KEY,
            # while custom 'MY_LLM_KEY' is preserved across roundtrip!
            disk_cfg2['models']['providers']['custom']['api_key_env'] = 'PLUMB_CODEX_KEYLESS_TOKEN'
            (ws_p / 'plumb.json').write_text(json.dumps(disk_cfg2), encoding='utf-8')
            s_reset = parse_and_save_onboard_model(ws_p, 'http://127.0.0.1:11434/v1 qwen2.5 chat_completions env', environ={})
            self.assertEqual(s_reset.api_key_env, 'PLUMB_MODEL_API_KEY')
            disk_cfg3 = json.loads((ws_p / 'plumb.json').read_text(encoding='utf-8'))
            disk_cfg3['models']['providers']['custom']['api_key_env'] = 'MY_LLM_KEY'
            (ws_p / 'plumb.json').write_text(json.dumps(disk_cfg3), encoding='utf-8')
            s_custom = parse_and_save_onboard_model(ws_p, load_onboard_prefill(ws_p), environ={})
            self.assertEqual(s_custom.api_key_env, 'MY_LLM_KEY')

        # 3) B2 in real async ChatUI /onboard wizard Step 2: contradictory Responses SSE frames stay on onboard_check!
        resp_case = {'payload': b''}

        class _RespStub(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get('Content-Length') or 0))
                body = resp_case['payload']
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                return

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        srv = _Srv(('127.0.0.1', 0), _RespStub)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as onb_tmp:
            svc2 = build_service(
                db_path=Path(onb_tmp) / 'plumb.db',
                evidence_root=Path(onb_tmp) / 'evidence',
                executor=_noop_exec,
                product_id='demo',
            )
            self.addCleanup(svc2.shutdown_worker)
            term2 = SimpleNamespace(
                _service=lambda: svc2,
                args=SimpleNamespace(workspace=onb_tmp, product='demo'),
                settings=SimpleNamespace(read_roots=(), workflow_profile='full_research'),
                out=io.StringIO(),
            )
            ctrl2 = ChatController(term2)
            spec_b2 = parse_and_save_onboard_model(
                Path(onb_tmp),
                f'http://127.0.0.1:{port}/v1 gpt-test responses env',
                environ={'PLUMB_MODEL_API_KEY': 'sk-probe-valid'},
            )
            with self._make_chat_ui_harness(ctrl2) as ui2, \
                 unittest.mock.patch.dict(os.environ, {'PLUMB_MODEL_API_KEY': 'sk-probe-valid'}, clear=False):
                for bad_sse in (
                    b'event: response.completed\ndata: {"type":"response.completed","response":{}}\n\n',
                    b'event: response.completed\ndata: {"type":"response.completed","response":{"status":"in_progress","output":[]}}\n\n',
                    b'event: response.incomplete\ndata: {"type":"response.incomplete","response":{"status":"incomplete","output":[]}}\n\n',
                ):
                    resp_case['payload'] = bad_sse
                    ui2.core.deck.open_onboard_check_form(
                        f'http://127.0.0.1:{port}/v1 · gpt-test (responses)',
                        fingerprint=spec_b2.fingerprint(),
                        endpoint_spec=spec_b2.as_dict(),
                    )

                    async def _run_step2():
                        ui2._start_onboard_probe(ui2.core.deck.form, force_retry=True)
                        for _ in range(50):
                            if not ui2._onboard_probe_inflight:
                                break
                            await asyncio.sleep(0.02)
                        await asyncio.sleep(0.02)

                    asyncio.run(_run_step2())
                    self.assertIsNotNone(ui2.core.deck.form)
                    self.assertEqual(ui2.core.deck.form.kind, 'onboard_check')
                    self.assertEqual((ui2.core.deck.form.metadata or {}).get('verification_state'), 'failed')
                    self.assertTrue(bool(ui2.core.deck.form.error))
                    # Pressing Enter after failed probe MUST NOT enter onboard_scope!
                    ui2._submit_onboard_check_form('')
                    self.assertEqual(ui2.core.deck.form.kind, 'onboard_check')

        # 4) B8 & H-UX-4: Embedded non-TTY cli_main MUST preserve outer English TTY locale & clean env!
        with tempfile.TemporaryDirectory() as emb_ws:
            set_lang(None)
            configure_tty_locale(is_tty=True, env={'LANG': 'en_US.UTF-8'})
            self.assertEqual(snapshot_lang_state()[2], 'en')
            self.assertEqual(current_lang(), 'en')
            (Path(emb_ws) / 'plumb.json').write_text(json.dumps({
                'models': {
                    'default': 'custom',
                    'providers': {
                        'custom': {
                            'protocol': 'chat_completions',
                            'base_url': 'http://127.0.0.1:11434/v1',
                            'model': 'qwen2.5',
                            'allow_insecure_http': True,
                        },
                    },
                },
            }), encoding='utf-8')
            env_before = dict(os.environ)
            buf = io.StringIO()
            self.assertEqual(cli_main(['--workspace', emb_ws, '/lang'], out=buf), 0)
            # Inside non-TTY call it defaulted to zh, AND on return outer TTY 'en' is 100% restored!
            self.assertEqual(snapshot_lang_state()[2], 'en')
            self.assertEqual(current_lang(), 'en')
            self.assertEqual(os.environ.get('PLUMB_MODEL_API_KEY'), env_before.get('PLUMB_MODEL_API_KEY'))


if __name__ == '__main__':
    unittest.main()
