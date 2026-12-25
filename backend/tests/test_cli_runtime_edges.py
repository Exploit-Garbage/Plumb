"""Regression cases for embedded commands, buffered terminal output and error copy."""

from io import StringIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from plumb.cli.main import main
from plumb.cli.terminal_input import LEAVE_ALT_SCREEN
from plumb.cli.ui_exit_lifecycle import ExitLifecycleCoordinator
from plumb.contracts.card_copy import translate_system_text
from plumb.runtime_config import RuntimeConfig, apply_model_config
from plumb.runtime_env import scoped_runtime_env, source_environ
from plumb.service.dialogue_runtime import _persistence_failure


class CliRuntimeTests(unittest.TestCase):
    def test_embedded_command_keeps_host_callback_changes(self):
        class Sink(StringIO):
            def write(self, text):
                os.environ.update(HOST_MARKER='updated', HOST_NEW='added')
                os.environ.pop('HOST_OLD', None)
                return super().write(text)

        initial = {'HOST_MARKER': 'before', 'HOST_OLD': 'removed'}
        with TemporaryDirectory() as ws, patch.dict(os.environ, initial, clear=True):
            self.assertEqual(main(['--workspace', ws, '/lang'], out=Sink()), 0)
            self.assertEqual(dict(os.environ), {'HOST_MARKER': 'updated', 'HOST_NEW': 'added'})

    def test_exception_restores_dynamic_exports_and_preserves_host_overrides(self):
        provider = dict(base_url='https://example.invalid/v1', model='demo',
                        api_key_env='CUSTOM_DEST', api_key='fixture')
        config = RuntimeConfig(Path('.'), None, models={'default': 'demo', 'providers': {'demo': provider}})
        with patch.dict(os.environ, {'CUSTOM_DEST': 'original'}, clear=True):
            with self.assertRaisesRegex(ValueError, 'abort'), scoped_runtime_env():
                apply_model_config(config)
                self.assertEqual(os.environ['CUSTOM_DEST'], 'fixture')
                self.assertEqual(os.environ['PLUMB_CODEX_MODEL'], 'demo')
                os.environ['PLUMB_CODEX_PROVIDER'] = 'host-provider'
                apply_model_config(config)
                self.assertEqual(source_environ()['PLUMB_CODEX_PROVIDER'], 'host-provider')
                os.environ['PLUMB_CODEX_MODEL'] = 'host'
                raise ValueError('abort')
            self.assertEqual(dict(os.environ), {
                'CUSTOM_DEST': 'original', 'PLUMB_CODEX_MODEL': 'host', 'PLUMB_CODEX_PROVIDER': 'host-provider',
            })

    def test_leave_screen_retries_after_failed_flush(self):
        pending, delivered = [], []

        def flush():
            text = ''.join(pending)
            pending.clear()
            if output.flush.call_count == 1:
                raise BlockingIOError()
            delivered.append(text)

        output = SimpleNamespace(write_raw=pending.append, flush=Mock(side_effect=flush))
        ui = SimpleNamespace(
            app=SimpleNamespace(output=output, renderer=Mock()), core=SimpleNamespace(inspector=Mock()),
            _alt_screen_active=True, _render_dirty=Mock(), _resize_debounce_handle=None,
        )
        lifecycle = ExitLifecycleCoordinator(ui)
        lifecycle.close_alt_screen(force=True)
        self.assertTrue(ui._alt_screen_active)
        self.assertFalse(delivered)
        ui.app.renderer.erase.side_effect = ValueError('renderer already closed')
        lifecycle.close_alt_screen(force=True)
        self.assertFalse(ui._alt_screen_active)
        self.assertIn(LEAVE_ALT_SCREEN, ''.join(delivered))

    def test_composed_errors_translate_system_segments_only(self):
        upstream = 'HTTP 429 — busy; retry later；请求 ID 1'
        outcome = _persistence_failure({'reason': upstream}, '归档', OSError('disk full; volume 2'))
        reason = _persistence_failure(outcome, '结果回执', OSError('read-only'))['reason']
        english = translate_system_text(reason, lang='en')
        self.assertEqual(english, upstream + '; Failed to save dialogue archive: disk full; volume 2'
                         '; Failed to save dialogue turn receipt: read-only')
        self.assertEqual(translate_system_text(english, lang='zh'), reason)
