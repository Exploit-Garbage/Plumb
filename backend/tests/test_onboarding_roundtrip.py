"""Workspace round trips and HTTP framing at the real wizard's transport boundary."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from plumb.cli import onboarding_wizard as wizard
from plumb.cli.terminal_chat import ChatController
from plumb.runtime_config import apply_model_config, load_runtime_config
from plumb.runtime_env import scoped_runtime_env
from plumb.runtime_secrets import RuntimeConfigError


def _event(status):
    event = 'response.' + status
    data = {'type': event, 'response': {'status': status, 'output': []}}
    return (f'event: {event}\ndata: {json.dumps(data)}\n\n').encode()


_COMPLETED = _event('completed')
_FAILED = _event('failed')
_BASE = 'https://example.invalid/v1'


def _head(framing=''):
    return ('HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n' + framing + '\r\n').encode()


def _fixed(length):
    return _head(f'Content-Length: {length}\r\n')


def _chunk(data):
    return f'{len(data):x}\r\n'.encode() + data + b'\r\n'


def _observe_probe(call, *packets):
    recv = Mock(side_effect=[*packets, b''])
    with patch.object(wizard, '_open_cancellable_socket', return_value=Mock()) as opening, \
            patch.object(wizard, '_sendall_cancellable') as sending, \
            patch.object(wizard, '_recv_cancellable', recv):
        result = call()
    return result, opening, sending, recv


class OnboardingRoundtripTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name)
        self.path = self.ws / 'plumb.json'

    def _provider(self, name, source, destination='DESTINATION'):
        data = {
            'base_url': _BASE, 'model': 'demo', 'protocol': 'responses',
            'api_key': source, 'api_key_env': destination, 'max_inflight': 3,
        }
        self.path.write_text(json.dumps({'models': {'default': name, 'providers': {name: data}}}))

    def _roundtrip(self, env):
        with patch.dict(os.environ, env, clear=True):
            prefill = wizard.load_onboard_prefill(self.ws)
        return wizard.parse_and_save_onboard_model(self.ws, prefill, environ=env)

    def test_named_and_custom_keep_all_supported_sources_through_restart(self):
        fixture_file = self.ws / 'fixture.txt'
        fixture_file.write_text('file-value\n')
        cases = (
            ('inline-value', {}, 'inline-value'),
            ({'env': 'SOURCE'}, {'SOURCE': 'source-value', 'DESTINATION': 'unrelated'}, 'source-value'),
            ({'file': str(fixture_file)}, {'DESTINATION': 'unrelated'}, 'file-value'),
        )
        for provider in ('named', 'custom'):
            for source, env, value in cases:
                with self.subTest(provider=provider, kind=type(source).__name__):
                    self._provider(provider, source)
                    spec = self._roundtrip(env)
                    models = json.loads(self.path.read_text())['models']
                    self.assertEqual(models['default'], provider)
                    saved = models['providers'][provider]
                    self.assertEqual(saved['api_key'], source)
                    self.assertEqual(saved['api_key_env'], 'DESTINATION')
                    self.assertEqual(saved['max_inflight'], 3)
                    projected = json.dumps(spec.as_dict()) + repr(spec) + wizard.load_onboard_prefill(self.ws)
                    self.assertNotIn(value, projected)
                    self.assertNotIn(str(fixture_file), projected)
                    runtime = {}
                    apply_model_config(load_runtime_config(self.ws, environ=env), environ=runtime)
                    self.assertEqual(runtime['DESTINATION'], value)
                    self.assertTrue(wizard.workspace_model_readiness(self.ws, env)[0])
                    reloaded = wizard.load_configured_endpoint(self.ws, spec.as_dict())
                    result, _, send, _ = _observe_probe(
                        lambda: wizard.probe_model_streaming(reloaded, environ=env),
                        _fixed(len(_COMPLETED)) + _COMPLETED,
                    )
                    self.assertTrue(result['verified'], result)
                    self.assertIn(f'Authorization: Bearer {value}\r\n'.encode(), send.call_args.args[1])
                    self.assertNotIn(value, result['message'])

    def test_destination_alone_cannot_verify_a_missing_source(self):
        env = {'DESTINATION': 'unrelated'}
        for source in ({'env': 'SOURCE'}, {'file': str(self.ws / 'missing')}):
            self._provider('named', source)
            spec = self._roundtrip(env)
            with self.assertRaises(RuntimeConfigError):
                apply_model_config(load_runtime_config(self.ws, environ=env), environ={})
            self.assertFalse(wizard.workspace_model_readiness(self.ws, env)[0])
            for item in (spec, spec.as_dict(), wizard.load_configured_endpoint(self.ws, spec.as_dict())):
                result, opening, _, _ = _observe_probe(lambda: wizard.probe_model_streaming(item, environ=env))
                self.assertFalse(result['verified'])
                opening.assert_not_called()

    def test_explicit_env_never_turns_a_local_placeholder_into_keyless(self):
        provider = {
            'base_url': 'http://127.0.0.1:11434/v1', 'model': 'demo', 'protocol': 'chat_completions',
            'allow_insecure_http': True, 'api_key': 'ollama-local',
        }
        models = {'default': 'custom', 'providers': {'custom': provider}}
        self.path.write_text(json.dumps({'models': models}))
        self.assertEqual(wizard.workspace_model_readiness(self.ws, {}), (True, 'legacy_keyless_provider'))
        self.assertTrue(wizard.load_configured_endpoint(self.ws).keyless)
        provider['auth_mode'] = 'env'
        self.path.write_text(json.dumps({'models': models}))
        spec = self._roundtrip({})
        self.assertFalse(spec.keyless)
        self.assertFalse(wizard.workspace_model_readiness(self.ws, {})[0])
        with self.assertRaises(RuntimeConfigError):
            apply_model_config(load_runtime_config(self.ws, environ={}), environ={})
        result, opening, _, _ = _observe_probe(lambda: wizard.probe_model_streaming(spec, environ={}))
        self.assertFalse(result['verified'])
        opening.assert_not_called()

    def test_legacy_local_roundtrip_preserves_implicit_keyless_and_explicit_sources(self):
        local = {
            'base_url': 'http://127.0.0.1:11434/v1', 'model': 'demo', 'protocol': 'chat_completions',
            'allow_insecure_http': True,
        }
        cases = (
            ({}, {}, 'none'),
            ({'api_key': {'env': 'PLUMB_MODEL_API_KEY'}}, {}, 'none'),
            ({'api_key': {'env': 'PLUMB_MODEL_API_KEY'}}, {'PLUMB_MODEL_API_KEY': 'valid'}, 'env'),
            ({}, {'PLUMB_MODEL_API_KEY': 'valid'}, 'env'),
            ({'api_key_env': 'DESTINATION'}, {'DESTINATION': 'valid'}, 'env'),
            ({'auth_mode': 'env'}, {}, 'env'),
            ({'api_key': {'env': 'SOURCE'}}, {}, 'env'),
            ({'api_key': {'file': str(self.ws / 'missing')}}, {}, 'env'),
        )
        for extra, env, expected in cases:
            with self.subTest(extra=extra, expected=expected):
                models = {'default': 'custom', 'providers': {'custom': {**local, **extra}}}
                self.path.write_text(json.dumps({'models': models}))
                spec = self._roundtrip(env)
                self.assertEqual(spec.auth_mode, expected)
                saved = json.loads(self.path.read_text())['models']['providers']['custom']
                if 'api_key' in extra:
                    self.assertEqual(saved['api_key'], extra['api_key'])
                ready = expected == 'none' or bool(env)
                self.assertEqual(wizard.workspace_model_readiness(self.ws, env)[0], ready)
                runtime = {}
                if not ready:
                    with self.assertRaises(RuntimeConfigError):
                        apply_model_config(load_runtime_config(self.ws, environ=env), environ=runtime)
                    continue
                apply_model_config(load_runtime_config(self.ws, environ=env), environ=runtime)
                if expected == 'none':
                    later = {spec.api_key_env: 'available'}
                    apply_model_config(load_runtime_config(self.ws, environ=later), environ=runtime)
                    self.assertEqual(runtime[spec.api_key_env], 'available')
                else:
                    self.assertEqual(runtime[spec.api_key_env], env[spec.api_key_env])
                    with patch.dict(os.environ, {}, clear=True):
                        self.assertTrue(wizard.load_configured_endpoint(self.ws).keyless)
                        apply_model_config(load_runtime_config(self.ws, environ={}), environ={})

    def test_switching_endpoint_or_protocol_drops_old_bindings(self):
        for new in ('https://other.invalid/v1 demo responses env', f'{_BASE} demo chat_completions env'):
            self._provider('named', {'env': 'SOURCE'})
            spec = wizard.parse_and_save_onboard_model(self.ws, new, environ={'SOURCE': 'old'})
            models = json.loads(self.path.read_text())['models']
            entry = models['providers'][models['default']]
            self.assertEqual(entry['api_key'], {'env': 'PLUMB_MODEL_API_KEY'})
            self.assertEqual(spec.api_key_env, 'PLUMB_MODEL_API_KEY')
            self.assertEqual(entry['max_inflight'], 3)
            self.assertNotIn('SOURCE', json.dumps(spec.as_dict()))

    def test_controller_reloads_private_source_and_isolates_next_endpoint(self):
        self._provider('named', 'inline-value', destination='PLUMB_MODEL_API_KEY')
        with patch.dict(os.environ, {}, clear=True), scoped_runtime_env():
            terminal = SimpleNamespace(args=SimpleNamespace(workspace=self.ws), service=None)
            controller = ChatController(terminal)
            view = controller.save_onboard_model(controller.prepare_onboard_open())
            self.assertNotIn('inline-value', json.dumps(view))
            self.assertEqual(os.environ['PLUMB_MODEL_API_KEY'], 'inline-value')
            good, _, _, _ = _observe_probe(
                controller.probe_onboard_connectivity, _fixed(len(_COMPLETED)) + _COMPLETED,
            )
            self.assertTrue(good['verified'], good)
            controller.save_onboard_model('https://other.invalid/v1 demo responses env')
            self.assertFalse(wizard.workspace_model_readiness(self.ws)[0])
            bad, opening, _, _ = _observe_probe(controller.probe_onboard_connectivity)
            self.assertFalse(bad['verified'])
            opening.assert_not_called()


class ProbeFramingTests(unittest.TestCase):
    def _probe(self, *packets):
        spec = wizard.EndpointSpec(_BASE, 'demo', 'responses')
        result, _, _, recv = _observe_probe(
            lambda: wizard.probe_model_streaming(spec, environ={'PLUMB_MODEL_API_KEY': 'fixture'}),
            *packets,
        )
        self.assertEqual(result['ok'], result['verified'])
        return result, recv

    def test_declared_length_requires_the_entire_body(self):
        head = _fixed(len(_COMPLETED) + len(_FAILED))
        for packets in ((head + _COMPLETED + _FAILED,), (head + _COMPLETED, _FAILED), (head + _COMPLETED,)):
            result, recv = self._probe(*packets)
            self.assertFalse(result['verified'])
            self.assertEqual(result['status'], 200)
            self.assertEqual(recv.call_count, 1 if len(packets[0]) > len(head + _COMPLETED) else 2)
        result, recv = self._probe(_fixed(len(_COMPLETED)) + _COMPLETED[:-3], _COMPLETED[-3:])
        self.assertTrue(result['verified'])
        self.assertEqual(recv.call_count, 2)

    def test_chunked_waits_for_last_chunk_and_trailer_terminator(self):
        first = _head('Transfer-Encoding: chunked\r\n') + _chunk(_COMPLETED)
        for end in (b'0\r\n\r\n', b'0\r\nX-Final: yes\r\n\r\n'):
            result, recv = self._probe(first, end[:-1], end[-1:])
            self.assertTrue(result['verified'])
            self.assertEqual(recv.call_count, 3)
        for end in (b'', b'0\r\n', b'X\r\n', _chunk(_FAILED) + b'0\r\n\r\n'):
            result, _ = self._probe(first, end)
            self.assertFalse(result['verified'])
            self.assertEqual(result['status'], 200)

    def test_conflicting_http_framing_cannot_verify(self):
        length = f'Content-Length: {len(_COMPLETED)}\r\n'
        for framing in ('Content-Length: 500\r\n', 'Transfer-Encoding: chunked\r\n'):
            result, _ = self._probe(_head(length + framing) + _COMPLETED)
            self.assertFalse(result['verified'])
            self.assertEqual(result['status'], 200)

    def test_over_limit_prefix_never_counts_as_verified(self):
        with patch.object(wizard, '_MAX_PROBE_BYTES', len(_COMPLETED)):
            result, recv = self._probe(_fixed(len(_COMPLETED) + 1) + _COMPLETED)
            self.assertFalse(result['verified'])
            self.assertEqual(recv.call_count, 1)
            for response in (_head() + _COMPLETED + b' ', _head('Transfer-Encoding: chunked\r\n') + _chunk(_COMPLETED)):
                result, _ = self._probe(response)
                self.assertFalse(result['verified'])

    def test_only_unframed_sse_may_finish_after_terminal_idle(self):
        result, recv = self._probe(_head() + _COMPLETED, wizard._ProbeTimedOut())
        self.assertTrue(result['verified'])
        self.assertEqual(recv.call_count, 2)
        result, _ = self._probe(_head() + _COMPLETED, _FAILED)
        self.assertFalse(result['verified'])
        prefix = _fixed(len(_COMPLETED) + 1) + _COMPLETED
        for exc, field in ((wizard._ProbeCancelled(), 'cancelled'), (wizard._ProbeTimedOut(), 'timed_out')):
            result, _ = self._probe(prefix, exc)
            self.assertFalse(result['verified'])
            self.assertTrue(result[field])
