from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock
from urllib.parse import urlsplit

from plumb.adapters.lab_common import RUNNER_PROTOCOL
from plumb.adapters.lab_docker import DockerLabTransport
from plumb.contracts.provider_error import (
    is_quota_exhausted,
    parse_quota_reset_timestamp,
)
from plumb.executor.capability_cli import configured_probe_plan, run_checks
from plumb.executor.capability_probe import probe_capabilities
from plumb.executor.capability_proxy import observe_provider
from plumb.executor.capability_status import plan_status, run_status
from plumb.executor.protocol_gateway import (
    LOOPBACK_PLACEHOLDER_TOKEN,
    ProtocolGatewayServer,
    ResponsesSSEAssembler,
    ensure_protocol_gateway,
    infer_default_protocol,
    shutdown_all_protocol_gateways,
    translate_responses_to_anthropic,
    translate_responses_to_chat_completions,
)
from plumb.executor.provider import CodexProvider
from plumb.executor.tool_contracts import (
    PROBE_SEMANTICS_VERSION,
    TOOL_CONTRACT_VERSION,
    declared_shapes,
)
from plumb.executor.tool_profiles import binary_identity, config_identity, profile_settings
from plumb.executor.capability_config import receipt_config_identity
from plumb.kernel import KernelStore
from plumb.kernel.runtime_recovery import _quota_blocked
from plumb.persistence.provider_cooldown import record_quota_exhaustion
from plumb.persistence.repository import Repository
from plumb.runtime_config import apply_model_config, load_runtime_config
from plumb.service.tool_runtime import HostTools


def _post_responses_sse(gateway_base_url: str, payload: dict, *, chunked: bool = False) -> tuple[int, list[dict], str]:
    parsed = urlsplit(gateway_base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    try:
        body = json.dumps(payload).encode('utf-8')
        path = parsed.path.rstrip('/') + '/responses'
        if chunked:
            conn.putrequest('POST', path)
            conn.putheader('Content-Type', 'application/json')
            conn.putheader('Accept', 'text/event-stream')
            conn.putheader('Transfer-Encoding', 'chunked')
            conn.endheaders()
            mid = max(1, len(body) // 2)
            for piece in (body[:mid], body[mid:]):
                if piece:
                    conn.send(f'{len(piece):x}\r\n'.encode('ascii') + piece + b'\r\n')
            conn.send(b'0\r\n\r\n')
        else:
            conn.request(
                'POST',
                path,
                body,
                {'Content-Type': 'application/json', 'Accept': 'text/event-stream'},
            )
        resp = conn.getresponse()
        raw = resp.read().decode('utf-8', errors='replace')
        events = []
        for line in raw.splitlines():
            if line.startswith('data:'):
                chunk = line[5:].strip()
                if chunk:
                    events.append(json.loads(chunk))
        return resp.status, events, raw
    finally:
        conn.close()


class ExecutorCheckStatusAndProxyTest(unittest.TestCase):
    def tearDown(self):
        shutdown_all_protocol_gateways()

    def test_executor_check_fast_handshake_never_poisons_status_and_normalizes_default_provider(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / 'ws'
            ws.mkdir()
            home = Path(tmp) / 'home'
            home.mkdir()
            fake_codex = ws / 'fake-codex'
            fake_codex.write_bytes(b'\x7fELF-fake-codex-binary')
            fake_codex.chmod(0o755)
            (ws / 'plumb.json').write_text(json.dumps({
                'models': {
                    'default': 'local_ollama',
                    'executable': str(fake_codex),
                    'providers': {
                        'local_ollama': {
                            'protocol': 'chat_completions',
                            'base_url': 'http://127.0.0.1:11434/v1',
                            'model': 'qwen2.5-coder:14b',
                        },
                    },
                },
            }), encoding='utf-8')

            probed_profiles: list[str] = []

            def _fake_probe_capabilities(**kwargs):
                probed_profiles.append(kwargs['profile'])
                provider = kwargs['provider']
                return {
                    'binary': binary_identity(kwargs['executable']),
                    'provider_id': provider.provider_id if provider else 'default',
                    'provider_base_url': provider.base_url if provider else None,
                    'provider_catalog': {'configured': False},
                    'output_schema_mode': 'strict',
                    'model': kwargs['model'],
                    'profile': kwargs['profile'],
                    'transport': kwargs['transport'],
                    'workflow': kwargs.get('workflow', 'adaptive'),
                    'policy_settings': list(profile_settings(kwargs['profile'])),
                    'probe_source': 'observed_provider_request',
                    'probe_completed': True,
                    'status': 'verified',
                    'catalog_complete': True,
                    'host_tools': [t['name'] for t in kwargs.get('dynamic_tools', ())],
                    'declared_tool_shapes': declared_shapes(kwargs.get('dynamic_tools', ())),
                    'local_checks': [{'check': 'runtime_identity', 'status': 'succeeded'}],
                    'cleanup_confirmed': True,
                    'probe_semantics_version': PROBE_SEMANTICS_VERSION,
                    'tool_contract_version': TOOL_CONTRACT_VERSION,
                    'documentation_search': bool(kwargs.get('documentation_search')),
                    'network_access': bool(kwargs.get('network_access')),
                    'features': ['images'] if kwargs['transport'] == 'app-server' else [],
                    'native_subagents': False,
                    'config_identity': receipt_config_identity(config_identity(kwargs.get('workspace')), kwargs['transport']),
                    'process_started': True,
                }

            args = SimpleNamespace(
                workspace=str(ws),
                executable=None,
                model=None,
                profile='all',
                dynamic_tools=None,
                transport='app-server',
                workflow='adaptive',
                documentation_search=False,
                no_network_access=False,
                lab_observation=False,
                subagents=False,
                observe_seconds=15.0,
                full_matrix=False,
                output=None,
            )

            env_patch = {
                'HOME': str(home),
                'PLUMB_WORKSPACE': str(ws),
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                os.environ.pop('PLUMB_CODEX_CAPABILITIES', None)
                # Pre-poison executor-capabilities.json with a legacy synthetic row to verify self-healing
                cap_file = ws / 'executor-capabilities.json'
                cap_file.write_text(json.dumps({
                    'profiles': [{
                        'profile': 'lead',
                        'transport': 'app-server',
                        'probe_source': 'deterministic_contract',
                        'provider_id': 'official',
                        'status': 'verified',
                    }],
                }), encoding='utf-8')

                check_out = io.StringIO()
                with mock.patch('plumb.executor.capability_probe.probe_capabilities', side_effect=_fake_probe_capabilities):
                    rc_check = run_checks(args, out=check_out, default_transport='app-server')
                self.assertEqual(rc_check, 0, check_out.getvalue())
                # Fast mode runs ONLY 1 lightweight handshake probe (format_repair), never the 6-turn lead probe!
                self.assertEqual(probed_profiles, ['format_repair'])

                saved = json.loads(cap_file.read_text(encoding='utf-8'))
                self.assertEqual(len(saved['profiles']), 1)
                self.assertEqual(saved['profiles'][0]['profile'], 'format_repair')
                self.assertEqual(saved['profiles'][0]['probe_source'], 'observed_provider_request')

                # Subsequent `plumb executor status` MUST remain runtime_ready=True and exit 0!
                status_out = io.StringIO()
                rc_status = run_status(args, out=status_out, default_transport='app-server')
                self.assertEqual(rc_status, 0, status_out.getvalue())
                parsed_status = json.loads(status_out.getvalue())
                self.assertTrue(parsed_status['runtime_ready'], parsed_status)

                # When provider=None, probe_capabilities normalizes provider_id='default' (never 'official')
                none_receipt = probe_capabilities(
                    executable=str(fake_codex),
                    model='gpt-5.3-codex',
                    provider=None,
                    profile='format_repair',
                    transport='app-server',
                    workspace=ws,
                )
                self.assertEqual(none_receipt['provider_id'], 'default')

    def test_capability_proxy_preserves_upstream_query_parameters(self):
        seen_paths: list[str] = []

        class _AzureResponsesStub(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                seen_paths.append(self.path)
                _ = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                body = b'{"id":"resp_1","status":"completed"}'
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream = ThreadingHTTPServer(('127.0.0.1', 0), _AzureResponsesStub)
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)

        azure_url = f'http://127.0.0.1:{upstream.server_address[1]}/openai/v1?api-version=2025-03-01-preview'
        with observe_provider(azure_url) as (observer, proxy_url):
            parsed = urlsplit(proxy_url)
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
            try:
                conn.request(
                    'POST',
                    '/responses',
                    json.dumps({'model': 'gpt-5', 'tools': []}).encode('utf-8'),
                    {'Content-Type': 'application/json'},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                resp.read()
            finally:
                conn.close()
        self.assertEqual(seen_paths, ['/openai/v1/responses?api-version=2025-03-01-preview'])
        self.assertEqual(observer.http_statuses, [200])


class LoopbackProtocolGatewayTest(unittest.TestCase):
    def tearDown(self):
        shutdown_all_protocol_gateways()

    def test_assembler_interleaved_text_tool_text_and_pre_name_args_buffering(self):
        asm = ResponsesSSEAssembler(model='demo-model')
        raw = bytearray()
        raw.extend(asm.emit_reasoning_delta('Think 1'))
        raw.extend(asm.emit_text_delta('Hello '))
        # Tool call arrives with pre-name argument chunk first, then deferred call_id + name!
        raw.extend(asm.emit_tool_delta(0, args_delta='{"path":'))
        raw.extend(asm.emit_tool_delta(0, call_id='call_real_99', name='plumb_session_read', args_delta='"a.txt"}'))
        # Second assistant text block after tool call MUST NOT duplicate 'Hello '!
        raw.extend(asm.emit_reasoning_delta('Think 2'))
        raw.extend(asm.emit_text_delta('World'))
        raw.extend(asm.finish())

        frames = [
            json.loads(line[5:].strip())
            for line in raw.decode('utf-8').splitlines()
            if line.startswith('data:')
        ]
        completed = frames[-1]['response']
        self.assertEqual(completed['status'], 'completed')
        outputs = completed['output']
        self.assertEqual([item['type'] for item in outputs], ['reasoning', 'message', 'function_call', 'reasoning', 'message'])
        self.assertEqual(outputs[0]['summary'][0]['text'], 'Think 1')
        self.assertEqual(outputs[1]['content'][0]['text'], 'Hello ')
        self.assertEqual(outputs[2]['call_id'], 'call_real_99')
        self.assertEqual(outputs[2]['name'], 'plumb_session_read')
        self.assertEqual(outputs[2]['arguments'], '{"path":"a.txt"}')
        self.assertEqual(outputs[3]['summary'][0]['text'], 'Think 2')
        self.assertEqual(outputs[4]['content'][0]['text'], 'World')

        arg_deltas = [f['delta'] for f in frames if f['type'] == 'response.function_call_arguments.delta']
        self.assertEqual(''.join(arg_deltas), '{"path":"a.txt"}')

    def test_chat_completions_sse_gateway_translates_reasoning_tools_schema_and_usage(self):
        captured_requests: list[tuple[str, dict, dict]] = []

        class _FakeChatUpstream(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                req = json.loads(raw)
                captured_requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, req))
                if (req.get('response_format') or {}).get('type') == 'json_schema':
                    err = json.dumps({'error': {'message': 'response_format json_schema is not supported'}}).encode()
                    self.send_response(400)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                chunks = [
                    {'choices': [{'delta': {'reasoning_content': 'Checking route auth... '}}]},
                    {'choices': [{'delta': {'content': '{"probe":'}}]},
                    {'choices': [{'delta': {'content': '"complete"}'}}]},
                    {
                        'choices': [{
                            'delta': {
                                'tool_calls': [{
                                    'index': 0,
                                    'id': 'call_abc',
                                    'type': 'function',
                                    'function': {'name': 'plumb_session_read', 'arguments': '{"path":'},
                                }],
                            },
                        }],
                    },
                    {
                        'choices': [{
                            'delta': {
                                'tool_calls': [{
                                    'index': 0,
                                    'function': {'arguments': '"probe.txt"}'},
                                }],
                            },
                            'finish_reason': 'tool_calls',
                        }],
                    },
                    {
                        'choices': [],
                        'usage': {
                            'prompt_tokens': 42,
                            'completion_tokens': 17,
                            'prompt_cache_hit_tokens': 10,
                            'completion_tokens_details': {'reasoning_tokens': 5},
                        },
                    },
                ]
                for c in chunks:
                    self.wfile.write(f'data: {json.dumps(c)}\n\n'.encode('utf-8'))
                    self.wfile.flush()
                self.wfile.write(b'data: [DONE]\n\n')
                self.wfile.flush()

        upstream = ThreadingHTTPServer(('127.0.0.1', 0), _FakeChatUpstream)
        t = threading.Thread(target=upstream.serve_forever, daemon=True)
        t.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)

        upstream_url = f'http://127.0.0.1:{upstream.server_address[1]}/v1?api-version=2025-01-01'
        gw = ProtocolGatewayServer(
            protocol='chat_completions',
            upstream_url=upstream_url,
            api_key='sk-test-secret-chat',
        )
        gw_url = gw.start()
        self.addCleanup(gw.close)

        status, events, _raw = _post_responses_sse(gw_url, {
            'model': 'custom-chat-v3',
            'instructions': 'Audit carefully.',
            'input': [
                {'role': 'user', 'content': [{'type': 'input_text', 'text': 'Start probe'}]},
                {'type': 'function_call', 'call_id': 'call_prev', 'name': 'plumb_session_read', 'arguments': '{"path":"a"}'},
                {'type': 'function_call_output', 'call_id': 'call_prev', 'output': 'file-body'},
            ],
            'tools': [{
                'type': 'function',
                'name': 'plumb_session_read',
                'description': 'Read file',
                'parameters': {'type': 'object', 'properties': {'path': {'type': 'string'}}},
            }],
            'text': {
                'format': {
                    'type': 'json_schema',
                    'name': 'probe_out',
                    'strict': True,
                    'schema': {'type': 'object', 'properties': {'probe': {'type': 'string'}}},
                },
            },
        }, chunked=True)
        self.assertEqual(status, 200)
        self.assertEqual(len(captured_requests), 2)
        self.assertEqual(captured_requests[-1][0], '/v1/chat/completions?api-version=2025-01-01')
        # Because tools are active, fallback MUST NOT attach json_object!
        self.assertNotIn('response_format', captured_requests[-1][2])

        types = [ev['type'] for ev in events]
        self.assertIn('response.created', types)
        self.assertEqual(types[-1], 'response.completed')
        final_resp = events[-1]['response']
        self.assertEqual(final_resp['usage']['input_tokens'], 42)
        self.assertEqual(final_resp['usage']['output_tokens'], 17)
        self.assertEqual(final_resp['output'][1]['content'][0]['text'], '{"probe":"complete"}')
        self.assertEqual(final_resp['output'][2]['arguments'], '{"path":"probe.txt"}')

    def test_midstream_sse_error_incomplete_length_nonstream_json_and_keyless_ollama(self):
        seen_headers: list[dict] = []

        class _MultiModeUpstream(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))))
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                mode = req.get('model')
                if mode == 'stream-err':
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/event-stream')
                    self.end_headers()
                    self.wfile.write(b'data: {"choices":[{"delta":{"content":"partial"}}]}\n\n')
                    self.wfile.write(b'data: {"error":{"code":"context_overflow","message":"Stream aborted mid-generation"}}\n\n')
                    self.wfile.flush()
                    return
                if mode == 'length-stop':
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/event-stream')
                    self.end_headers()
                    self.wfile.write(b'data: {"choices":[{"delta":{"content":"truncated"},"finish_reason":"length"}]}\n\n')
                    self.wfile.write(b'data: [DONE]\n\n')
                    self.wfile.flush()
                    return
                # Non-SSE application/json response despite stream=True
                body = json.dumps({
                    'choices': [{'message': {'role': 'assistant', 'content': '{"ok":true}'}, 'finish_reason': 'stop'}],
                    'usage': {'prompt_tokens': 11, 'completion_tokens': 4},
                }).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream = ThreadingHTTPServer(('127.0.0.1', 0), _MultiModeUpstream)
        t = threading.Thread(target=upstream.serve_forever, daemon=True)
        t.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)

        # Keyless gateway using LOOPBACK_PLACEHOLDER_TOKEN MUST omit Authorization header upstream!
        gw = ProtocolGatewayServer(
            protocol='chat_completions',
            upstream_url=f'http://127.0.0.1:{upstream.server_address[1]}/v1',
            api_key=LOOPBACK_PLACEHOLDER_TOKEN,
        )
        gw_url = gw.start()
        self.addCleanup(gw.close)

        # 1) Mid-stream error emits response.failed cleanly (NEVER raw HTTP/1.1 502 inside 200 SSE stream)
        st1, ev1, raw1 = _post_responses_sse(gw_url, {'model': 'stream-err', 'input': 'go'})
        self.assertEqual(st1, 200)
        self.assertNotIn('HTTP/1.1 502', raw1)
        self.assertEqual(ev1[-1]['type'], 'response.failed')
        self.assertEqual(ev1[-1]['response']['status'], 'failed')
        self.assertEqual(ev1[-1]['response']['error']['code'], 'context_overflow')
        self.assertNotIn('authorization', seen_headers[-1])

        # 2) finish_reason == 'length' emits response.incomplete('max_output_tokens')
        st2, ev2, _ = _post_responses_sse(gw_url, {'model': 'length-stop', 'input': 'go'})
        self.assertEqual(st2, 200)
        self.assertEqual(ev2[-1]['type'], 'response.incomplete')
        self.assertEqual(ev2[-1]['response']['incomplete_details'], {'reason': 'max_output_tokens'})

        # 3) Non-SSE application/json upstream response is seamlessly converted into Responses SSE
        st3, ev3, _ = _post_responses_sse(gw_url, {'model': 'non-sse-json', 'input': 'go'})
        self.assertEqual(st3, 200)
        self.assertEqual(ev3[-1]['type'], 'response.completed')
        self.assertEqual(ev3[-1]['response']['output'][0]['content'][0]['text'], '{"ok":true}')

    def test_anthropic_messages_tool_id_sanitization_prefilled_input_max_tokens_and_errors(self):
        seen_headers: list[dict] = []
        seen_bodies: list[dict] = []

        class _FakeAnthropicUpstream(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                req = json.loads(raw)
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                seen_bodies.append(req)
                if req.get('model') == 'trigger-429':
                    err = json.dumps({'error': {'type': 'rate_limit_error', 'message': 'Quota exceeded, retry-after: 120s'}}).encode()
                    self.send_response(429)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                stop_reason = 'max_tokens' if req.get('model') == 'hit-max-tokens' else 'end_turn'
                anth_events = [
                    {'type': 'message_start', 'message': {'usage': {'input_tokens': 30, 'cache_read_input_tokens': 5, 'output_tokens': 1}}},
                    {'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'thinking', 'thinking': ''}},
                    {'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'thinking_delta', 'thinking': 'Analyzing sink'}},
                    {'type': 'content_block_stop', 'index': 0},
                    # Pre-filled input dict on content_block_start with NO input_json_delta following!
                    {'type': 'content_block_start', 'index': 1, 'content_block': {
                        'type': 'tool_use', 'id': 'toolu_prefilled', 'name': 'plumb_lab_run', 'input': {'command': 'id'},
                    }},
                    {'type': 'content_block_stop', 'index': 1},
                    {'type': 'message_delta', 'delta': {'stop_reason': stop_reason}, 'usage': {'output_tokens': 22}},
                    {'type': 'message_stop'},
                ]
                for ev in anth_events:
                    self.wfile.write(f"event: {ev['type']}\ndata: {json.dumps(ev)}\n\n".encode('utf-8'))
                    self.wfile.flush()

        upstream = ThreadingHTTPServer(('127.0.0.1', 0), _FakeAnthropicUpstream)
        t = threading.Thread(target=upstream.serve_forever, daemon=True)
        t.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)

        gw = ProtocolGatewayServer(
            protocol='anthropic_messages',
            upstream_url=f'http://127.0.0.1:{upstream.server_address[1]}/v1',
            api_key='sk-ant-test-key',
        )
        gw_url = gw.start()
        self.addCleanup(gw.close)

        weird_call_id = 'call:0/invalid.chars#exceeding-pattern!'
        status, events, _ = _post_responses_sse(gw_url, {
            'model': 'claude-sonnet-4-5',
            'instructions': 'System rules',
            'input': [
                {'role': 'user', 'content': 'Run id'},
                {'type': 'function_call', 'call_id': weird_call_id, 'name': 'plumb_lab_run', 'arguments': '{"command":"whoami"}'},
                {'type': 'function_call_output', 'call_id': weird_call_id, 'output': 'root'},
                {'role': 'developer', 'content': 'Mid-turn sandbox reminder'},
            ],
            'tools': [{'type': 'function', 'name': 'plumb_lab_run', 'parameters': {'type': 'object'}}],
        })
        self.assertEqual(status, 200)
        self.assertEqual(seen_headers[0].get('x-api-key'), 'sk-ant-test-key')
        sent_anth = seen_bodies[0]
        self.assertEqual(sent_anth['max_tokens'], 16384)
        # Sanitized tool_use.id and tool_use_id match ^[a-zA-Z0-9_-]{1,64}$ and equal each other!
        tu_id = sent_anth['messages'][1]['content'][0]['id']
        tr_id = sent_anth['messages'][2]['content'][0]['tool_use_id']
        self.assertEqual(tu_id, tr_id)
        self.assertRegex(tu_id, r'^[a-zA-Z0-9_-]{1,64}$')
        # Mid-turn developer item mapped to user block with [System Instruction] prefix
        self.assertIn('[System Instruction]\nMid-turn sandbox reminder', sent_anth['messages'][2]['content'][1]['text'])

        completed = events[-1]['response']
        self.assertEqual(completed['status'], 'completed')
        self.assertEqual(json.loads(completed['output'][-1]['arguments']), {'command': 'id'})

        # stop_reason == 'max_tokens' maps to response.incomplete('max_output_tokens')
        st_inc, ev_inc, _ = _post_responses_sse(gw_url, {'model': 'hit-max-tokens', 'input': 'hi', 'max_output_tokens': 4096})
        self.assertEqual(st_inc, 200)
        self.assertEqual(seen_bodies[-1]['max_tokens'], 4096)
        self.assertEqual(ev_inc[-1]['type'], 'response.incomplete')
        self.assertEqual(ev_inc[-1]['response']['incomplete_details'], {'reason': 'max_output_tokens'})

        # HTTP 429 error status is preserved verbatim
        err_status, _, err_raw = _post_responses_sse(gw_url, {'model': 'trigger-429', 'input': 'hi'})
        self.assertEqual(err_status, 429)
        self.assertIn('Quota exceeded', err_raw)

    def test_translation_rules_tools_omit_json_object_midturn_developer_and_schema_dedup(self):
        schema = {'type': 'object', 'required': ['probe'], 'properties': {'probe': {'type': 'string'}}}
        schema_str = json.dumps(schema, ensure_ascii=False)

        # 1) Tools active on DeepSeek / prompt_only: NO json_object and NO "Respond ONLY with a single valid JSON object"
        chat_with_tools = translate_responses_to_chat_completions(
            {
                'model': 'deepseek-chat',
                'instructions': 'Base system',
                'input': [
                    {'role': 'developer', 'content': 'Leading dev rule'},
                    {'role': 'user', 'content': 'Inspect target'},
                    {'role': 'developer', 'content': 'Mid-turn dev update'},
                ],
                'tools': [{'type': 'function', 'name': 'plumb_session_read', 'parameters': {'type': 'object'}}],
                'text': {'format': {'type': 'json_schema', 'schema': schema}},
            },
            upstream_host='api.deepseek.com',
            output_schema_mode='prompt_only',
        )
        self.assertNotIn('response_format', chat_with_tools)
        roles = [m['role'] for m in chat_with_tools['messages']]
        self.assertEqual(roles, ['system', 'user', 'user'])
        self.assertNotIn('Respond ONLY with a single valid JSON object', chat_with_tools['messages'][0]['content'])
        self.assertIn('Leading dev rule', chat_with_tools['messages'][0]['content'])
        self.assertEqual(chat_with_tools['messages'][2]['content'], '[System Instruction]\nMid-turn dev update')

        # 2) Without tools: attaches json_object once, and deduplicates schema if already present in instructions!
        chat_dedup = translate_responses_to_chat_completions(
            {
                'model': 'deepseek-chat',
                'instructions': f'Follow schema: {schema_str}',
                'input': 'Return result',
                'text': {'format': {'type': 'json_schema', 'schema': schema}},
            },
            upstream_host='api.deepseek.com',
        )
        self.assertEqual(chat_dedup['response_format'], {'type': 'json_object'})
        self.assertEqual(chat_dedup['messages'][0]['content'].count(schema_str), 1)

        # 3) infer_default_protocol & bounded _ACTIVE_GATEWAYS eviction
        self.assertEqual(infer_default_protocol('https://api.anthropic.com/v1'), 'anthropic_messages')
        self.assertEqual(infer_default_protocol('https://api.deepseek.com/v1'), 'chat_completions')
        self.assertEqual(infer_default_protocol('http://host.docker.internal:11434/v1'), 'chat_completions')
        self.assertEqual(infer_default_protocol('http://10.0.0.5:8000/v1'), 'chat_completions')
        self.assertEqual(infer_default_protocol('https://api.openai.com/v1'), 'responses')

        for idx in range(20):
            ensure_protocol_gateway(
                protocol='chat_completions',
                upstream_url=f'http://127.0.0.1:{20000 + idx}/v1',
                api_key='',
            )
        from plumb.executor import protocol_gateway as pg_mod
        self.assertLessEqual(len(pg_mod._ACTIVE_GATEWAYS), 16)

    def test_runtime_config_keyless_ollama_workflow_profile_and_bootstrap_docker(self):
        with tempfile.TemporaryDirectory() as ws:
            ws_path = Path(ws)
            fake_codex = ws_path / 'fake-codex'
            fake_codex.write_bytes(b'\x7fELF-fake-codex-binary')
            fake_codex.chmod(0o755)
            (ws_path / 'plumb.json').write_text(json.dumps({
                'models': {
                    'default': 'ollama',
                    'executable': str(fake_codex),
                    'providers': {
                        'ollama': {
                            'protocol': 'chat_completions',
                            'base_url': 'http://host.docker.internal:11434/v1',
                            'model': 'qwen2.5-coder:32b',
                        },
                    },
                },
                'compute': {
                    'default': 'local_box',
                    'nodes': {
                        'local_box': {
                            'transport': 'docker',
                            'container': 'plumb-local-lab',
                            'remote_root': '/opt/plumb-lab',
                            'dedicated': True,
                            'authorized': True,
                            'allow_setup': True,
                        },
                    },
                },
                'research': {
                    'workflow_profile': 'whitebox_source_audit',
                },
            }), encoding='utf-8')
            env: dict[str, str] = {}
            cfg = load_runtime_config(ws_path, environ=env)
            self.assertEqual(cfg.research['workflow_profile'], 'whitebox_source_audit')
            self.assertEqual(cfg.terminal_settings().workflow_profile, 'whitebox_source_audit')
            apply_model_config(cfg, environ=env)
            self.assertEqual(env['PLUMB_MODEL_API_KEY'], LOOPBACK_PLACEHOLDER_TOKEN)
            self.assertEqual(env['PLUMB_WORKFLOW_PROFILE'], 'whitebox_source_audit')
            provider = CodexProvider.from_env(env)
            self.assertIsNotNone(provider)
            self.assertTrue(provider.allows_keyless())
            provider.validate_for_run('qwen2.5-coder:32b', environ={})

            with mock.patch.dict(os.environ, env, clear=False):
                status = plan_status([{
                    'workspace': ws_path,
                    'executable': str(fake_codex),
                    'model': 'qwen2.5-coder:32b',
                    'provider': provider,
                    'profile': 'format_repair',
                    'dynamic_tools': (),
                    'transport': 'app-server',
                    'workflow': 'adaptive',
                    'documentation_search': False,
                    'network_access': True,
                }])
            self.assertTrue(status['runtime_ready'], status)

        # Verify docker/bootstrap_config.py supports PLUMB_LAB_TRANSPORT=docker and local-only keyless Ollama
        repo_root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location('bootstrap_config', repo_root / 'docker' / 'bootstrap_config.py')
        assert spec and spec.loader
        boot_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(boot_mod)

        with tempfile.TemporaryDirectory() as btmp:
            bws = Path(btmp) / 'docker-ws'
            bhome = Path(btmp) / 'home'
            bhome.mkdir()
            with mock.patch.dict(os.environ, {
                'HOME': str(bhome),
                'PLUMB_WORKSPACE': str(bws),
                'PLUMB_MODEL_BASE_URL': 'http://host.docker.internal:11434/v1',
                'PLUMB_MODEL_NAME': 'qwen2.5-coder:14b',
                'PLUMB_MODEL_API_KEY': '',
                'PLUMB_LAB_TRANSPORT': 'docker',
                'PLUMB_LAB_PASSWORD': '',
                'PLUMB_LAB_AUTO_KEYSCAN': '0',
                'PLUMB_WORKFLOW_PROFILE': 'live_target_fast_verify',
            }, clear=False):
                self.assertEqual(boot_mod.main(template_path=repo_root / 'plumb.example.json'), 0)
                boot_env: dict[str, str] = {}
                boot_cfg = load_runtime_config(bws, environ=boot_env)
                apply_model_config(boot_cfg, environ=boot_env)
                boot_node = boot_cfg.compute_node()
                self.assertEqual(boot_node.transport, 'docker')
                self.assertEqual(boot_node.container, 'plumb-local-lab')
                self.assertEqual(boot_cfg.research['workflow_profile'], 'live_target_fast_verify')

            # Also verify local-only quickstart (no lab_transport, empty PLUMB_LAB_PASSWORD) keeps compute.default=None
            bws_local = Path(btmp) / 'local-only-ws'
            with mock.patch.dict(os.environ, {
                'HOME': str(bhome),
                'PLUMB_WORKSPACE': str(bws_local),
                'PLUMB_MODEL_BASE_URL': 'http://127.0.0.1:11434/v1',
                'PLUMB_MODEL_NAME': 'qwen2.5-coder:14b',
                'PLUMB_MODEL_API_KEY': '',
                'PLUMB_LAB_TRANSPORT': '',
                'PLUMB_LAB_HOST': '',
                'PLUMB_LAB_PASSWORD': '',
                'PLUMB_LAB_AUTO_KEYSCAN': '0',
            }, clear=False):
                self.assertEqual(boot_mod.main(template_path=repo_root / 'plumb.example.json'), 0)
                local_cfg = load_runtime_config(bws_local, environ={})
                self.assertIsNone(local_cfg.compute_node())

            # Also verify CI smoke test pattern (PLUMB_LAB_HOST=192.0.2.10 + PLUMB_LAB_PASSWORD=smoke-only)
            bws_ci = Path(btmp) / 'ci-smoke-ws'
            with mock.patch.dict(os.environ, {
                'HOME': str(bhome),
                'PLUMB_WORKSPACE': str(bws_ci),
                'PLUMB_MODEL_BASE_URL': 'https://api.deepseek.com',
                'PLUMB_MODEL_NAME': 'deepseek-chat',
                'PLUMB_MODEL_API_KEY': 'smoke-dummy-key',
                'PLUMB_LAB_TRANSPORT': '',
                'PLUMB_LAB_HOST': '192.0.2.10',
                'PLUMB_LAB_PASSWORD': 'smoke-only',
                'PLUMB_LAB_AUTO_KEYSCAN': '0',
            }, clear=False):
                self.assertEqual(boot_mod.main(template_path=repo_root / 'plumb.example.json'), 0)
                c = json.loads((bws_ci / 'plumb.json').read_text('utf-8'))
                self.assertEqual(c['models']['default'], 'custom')
                self.assertEqual(c['models']['providers']['custom']['base_url'], 'https://api.deepseek.com')
                self.assertEqual(c['compute']['default'], 'lab')
                self.assertEqual(c['compute']['nodes']['lab']['host'], '192.0.2.10')
                self.assertIs(c['compute']['nodes']['lab']['authorized'], True)


class DockerLabAndHygieneRedlineTest(unittest.TestCase):
    def test_docker_lab_transport_fast_exit_user_flag_utf8_paging_receipts_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vol = root / 'lab-vol'
            vol.mkdir()
            arg_log = root / 'docker-argv.jsonl'
            fake_docker = root / 'fake-docker'
            fake_docker.write_text(
                f'#!{sys.executable}\n'
                'import json, subprocess, sys\n'
                'argv = sys.argv[1:]\n'
                f'with open({str(arg_log)!r}, "a", encoding="utf-8") as fh:\n'
                '    fh.write(json.dumps(argv) + "\\n")\n'
                'assert argv[:2] == ["exec", "-i"], argv\n'
                'idx = 2\n'
                'if argv[idx] == "-u":\n'
                '    idx += 2\n'
                '# argv[idx] is container name; argv[idx + 1:] is command inside container\n'
                'sys.exit(subprocess.call(argv[idx + 1:]))\n',
                encoding='utf-8',
            )
            fake_docker.chmod(0o755)

            from plumb.runtime_config import NodeConfig
            node_mapped = NodeConfig(
                node_id='local_docker',
                host='plumb-local-lab',
                user='sandboxer',
                python=sys.executable,
                remote_root=str(vol),
                transport='docker',
                container='plumb-local-lab',
                host_volume_root=str(vol),
                dedicated=True,
                authorized=True,
                allow_setup=True,
            )
            node_unmapped = NodeConfig(
                node_id='local_docker_exec',
                host='plumb-local-lab',
                user='sandboxer',
                python=sys.executable,
                remote_root=str(vol),
                transport='docker',
                container='plumb-local-lab',
                host_volume_root=None,
                dedicated=True,
                authorized=True,
                allow_setup=True,
            )

            with DockerLabTransport(node_mapped, docker_executable=str(fake_docker)) as transport:
                # 1) Fast-exit commands never race select() timeout and pass `-u sandboxer`
                for i in range(5):
                    receipt_file = str(vol / 'receipts' / f'op-docker-{i}.json')
                    res = transport.run(
                        f'printf "fast-{i}"',
                        str(vol),
                        receipt_path=receipt_file,
                        runtime={'task_id': 't1', 'session_id': 'sess-1', 'operation_id': f'op-docker-{i}', 'workspace': str(vol)},
                    )
                    self.assertEqual(res['status'], 'succeeded', res)
                    self.assertEqual(res['stdout'], f'fast-{i}')
                    self.assertIs(res['cleanup_confirmed'], True)
                    self.assertEqual(res['runner_protocol'], RUNNER_PROTOCOL)

                logged_calls = [json.loads(line) for line in arg_log.read_text(encoding='utf-8').splitlines()]
                self.assertTrue(all(call[:4] == ['exec', '-i', '-u', 'sandboxer'] for call in logged_calls))

                # 2) Multi-byte UTF-8 boundary slicing in read() (both mapped and unmapped container exec)
                utf8_file = vol / 'multibyte.txt'
                full_text = '你好世界🚀测试'
                utf8_file.write_text(full_text, encoding='utf-8')

                for active_transport in (transport, DockerLabTransport(node_unmapped, docker_executable=str(fake_docker))):
                    reconstructed = []
                    offset = 0
                    while offset is not None:
                        page = active_transport.read(str(utf8_file), offset=offset, limit=5)['document']
                        self.assertNotIn('\ufffd', page['text'])
                        reconstructed.append(page['text'])
                        offset = page['next_offset']
                    self.assertEqual(''.join(reconstructed), full_text)

                # 3) Missing / non-regular / oversized read_receipt() cleanly returns None (never crashes)
                self.assertIsNone(transport.read_receipt(str(vol / 'missing-receipt.json')))
                unmapped_transport = DockerLabTransport(node_unmapped, docker_executable=str(fake_docker))
                self.assertIsNone(unmapped_transport.read_receipt(str(vol / 'missing-receipt.json')))
                dir_receipt = vol / 'dir-as-receipt.json'
                dir_receipt.mkdir()
                self.assertIsNone(transport.read_receipt(str(dir_receipt)))
                self.assertIsNone(unmapped_transport.read_receipt(str(dir_receipt)))

                # 4) upload() skips symlinks inside directory trees
                src_dir = root / 'upload-src'
                src_dir.mkdir()
                (src_dir / 'real.txt').write_text('safe-content', encoding='utf-8')
                outside = root / 'secret.txt'
                outside.write_text('top-secret', encoding='utf-8')
                (src_dir / 'escape-link.txt').symlink_to(outside)
                dest_dir = vol / 'uploaded'
                up_res = transport.upload(src_dir, str(dest_dir))
                self.assertEqual(up_res['status'], 'succeeded')
                self.assertEqual([f['path'] for f in up_res['files']], [f'{dest_dir}/real.txt'])
                self.assertFalse((dest_dir / 'escape-link.txt').exists())

                # 5) O_NOFOLLOW symlink boundary protection on read()
                sneaky = vol / 'sneaky-link.txt'
                sneaky.symlink_to(outside)
                with self.assertRaises((OSError, ValueError)):
                    transport.read(str(sneaky))
                insp = transport.inspect(str(sneaky))
                self.assertEqual(insp['status'], 'succeeded')

    def test_verified_tools_for_node_rejects_directories_and_isolates_probe_errors(self):
        host = HostTools.__new__(HostTools)
        host.config = SimpleNamespace(
            compute={
                'nodes': {
                    'lab': {
                        'preparation_tools': {
                            'a_missing': {'path': '/opt/missing'},
                            'b_directory': {'path': '/opt/dir_tool'},
                            'c_errored': {'path': '/opt/perm_denied'},
                            'd_regular': {'path': '/opt/valid_bin'},
                        },
                    },
                },
            },
            workspace=None,
            compute_node=lambda _nid: SimpleNamespace(node_id='lab'),
        )

        @contextmanager
        def _fake_open_transport(_node):
            class _T:
                def inspect(self, path):
                    if path == '/opt/missing':
                        raise FileNotFoundError(path)
                    if path == '/opt/dir_tool':
                        return {'status': 'succeeded', 'inspection': {'mode': stat.S_IFDIR | 0o755}}
                    if path == '/opt/perm_denied':
                        raise PermissionError('EACCES')
                    return {'status': 'succeeded', 'inspection': {'mode': stat.S_IFREG | 0o755}}
            yield _T()

        host.lab = SimpleNamespace(_open_transport=_fake_open_transport)
        self.assertEqual(host._verified_tools_for_node('task-1', 'lab'), ['d_regular'])

    def test_install_script_hygiene_and_quota_ms_and_prose_isolation(self):
        repo_root = Path(__file__).resolve().parents[2]
        script = repo_root / 'scripts' / 'install_preparation_tools.sh'
        script_text = script.read_text(encoding='utf-8')
        ip_pattern = re.compile(
            r'\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b'
        )
        self.assertIsNone(ip_pattern.search(script_text))
        self.assertNotIn('StrictHostKeyChecking=no', script_text)

        now_ts = datetime(2026, 12, 23, 10, 0, 0, tzinfo=timezone.utc).timestamp()
        # "150ms" MUST parse as 0.15s, NEVER 150m = 9000s!
        ms_ts = parse_quota_reset_timestamp('Rate limit exceeded, try again in 150ms', now_ts)
        self.assertAlmostEqual(ms_ts, now_ts + 0.15, places=4)
        self.assertAlmostEqual(parse_quota_reset_timestamp('Retry-After: 250ms', now_ts), now_ts + 0.25, places=4)
        self.assertEqual(parse_quota_reset_timestamp('Quota exceeded, try again in 2h 15m', now_ts), now_ts + 8100.0)
        self.assertEqual(parse_quota_reset_timestamp('Quota exceeded, try again in 2m30s', now_ts), now_ts + 150.0)

        # Tool errors (`tool` / `tool_error` / `tool_name`) and model `output_error` / target-app prose NEVER trip quota circuit!
        self.assertFalse(is_quota_exhausted(
            'HTTP 429 Quota exceeded on target /api/v1/export',
            {'tool': 'plumb_lab_run', 'tool_error': 'exit 1'},
        ))
        self.assertFalse(is_quota_exhausted(
            'Target app logs show: user quota exceeded and rate limit active on /login',
        ))
        self.assertFalse(is_quota_exhausted(
            'Expecting value: line 1 column 1: target app returned quota exceeded and daily limit',
        ))
        self.assertFalse(is_quota_exhausted(
            'Model prose mentioning quota exceeded and credit balance in target code',
            {'output_error': 'Invalid JSON output'},
        ))
        # Genuine provider HTTP 429 / explicit quota codes still classify True
        self.assertTrue(is_quota_exhausted('HTTP 429 rate_limit_error: Quota exceeded, retry-after: 60s'))
        self.assertTrue(is_quota_exhausted('Error: insufficient_quota - You exceeded your current quota.'))

        # _quota_blocked checks scheduling_demands AND falls back to active runtime PLUMB_CODEX_PROVIDER / 'default'
        with tempfile.TemporaryDirectory() as db_dir:
            repo = Repository(Path(db_dir) / 'store.db')
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            record_quota_exhaustion(store, 'provider-old', now=now_ts, until=now_ts + 3600, reason='daily limit')
            # Without scheduling_demands: blocked while cooldown active, auto-recovers once cooldown expires
            self.assertTrue(_quota_blocked(store, {'task_id': 'task-nodemand', 'provider_id': 'provider-old'}, now_ts))
            self.assertFalse(_quota_blocked(store, {'task_id': 'task-nodemand', 'provider_id': 'provider-old'}, now_ts + 3601))
            # Switching runtime PLUMB_CODEX_PROVIDER unblocks immediately even without scheduling_demands!
            with mock.patch.dict(os.environ, {'PLUMB_CODEX_PROVIDER': 'provider-healthy'}, clear=False):
                self.assertFalse(_quota_blocked(store, {'task_id': 'task-nodemand', 'provider_id': 'provider-old'}, now_ts))

    def test_r03_default_provider_real_handshake_8s_cap_and_no_failed_whitewash(self):
        from plumb.executor import capability_observation as obs_mod
        from plumb.executor.capability_observation import FAST_HANDSHAKE_SECONDS, ObservationWindow
        from plumb.executor.capability_probe import probe_capabilities
        from plumb.executor.capability_receipts import save_receipt
        from plumb.executor.capability_status import plan_status

        # 1) Default ObservationWindow is 8.0s so simulated 8.1s clock is cancelled!
        t = [100.0]
        with mock.patch.object(obs_mod.time, 'monotonic', lambda: t[0]):
            obs = ObservationWindow()
            self.assertEqual(obs.seconds, FAST_HANDSHAKE_SECONDS)
            self.assertEqual(obs.seconds, 8.0)
            self.assertFalse(obs.is_cancelled())
            t[0] = 108.1
            self.assertTrue(obs.is_cancelled())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 2) Fake shell text binary MUST FAIL probe_capabilities(provider=None) (no zero-handshake pass!)
            fake_bin = root / 'fake-codex'
            fake_bin.write_text('#!/bin/sh\necho "not-a-codex-server"\nexit 2\n', encoding='utf-8')
            fake_bin.chmod(0o755)
            fake_id = {'path': str(fake_bin), 'size': 32, 'mtime_ns': 1}
            ws_fail = root / 'ws-fail'
            ws_fail.mkdir()
            with mock.patch('plumb.executor.capability_probe.binary_identity', return_value=fake_id), \
                 mock.patch('plumb.executor.tool_profiles.binary_identity', return_value=fake_id):
                failed = probe_capabilities(
                    executable=str(fake_bin),
                    model=None,
                    provider=None,
                    profile='format_repair',
                    transport='exec',
                    workspace=ws_fail,
                    observe_seconds=3.0,
                )
                self.assertNotEqual(failed['status'], 'verified')

                # 3) Save failed handshake receipt -> querying sibling profile MUST NOT whitewash to verified!
                receipt_file = ws_fail / 'executor-capabilities.json'
                save_receipt(receipt_file, failed)
                status_report = plan_status([{
                    'workspace': ws_fail,
                    'executable': str(fake_bin),
                    'transport': 'exec',
                    'model': None,
                    'provider': None,
                    'profile': 'structured',
                    'dynamic_tools': (),
                    'documentation_search': False,
                }])
                sibling = status_report['profiles'][0]
                self.assertNotEqual(sibling['state'], 'verified', sibling)
                self.assertFalse(status_report['runtime_ready'])

            # 4) Real JSON-RPC app-server handshake stub succeeds with observed_runtime_handshake & catalog_complete=None
            good_stub = root / 'stub-codex'
            good_stub.write_text(
                '#!/usr/bin/env python3\n'
                'import json, sys\n'
                'for raw in sys.stdin:\n'
                '    line = raw.strip()\n'
                '    if not line:\n'
                '        continue\n'
                '    msg = json.loads(line)\n'
                '    method = msg.get("method")\n'
                '    rid = msg.get("id")\n'
                '    if method == "initialize":\n'
                '        sys.stdout.write(json.dumps({"id": rid, "result": {"serverInfo": {"name": "stub"}}}) + "\\n")\n'
                '    elif method == "thread/start":\n'
                '        sys.stdout.write(json.dumps({"id": rid, "result": {"thread": {"id": "thr-1"}}}) + "\\n")\n'
                '    elif method == "mcpServerStatus/list":\n'
                '        sys.stdout.write(json.dumps({"id": rid, "result": {"data": []}}) + "\\n")\n'
                '    elif method == "turn/start":\n'
                '        sys.stdout.write(json.dumps({"id": rid, "result": {"turn": {"id": "turn-1"}}}) + "\\n")\n'
                '        sys.stdout.write(json.dumps({"method": "turn/started", "params": {"threadId": "thr-1", "turnId": "turn-1", "turn": {"id": "turn-1"}}}) + "\\n")\n'
                '        sys.stdout.write(json.dumps({"method": "item/completed", "params": {"threadId": "thr-1", "turnId": "turn-1", "item": {"type": "agentMessage", "id": "m1", "phase": "final_answer", "text": "{\\"probe\\":\\"complete\\"}"}}}) + "\\n")\n'
                '        sys.stdout.write(json.dumps({"method": "turn/completed", "params": {"threadId": "thr-1", "turnId": "turn-1", "turn": {"id": "turn-1", "status": "completed", "error": None, "items": []}}}) + "\\n")\n'
                '    elif rid is not None:\n'
                '        sys.stdout.write(json.dumps({"id": rid, "result": {}}) + "\\n")\n'
                '    sys.stdout.flush()\n',
                encoding='utf-8',
            )
            good_stub.chmod(0o755)
            good_id = {'path': str(good_stub), 'size': 64, 'mtime_ns': 2}
            with mock.patch('plumb.executor.capability_probe.binary_identity', return_value=good_id):
                passed = probe_capabilities(
                    executable=str(good_stub),
                    model=None,
                    provider=None,
                    profile='format_repair',
                    transport='app-server',
                    workspace=root / 'ws-ok',
                    observe_seconds=5.0,
                )
            self.assertEqual(passed['status'], 'verified', passed)
            self.assertEqual(passed['probe_source'], 'observed_runtime_handshake')
            self.assertIsNone(passed['catalog_complete'])
            self.assertTrue(passed['process_started'])

    def test_r04_r05_r06_gateway_fail_closed_sse_tool_states_schema_and_adjacency(self):
        import io as _io
        import urllib.error
        import urllib.request
        from plumb.executor.gateway_consumers import consume_anthropic_response, consume_chat_response
        from plumb.executor.gateway_sse_assembler import ResponsesSSEAssembler
        from plumb.executor.gateway_translate import (
            translate_responses_to_anthropic,
            translate_responses_to_chat_completions,
        )

        class _FakeStreamResp:
            def __init__(self, payload: bytes, content_type: str = 'text/event-stream'):
                self._buf = _io.BytesIO(payload)
                self.headers = {'Content-Type': content_type}

            def readline(self, _limit: int = -1):
                return self._buf.readline()

            def read(self, n: int = -1):
                return self._buf.read(n)

        def _events(chunks: list[bytes]) -> list[dict]:
            out = []
            for raw in chunks:
                for line in raw.decode('utf-8').splitlines():
                    if line.startswith('data: '):
                        out.append(json.loads(line[6:]))
            return out

        class _FakeWFile:
            def __init__(self, out_list: list[bytes]):
                self._out = out_list

            def write(self, data: bytes):
                self._out.append(data)

            def flush(self):
                pass

        class _FakeHandler:
            def __init__(self, out_list: list[bytes]):
                self.out = out_list
                self.wfile = _FakeWFile(out_list)

        # R04: 5 truncated/empty/corrupt SSE cases MUST NEVER emit response.completed
        chat_cases = [
            b'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":null}]}\n\n',  # abrupt EOF, no [DONE]
            b'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":null}]}\n\ndata: [DONE]\n\n',  # no finish_reason
            b'data: {corrupt-json\n\n',  # mid-stream bad JSON
        ]
        for raw_sse in chat_cases:
            out_chunks: list[bytes] = []
            asm_c = ResponsesSSEAssembler(model='gpt-x')
            tail = consume_chat_response(
                _FakeStreamResp(raw_sse), 'text/event-stream', asm_c, _FakeHandler(out_chunks), want_json=False,
            )
            if tail:
                out_chunks.append(tail)
            evs = _events(out_chunks)
            ev_types = [e.get('type') for e in evs]
            self.assertIn('response.failed', ev_types, ev_types)
            self.assertNotIn('response.completed', ev_types, ev_types)

        anth_cases = [
            b'event: message_start\ndata: {"type":"message_start","message":{"id":"m1"}}\n\n',  # missing message_stop
            (
                b'event: message_start\ndata: {"type":"message_start","message":{"id":"m1"}}\n\n'
                b'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
                b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
            ),  # open content block + missing stop_reason
        ]
        for raw_sse in anth_cases:
            out_chunks = []
            asm_a = ResponsesSSEAssembler(model='claude-x')
            tail = consume_anthropic_response(
                _FakeStreamResp(raw_sse), 'text/event-stream', asm_a, _FakeHandler(out_chunks), want_json=False,
            )
            if tail:
                out_chunks.append(tail)
            evs = _events(out_chunks)
            ev_types = [e.get('type') for e in evs]
            self.assertIn('response.failed', ev_types, ev_types)
            self.assertNotIn('response.completed', ev_types, ev_types)

        # R05: malformed tool args fail-closed; incomplete marks open tool items incomplete with NO .done;
        #      late call_id never mutates emitted call_id and records alias for next turn restoration!
        asm = ResponsesSSEAssembler(model='gpt-x')
        out_bad_args = [
            asm.ensure_started(),
            asm.emit_tool_delta(0, call_id='call_1', name='plumb_lab_run', args_delta='{"cmd": "id"'),
            asm.finish(),
        ]
        evs_bad = _events(out_bad_args)
        self.assertIn('response.failed', [e.get('type') for e in evs_bad])
        self.assertNotIn('response.completed', [e.get('type') for e in evs_bad])
        self.assertNotIn('response.function_call_arguments.done', [e.get('type') for e in evs_bad])

        asm_inc = ResponsesSSEAssembler(model='gpt-x')
        out_inc = [
            asm_inc.ensure_started(),
            asm_inc.emit_tool_delta(0, call_id='call_inc', name='plumb_lab_run', args_delta='{"cmd":'),
            asm_inc.emit_incomplete('max_output_tokens'),
        ]
        evs_inc = _events(out_inc)
        inc_types = [e.get('type') for e in evs_inc]
        self.assertIn('response.incomplete', inc_types)
        self.assertNotIn('response.function_call_arguments.done', inc_types)
        self.assertNotIn('response.output_item.done', inc_types)
        self.assertEqual(asm_inc.output_items[0]['status'], 'incomplete')

        asm_alias = ResponsesSSEAssembler(model='gpt-x')
        out_alias = [
            asm_alias.ensure_started(),
            asm_alias.emit_tool_delta(0, call_id='', name='plumb_lab_read', args_delta='{"path":'),
            asm_alias.emit_tool_delta(0, call_id='late_upstream_id_9', name='', args_delta='"/etc/hosts"}'),
            asm_alias.finish(),
        ]
        evs_alias = _events(out_alias)
        added_item = next(e['item'] for e in evs_alias if e.get('type') == 'response.output_item.added')
        done_item = next(e['item'] for e in evs_alias if e.get('type') == 'response.output_item.done')
        self.assertEqual(added_item['call_id'], done_item['call_id'])
        self.assertEqual(asm_alias.late_call_id_aliases.get(added_item['call_id']), 'late_upstream_id_9')

        # R06: JSON Schema preserved with tools, Anthropic tool_choice='none'/'required'/allowed_tools,
        #      and interleaved developer message reordered AFTER matching tool outputs!
        schema_req = {
            'model': 'gpt-x',
            'instructions': 'Base system prompt',
            'tools': [{'type': 'function', 'name': 'lookup', 'description': 'd', 'parameters': {'type': 'object'}}],
            'tool_choice': 'none',
            'text': {'format': {'type': 'json_schema', 'schema': {'type': 'object', 'properties': {'ok': {'type': 'boolean'}}}}},
            'input': [
                {'type': 'function_call', 'call_id': added_item['call_id'], 'name': 'lookup', 'arguments': '{}'},
                {'role': 'developer', 'content': 'Stay focused on evidence'},
                {'type': 'function_call_output', 'call_id': added_item['call_id'], 'output': 'found-row'},
            ],
        }
        chat_body = translate_responses_to_chat_completions(
            schema_req,
            force_json_object=True,
            call_id_aliases=asm_alias.late_call_id_aliases,
        )
        # Fallback Chat preserves JSON schema in system prompt even with tools!
        sys_msg = chat_body['messages'][0]['content']
        self.assertIn('"properties"', sys_msg)
        # Strict adjacency: assistant(tool_calls) immediately followed by tool(late_upstream_id_9), THEN developer/user text!
        roles = [m['role'] for m in chat_body['messages']]
        asst_idx = roles.index('assistant')
        self.assertEqual(roles[asst_idx + 1], 'tool')
        self.assertEqual(chat_body['messages'][asst_idx + 1]['tool_call_id'], 'late_upstream_id_9')

        anth_body = translate_responses_to_anthropic(
            schema_req,
            call_id_aliases=asm_alias.late_call_id_aliases,
        )
        self.assertIn('"properties"', anth_body['system'])
        self.assertEqual(anth_body['tool_choice'], {'type': 'none'})
        # Anthropic user message places tool_result block BEFORE deferred developer text!
        user_blocks = [m for m in anth_body['messages'] if m['role'] == 'user'][-1]['content']
        self.assertEqual(user_blocks[0]['type'], 'tool_result')
        self.assertEqual(user_blocks[0]['tool_use_id'], 'late_upstream_id_9')

        # R04 non-stream malformed HTTP 200 HTML -> gateway returns HTTP 502 with structured JSON error
        class _HtmlHandler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                length = int(self.headers.get('Content-Length') or 0)
                if length:
                    self.rfile.read(length)
                body = b'<html><body>Gateway Login</body></html>'
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        up_srv = ThreadingHTTPServer(('127.0.0.1', 0), _HtmlHandler)
        up_port = up_srv.server_address[1]
        threading.Thread(target=up_srv.serve_forever, daemon=True).start()
        self.addCleanup(up_srv.shutdown)
        self.addCleanup(up_srv.server_close)

        gw = ProtocolGatewayServer(
            protocol='chat_completions',
            upstream_url=f'http://127.0.0.1:{up_port}/v1',
            api_key='',
        )
        gw.start()
        self.addCleanup(gw.close)
        req = urllib.request.Request(
            f'{gw.base_url}/responses',
            data=json.dumps({'model': 'local-model', 'input': 'hi', 'stream': False}).encode('utf-8'),
            headers={'Content-Type': 'application/json'},
            method='POST',
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 502)
        err_payload = json.loads(ctx.exception.read().decode('utf-8'))
        self.assertIn('error', err_payload)

    def test_r17_and_h_dev2_onboard_keyless_end_to_end_zero_auth_and_cloud_switch_fail_closed(self):
        import urllib.request
        from plumb.cli.onboarding_wizard import parse_and_save_onboard_model
        from plumb.executor.provider import CodexProvider
        from plumb.runtime_config import apply_model_config, load_runtime_config
        from plumb.runtime_secrets import RuntimeConfigError

        seen_headers: list[dict[str, str]] = []

        class _OllamaStub(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                length = int(self.headers.get('Content-Length') or 0)
                if length:
                    self.rfile.read(length)
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                sse = (
                    b'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
                    b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
                    b'data: [DONE]\n\n'
                )
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Content-Length', str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)

        srv = ThreadingHTTPServer(('127.0.0.1', 0), _OllamaStub)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            env: dict[str, str] = {}
            spec = parse_and_save_onboard_model(ws, f'http://127.0.0.1:{port}/v1 qwen2.5:7b', environ=env)
            self.assertEqual(spec.auth_mode, 'none')
            cfg = load_runtime_config(ws, environ=env)
            apply_model_config(cfg, environ=env)
            # Host PLUMB_MODEL_API_KEY MUST remain completely clean!
            self.assertNotIn('PLUMB_MODEL_API_KEY', env)

            prov = CodexProvider.from_env(env)
            self.assertEqual(prov.auth_mode, 'none')
            from plumb.executor.protocol_gateway import shutdown_all_protocol_gateways
            self.addCleanup(shutdown_all_protocol_gateways)
            wire_url = prov.wire_base_url(env)
            req = urllib.request.Request(
                f'{wire_url}/responses',
                data=json.dumps({'model': spec.model, 'input': 'hi', 'stream': True}).encode('utf-8'),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = resp.read().decode('utf-8')
            self.assertIn('response.completed', body)
            self.assertEqual(len(seen_headers), 1)
            self.assertNotIn('authorization', seen_headers[0])
            self.assertNotIn('x-api-key', seen_headers[0])

            # H-Dev2: Switching same process env to a cloud endpoint with NO real key MUST fail closed!
            parse_and_save_onboard_model(ws, 'https://api.openai.com/v1 gpt-5.3-codex responses', environ=env)
            cloud_cfg = load_runtime_config(ws, environ=env)
            with self.assertRaises(RuntimeConfigError):
                apply_model_config(cloud_cfg, environ=env)

    def test_dev_review_fixes_observe_seconds_passthrough_and_docker_write_file_symlink_order(self):
        from plumb.adapters.lab_docker import _CONTAINER_FS_SCRIPT
        from plumb.executor import capability_cli

        # 1) Dev-B1: fast handshake defaults to 8.0s when observe_seconds is None,
        #    and honors explicit --observe-seconds 25 without clamping back to 8.0s!
        seen_observe: list[float] = []

        def _fake_probe(**kwargs):
            seen_observe.append(kwargs['observe_seconds'])
            return {
                'status': 'unsupported',
                'probe_source': 'observed_runtime_handshake',
                'cleanup_confirmed': True,
                'process_started': True,
                'reason': 'stub',
            }

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / 'cap.json'
            base_opt = {
                'workspace': Path(tmp),
                'executable': '/usr/bin/true',
                'model': None,
                'provider': None,
                'profile': 'format_repair',
                'transport': 'exec',
                'dynamic_tools': (),
                'documentation_search': False,
            }
            with mock.patch('plumb.executor.capability_probe.probe_capabilities', side_effect=_fake_probe):
                capability_cli._run_plan([{**base_opt, 'observe_seconds': None}], out_file, io.StringIO(), full_matrix=False)
                capability_cli._run_plan([{**base_opt, 'observe_seconds': 25.0}], out_file, io.StringIO(), full_matrix=False)
        self.assertEqual(seen_observe, [8.0, 25.0])

        # 2) Dev-B2: container write_file checks os.path.islink(cur) BEFORE os.mkdir(cur) (no pre-check os.makedirs)
        wf_section = _CONTAINER_FS_SCRIPT.split('elif op == "write_file":', 1)[1].split('elif op == "receive_artifact":', 1)[0]
        self.assertNotIn('os.makedirs', wf_section)
        self.assertLess(wf_section.index('os.path.islink(cur)'), wf_section.index('os.mkdir(cur)'))

    def test_report02_r06_interleaved_developer_tool_pairing_and_same_id_turns(self):
        from plumb.executor.gateway_translate import (
            translate_responses_to_anthropic,
            translate_responses_to_chat_completions,
        )

        call_a = {'type': 'function_call', 'call_id': 'a', 'name': 'fn_a', 'arguments': '{"x":1}'}
        call_b = {'type': 'function_call', 'call_id': 'b', 'name': 'fn_b', 'arguments': '{"y":2}'}
        dev_msg = {'role': 'developer', 'content': 'mid-turn steering note'}
        out_a = {'type': 'function_call_output', 'call_id': 'a', 'output': 'result-a'}
        out_b = {'type': 'function_call_output', 'call_id': 'b', 'output': 'result-b'}
        tools = [{'type': 'function', 'name': 'fn_a', 'parameters': {'type': 'object', 'properties': {}}}]
        schema = {'type': 'object', 'properties': {'ok': {'type': 'boolean'}}, 'required': ['ok']}

        for history in (
            [call_a, call_b, dev_msg, out_a, out_b],
            [call_a, dev_msg, call_b, out_a, out_b],
        ):
            payload = {
                'model': 'qwen2.5:7b',
                'input': history,
                'tools': tools,
                'tool_choice': 'none',
                'text': {'format': {'type': 'json_schema', 'schema': schema, 'strict': True}},
            }
            for mode in ('strict', 'prompt_only'):
                chat_req = translate_responses_to_chat_completions(payload, output_schema_mode=mode)
                self.assertEqual(chat_req['tool_choice'], 'none')
                dumped_chat = json.dumps(chat_req, ensure_ascii=False)
                self.assertNotIn('Tool execution interrupted', dumped_chat)
                self.assertNotIn('Historical Tool Output', dumped_chat)
                tool_msgs = {m['tool_call_id']: m['content'] for m in chat_req['messages'] if m['role'] == 'tool'}
                self.assertEqual(tool_msgs, {'a': 'result-a', 'b': 'result-b'})

            anth_req = translate_responses_to_anthropic(payload)
            self.assertEqual(anth_req['tool_choice'], {'type': 'none'})
            dumped_anth = json.dumps(anth_req, ensure_ascii=False)
            self.assertNotIn('Tool execution interrupted', dumped_anth)
            self.assertNotIn('Historical Tool Output', dumped_anth)
            anth_results = {
                blk['tool_use_id']: blk['content']
                for m in anth_req['messages']
                if m['role'] == 'user'
                for blk in m['content']
                if isinstance(blk, dict) and blk.get('type') == 'tool_result'
            }
            self.assertEqual(anth_results, {'a': 'result-a', 'b': 'result-b'})

        # Empty-string legitimate output "" + repeated call_id="call_0" across turns + missing B output
        multi_payload = {
            'model': 'qwen2.5:7b',
            'input': [
                {'type': 'function_call', 'call_id': 'call_0', 'name': 'fn_a', 'arguments': '{}'},
                {'type': 'function_call_output', 'call_id': 'call_0', 'output': ''},
                {'type': 'function_call', 'call_id': 'call_0', 'name': 'fn_a', 'arguments': '{}'},
                dev_msg,
                {'type': 'function_call', 'call_id': 'unanswered', 'name': 'fn_b', 'arguments': '{}'},
                {'type': 'function_call_output', 'call_id': 'call_0', 'output': 'second-turn'},
            ],
        }
        chat_multi = translate_responses_to_chat_completions(multi_payload)
        tool_contents = [(m['tool_call_id'], m['content']) for m in chat_multi['messages'] if m['role'] == 'tool']
        self.assertEqual(
            tool_contents,
            [
                ('call_0', ''),
                ('call_0', 'second-turn'),
                ('unanswered', '[Tool execution interrupted before output was recorded.]'),
            ],
        )

    def test_report02_r04_r05_context_window_exceeded_error_latch_legacy_function_call_and_thread_retire(self):
        import io as _io
        from plumb.executor.gateway_consumers import consume_anthropic_response, consume_chat_response
        from plumb.executor.gateway_sse_assembler import ResponsesSSEAssembler
        from plumb.kernel import KernelStore, statuses
        from plumb.kernel.agents import AGENTS
        from plumb.kernel.records import Session, Task, WorkOrder
        from plumb.kernel.runtime_failures import record_failure, settle_failed_session
        from plumb.executor.codex import CodexError

        # 1) Anthropic streaming & non-streaming: end_turn -> completed, max_tokens -> incomplete,
        #    model_context_window_exceeded -> incomplete (NEVER completed!)
        cases = [
            ('end_turn', 'completed', None),
            ('max_tokens', 'incomplete', 'max_output_tokens'),
            ('model_context_window_exceeded', 'incomplete', 'model_context_window_exceeded'),
        ]
        for stop_reason, exp_status, exp_inc in cases:
            non_stream_body = json.dumps({
                'id': 'msg_1',
                'type': 'message',
                'role': 'assistant',
                'content': [{'type': 'text', 'text': 'part'}],
                'stop_reason': stop_reason,
                'usage': {'input_tokens': 10, 'output_tokens': 5},
            }).encode('utf-8')
            asm_json = ResponsesSSEAssembler(model='claude-test', want_json=True)
            out_json = json.loads(
                consume_anthropic_response(_io.BytesIO(non_stream_body), 'application/json', asm_json, None, want_json=True)
            )
            self.assertEqual(asm_json.terminal_status, exp_status, stop_reason)
            self.assertEqual(out_json['status'], exp_status, stop_reason)
            if exp_inc:
                self.assertEqual(out_json['incomplete_details']['reason'], exp_inc)

            sse_body = (
                'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":10}}}\n\n'
                'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
                'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"part"}}\n\n'
                'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
                f'event: message_delta\ndata: {{"type":"message_delta","delta":{{"stop_reason":"{stop_reason}"}},"usage":{{"output_tokens":5}}}}\n\n'
                'event: message_stop\ndata: {"type":"message_stop"}\n\n'
            ).encode('utf-8')
            asm_sse = ResponsesSSEAssembler(model='claude-test', want_json=False)
            raw_sse = consume_anthropic_response(_io.BytesIO(sse_body), 'text/event-stream', asm_sse, None, want_json=False).decode('utf-8')
            self.assertEqual(asm_sse.terminal_status, exp_status, stop_reason)
            self.assertIn(f'event: response.{exp_status}', raw_sse)

        # 2) SSE event: error + {"message":"test"} followed by stop + [DONE] -> MUST fail!
        err_then_stop = (
            'event: error\ndata: {"message":"test"}\n\n'
            'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\n'
            'data: [DONE]\n\n'
        ).encode('utf-8')
        asm_err = ResponsesSSEAssembler(model='chat-test', want_json=False)
        out_err = consume_chat_response(_io.BytesIO(err_then_stop), 'text/event-stream', asm_err, None, want_json=False).decode('utf-8')
        self.assertEqual(asm_err.terminal_status, 'failed')
        self.assertIn('event: response.failed', out_err)
        self.assertNotIn('event: response.completed', out_err)

        # 3) Monotonic terminal ratchet: length followed by stop + [DONE] -> MUST stay incomplete!
        len_then_stop = (
            'data: {"choices":[{"delta":{"content":"part"},"finish_reason":"length"}]}\n\n'
            'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            'data: [DONE]\n\n'
        ).encode('utf-8')
        asm_latch = ResponsesSSEAssembler(model='chat-test', want_json=False)
        out_latch = consume_chat_response(_io.BytesIO(len_then_stop), 'text/event-stream', asm_latch, None, want_json=False).decode('utf-8')
        self.assertEqual(asm_latch.terminal_status, 'incomplete')
        self.assertIn('event: response.incomplete', out_latch)
        self.assertNotIn('event: response.completed', out_latch)

        # 4) R05: Legacy delta.function_call + finish_reason="function_call" AND dict arguments {"n":7}
        legacy_fc_sse = (
            'data: {"choices":[{"delta":{"function_call":{"name":"sum","arguments":"{\\"n\\":7}"}},"finish_reason":null}]}\n\n'
            'data: {"choices":[{"delta":{},"finish_reason":"function_call"}]}\n\n'
            'data: [DONE]\n\n'
        ).encode('utf-8')
        asm_fc = ResponsesSSEAssembler(model='chat-test', want_json=True)
        fc_obj = json.loads(consume_chat_response(_io.BytesIO(legacy_fc_sse), 'text/event-stream', asm_fc, None, want_json=True))
        self.assertEqual(fc_obj['status'], 'completed')
        self.assertEqual(len(fc_obj['output']), 1)
        self.assertEqual(fc_obj['output'][0]['name'], 'sum')
        self.assertEqual(json.loads(fc_obj['output'][0]['arguments']), {'n': 7})

        obj_args_sse = (
            'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"sum","arguments":{"n":7}}}]},"finish_reason":"tool_calls"}]}\n\n'
            'data: [DONE]\n\n'
        ).encode('utf-8')
        asm_obj = ResponsesSSEAssembler(model='chat-test', want_json=True)
        obj_res = json.loads(consume_chat_response(_io.BytesIO(obj_args_sse), 'text/event-stream', asm_obj, None, want_json=True))
        self.assertEqual(obj_res['status'], 'completed')
        self.assertEqual(json.loads(obj_res['output'][0]['arguments']), {'n': 7})

        # 5) Context-window exhaustion retires overflowed agent thread_id cleanly
        from plumb.persistence.repository import Repository

        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'retire.db')
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            store.create_task(Task('t-ctx', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING))
            wo = WorkOrder('wo-ctx', 't-ctx', 'extract', (), 'api_extractor')
            store.create_work_order(wo)
            repo.save(AGENTS, 'ag-ctx', {
                'agent_id': 'ag-ctx',
                'task_id': 't-ctx',
                'thread_id': 'thr-full',
                'active_session_id': 'sess-ctx',
                'status': 'running',
            }, 0)
            sess = Session('sess-ctx', 'wo-ctx', 't-ctx', 'expert', status=statuses.SESSION_RUNNING, agent_id='ag-ctx')
            store.create_session(sess)
            stored_sess = store.load_session('sess-ctx')
            err = CodexError(
                'Codex app-server turn incomplete: model_context_window_exceeded',
                cleanup_confirmed=True,
                diagnostics={'error_kind': 'context_window_exceeded'},
            )
            failure = record_failure(store, sess, err, 100.0)
            settle_failed_session(store, stored_sess, err, failure, now=100.0)
            ag_after, _ = repo.load(AGENTS, 'ag-ctx')
            self.assertIsNone(ag_after['thread_id'])
            self.assertEqual(ag_after['prior_threads'][0]['thread_id'], 'thr-full')
            self.assertEqual(ag_after['prior_threads'][0]['reason'], 'context_window_exceeded')

        # 6) Workflow review regression: official codex-rs wording, TurnState incompleteDetails (error=None),
        #    and codex exec _observed_error + structured {"code": "context_length_exceeded"} preserve error_kind!
        from plumb.contracts.executor import SessionRequest
        from plumb.contracts.provider_error import is_context_window_exceeded
        from plumb.executor.app_server_state import TurnState
        from plumb.executor.codex import _observed_error, _session_result

        self.assertTrue(is_context_window_exceeded(
            "Codex ran out of room in the model's context window. Start a new thread or clear earlier history before retrying."
        ))
        self.assertFalse(is_context_window_exceeded(
            'Codex app-server turn incomplete: max_output_tokens',
            {'incomplete_reason': 'max_output_tokens'},
        ))

        ts = TurnState(SessionRequest('t-inc', '.', '', 'prompt', output_format='text'))
        ts.thread_id = 'thr-inc'
        ts.turn_id = 'turn-inc'
        ts.completed = {
            'id': 'turn-inc',
            'status': 'incomplete',
            'error': None,
            'incompleteDetails': {'reason': 'model_context_window_exceeded'},
        }
        with self.assertRaises(CodexError) as ts_cm:
            ts.result('', stopped=None)
        self.assertEqual(ts_cm.exception.diagnostics.get('error_kind'), 'context_window_exceeded')

        for raw_jsonl in (
            json.dumps({
                'type': 'turn.failed',
                'error': {
                    'code': 'context_length_exceeded',
                    'message': "This model's maximum token limit is 128000 tokens.",
                },
            }) + '\n',
            json.dumps({
                'type': 'error',
                'error': {
                    'code': 'model_context_window_exceeded',
                    'message': 'Token budget limit reached.',
                },
            }) + '\n',
        ):
            req_exec = SessionRequest('t-exec', '.', '', 'prompt', output_format='text')
            with self.assertRaises(CodexError) as exec_cm:
                try:
                    _session_result(req_exec, raw_jsonl, stopped=None)
                except CodexError as inner:
                    raise _observed_error(inner, 't-exec', raw_jsonl, {'exit_code': 0, 'stderr': ''}) from inner
            self.assertEqual(exec_cm.exception.diagnostics.get('error_kind'), 'context_window_exceeded')

    def test_report02_r03_default_executor_check_end_to_end_wall_clock_under_8s(self):
        import time as _time
        from plumb.cli.main import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / 'ws'
            ws.mkdir()
            count_file = root / 'starts.log'
            hang_bin = root / 'hang-codex'
            hang_bin.write_text(
                '#!/usr/bin/env python3\n'
                'import pathlib, signal, time\n'
                f'p = pathlib.Path({str(count_file)!r})\n'
                'p.write_text((p.read_text() if p.exists() else "") + "1\\n")\n'
                'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                'time.sleep(12)\n',
                encoding='utf-8',
            )
            hang_bin.chmod(0o755)
            fake_id = {'path': str(hang_bin), 'size': 128, 'mtime_ns': 1}
            out_buf = io.StringIO()
            cap_file = ws / 'executor-capabilities.json'
            with mock.patch.dict(os.environ, {'PLUMB_CAPABILITY_RECEIPT': str(cap_file)}, clear=False), \
                 mock.patch('plumb.executor.capability_probe.binary_identity', return_value=fake_id), \
                 mock.patch('plumb.executor.tool_profiles.binary_identity', return_value=fake_id):
                t0 = _time.monotonic()
                rc = cli_main(
                    [
                        '--workspace', str(ws),
                        'executor', 'check',
                        '--executable', str(hang_bin),
                    ],
                    out=out_buf,
                )
                elapsed = _time.monotonic() - t0
                self.assertEqual(rc, 1)
                self.assertLessEqual(elapsed, 8.0, f'executor check took {elapsed:.3f}s (> 8.0s budget)')
                self.assertEqual(len(count_file.read_text().splitlines()), 1)
                summary = json.loads(out_buf.getvalue().strip().splitlines()[-1])
                self.assertTrue(summary['cleanup_confirmed'], summary)
                self.assertFalse(summary['runtime_ready'], summary)

                status_buf = io.StringIO()
                status_rc = cli_main(
                    [
                        '--workspace', str(ws),
                        'executor', 'status',
                        '--executable', str(hang_bin),
                    ],
                    out=status_buf,
                )
                self.assertEqual(status_rc, 1)

    def test_report03_a1_app_server_guard_line_trace_race_preserves_exit_code_7(self):
        # Exact reproduction of report_03 A1: use sys.settrace inside app_server_guard subprocess
        # (without mocking poll/waitpid) to pause 250ms right after process.poll() returns None,
        # allowing the direct child to exit(7) right before _reap_children_nohang runs!
        guard_path = Path(__file__).resolve().parents[1] / 'src' / 'plumb' / 'executor' / 'app_server_guard.py'
        guard_dir = str(guard_path.parent)
        with tempfile.TemporaryDirectory() as tmp:
            gate_file = Path(tmp) / 'gate.flag'
            child_script = (
                'import pathlib, sys, time\n'
                f'g = pathlib.Path({str(gate_file)!r})\n'
                'deadline = time.monotonic() + 5.0\n'
                'while not g.exists() and time.monotonic() < deadline:\n'
                '    time.sleep(0.005)\n'
                'sys.exit(7)\n'
            )
            driver_script = (
                'import pathlib, runpy, subprocess, sys, time\n'
                f'sys.path.insert(0, {guard_dir!r})\n'
                f'gate = pathlib.Path({str(gate_file)!r})\n'
                'paused_once = [False]\n'
                'orig_poll = subprocess.Popen.poll\n'
                'seen_none = [False]\n'
                'def _trace(frame, event, arg):\n'
                '    if event == "line" and frame.f_code.co_name == "_poll_and_reap" and not paused_once[0]:\n'
                '        proc_obj = frame.f_locals.get("process")\n'
                '        if proc_obj is not None and seen_none[0]:\n'
                '            paused_once[0] = True\n'
                '            gate.write_text("go")\n'
                '            time.sleep(0.25)\n'
                '    return _trace\n'
                'def _observed_poll(self, *a, **kw):\n'
                '    res = orig_poll(self, *a, **kw)\n'
                '    if res is None:\n'
                '        seen_none[0] = True\n'
                '    return res\n'
                'subprocess.Popen.poll = _observed_poll\n'
                'sys.settrace(_trace)\n'
                f'sys.argv = [{str(guard_path)!r}, "-1", sys.executable, "-c", {child_script!r}]\n'
                f'runpy.run_path({str(guard_path)!r}, run_name="__main__")\n'
            )
            proc = subprocess.Popen(
                [sys.executable, '-c', driver_script],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            handshake = (json.dumps({'parent_pid': os.getpid()}) + '\n').encode('utf-8')
            _out, err = proc.communicate(handshake, timeout=10)
            self.assertEqual(proc.returncode, 7, err.decode('utf-8', errors='replace'))

    def test_report03_b2_b3_wizard_and_protocol_gateway_byte_parity_matrix(self):
        import http.client
        import http.server
        import socketserver
        from plumb.cli.onboarding_wizard import EndpointSpec, probe_model_streaming
        from plumb.executor.gateway_consumers import validate_upstream_inference_payload
        from plumb.executor.protocol_gateway import ProtocolGatewayServer

        active: dict[str, object] = {'ctype': 'text/event-stream', 'chunks': [b'']}

        class _UpstreamStub(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get('Content-Length') or 0))
                chunks = list(active['chunks'])  # type: ignore[arg-type]
                total = sum(len(c) for c in chunks)
                self.send_response(200)
                if active['ctype'] is not None:
                    self.send_header('Content-Type', str(active['ctype']))
                self.send_header('Content-Length', str(total))
                self.send_header('Connection', 'close')
                self.end_headers()
                for c in chunks:
                    self.wfile.write(c)
                    self.wfile.flush()

            def log_message(self, *_args):
                return

        class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        srv = _ThreadedServer(('127.0.0.1', 0), _UpstreamStub)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        gw_chat = ProtocolGatewayServer(
            protocol='chat_completions',
            upstream_url=f'http://127.0.0.1:{port}/v1',
            api_key='',
        )
        gw_chat_url = gw_chat.start()
        self.addCleanup(gw_chat.close)

        gw_anth = ProtocolGatewayServer(
            protocol='anthropic_messages',
            upstream_url=f'http://127.0.0.1:{port}/v1',
            api_key='',
        )
        gw_anth_url = gw_anth.start()
        self.addCleanup(gw_anth.close)

        def _call_gateway(gw_url: str, *, stream: bool) -> tuple[int, bytes]:
            from urllib.parse import urlsplit

            hp = urlsplit(gw_url).netloc
            conn = http.client.HTTPConnection(hp, timeout=5)
            try:
                body = json.dumps({'model': 'm-test', 'input': 'hi', 'stream': stream}).encode('utf-8')
                conn.request('POST', '/v1/responses', body=body, headers={'Content-Type': 'application/json'})
                resp = conn.getresponse()
                return resp.status, resp.read()
            finally:
                conn.close()

        valid_chat_sse = (
            b'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            b'data: [DONE]\n\n'
        )
        usage_tail_chat_sse = (
            b'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            b'data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":2}}\n\n'
            b'data: [DONE]\n\n'
        )
        null_choice_mid_sse = (
            b'data: {"choices":[{"delta":{"content":"first"},"finish_reason":null}]}\n\n'
            b'data: {"choices":[null]}\n\n'
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            b'data: [DONE]\n\n'
        )
        bad_utf8_chat_sse = (
            b'data: {"choices":[{"delta":{"content":"hi\xff"},"finish_reason":null}]}\n\n'
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            b'data: [DONE]\n\n'
        )
        # Split 3-byte UTF-8 '你' (\xe4\xbd\xa0) and CRLF across TCP chunks!
        split_utf8_chunks = [
            b'data: {"choices":[{"delta":{"content":"\xe4',
            b'\xbd\xa0"},"finish_reason":null}]}\r',
            b'\n\r\ndata: {"choices":[{"delta":{},"finish_reason":"stop"}]}\r\n\r\ndata: [DONE]\r\n\r\n',
        ]
        anth_null_json = [b'{"content":[null],"stop_reason":"end_turn"}']
        anth_bad_usage_json = [b'{"content":[{"type":"text","text":"hi"}],"stop_reason":"end_turn","usage":{"input_tokens":"bad"}}']
        anth_valid_json = [b'{"content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn"}']
        chat_null_delta_sse = [
            b'data: {"choices":[{"delta":{"content":"first"},"finish_reason":null}]}\n\n'
            b'data: {"choices":[{"index":0,"delta":null,"finish_reason":null}]}\n\n'
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            b'data: [DONE]\n\n'
        ]

        matrix = [
            ('chat_valid_sse', 'chat_completions', gw_chat_url, 'text/event-stream', [valid_chat_sse], True),
            ('chat_text_plain_sse', 'chat_completions', gw_chat_url, 'text/plain', [valid_chat_sse], False),
            ('chat_usage_empty_choices', 'chat_completions', gw_chat_url, 'text/event-stream', [usage_tail_chat_sse], True),
            ('chat_null_choice_mid', 'chat_completions', gw_chat_url, 'text/event-stream', [null_choice_mid_sse], False),
            ('chat_null_delta_mid', 'chat_completions', gw_chat_url, 'text/event-stream', chat_null_delta_sse, False),
            ('chat_bad_utf8_sse', 'chat_completions', gw_chat_url, 'text/event-stream', [bad_utf8_chat_sse], False),
            ('chat_split_utf8_chunks', 'chat_completions', gw_chat_url, 'text/event-stream', split_utf8_chunks, True),
            ('anth_null_content_json', 'anthropic_messages', gw_anth_url, 'application/json', anth_null_json, False),
            ('anth_bad_usage_json', 'anthropic_messages', gw_anth_url, 'application/json', anth_bad_usage_json, False),
            ('anth_valid_content_json', 'anthropic_messages', gw_anth_url, 'application/json', anth_valid_json, True),
        ]

        for label, proto, gw_url, ctype, chunks, expected_ok in matrix:
            active['ctype'] = ctype
            active['chunks'] = chunks
            spec = EndpointSpec(
                base_url=f'http://127.0.0.1:{port}/v1',
                model='m-test',
                protocol=proto,
                auth_mode='none',
                allow_insecure_http=True,
            )
            wiz = probe_model_streaming(spec, timeout_s=4.0, environ={})
            self.assertEqual(bool(wiz.get('verified')), expected_ok, (label, 'wizard', wiz))

            st_json, raw_json = _call_gateway(gw_url, stream=False)
            gw_json_ok = (st_json == 200 and json.loads(raw_json).get('status') == 'completed')
            self.assertEqual(gw_json_ok, expected_ok, (label, 'gw_json', st_json, raw_json))

            st_sse, raw_sse = _call_gateway(gw_url, stream=True)
            self.assertEqual(st_sse, 200)
            sse_txt = raw_sse.decode('utf-8')
            if expected_ok:
                self.assertIn('event: response.completed', sse_txt, label)
                self.assertNotIn('event: response.failed', sse_txt, label)
                if label == 'chat_split_utf8_chunks':
                    self.assertIn('你', json.loads(raw_json)['output'][0]['content'][0]['text'])
            else:
                self.assertIn('event: response.failed', sse_txt, label)
                self.assertNotIn('event: response.completed', sse_txt, label)

        # Direct Responses API contradictory terminal states (B2)
        bad_responses = [
            ('sse_empty_resp', 'text/event-stream', b'event: response.completed\ndata: {"type":"response.completed","response":{}}\n\n'),
            ('sse_in_progress', 'text/event-stream', b'event: response.completed\ndata: {"type":"response.completed","response":{"status":"in_progress","output":[]}}\n\n'),
            ('sse_event_type_contradiction', 'text/event-stream', b'event: response.cancelled\ndata: {"type":"response.completed","response":{"status":"completed","output":[]}}\n\n'),
            ('sse_mid_item_null_part', 'text/event-stream', b'event: response.output_item.done\ndata: {"type":"response.output_item.done","item":{"type":"message","content":[null]}}\n\nevent: response.completed\ndata: {"type":"response.completed","response":{"status":"completed","output":[]}}\n\n'),
            ('sse_incomplete_failed_item', 'text/event-stream', b'event: response.incomplete\ndata: {"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"message","status":"failed","content":[]}]}}\n\n'),
            ('sse_incomplete_no_reason', 'text/event-stream', b'event: response.incomplete\ndata: {"type":"response.incomplete","response":{"status":"incomplete","output":[]}}\n\n'),
            ('json_incomplete_no_reason', 'application/json', b'{"status":"incomplete","output":[]}'),
            ('json_null_output_item', 'application/json', b'{"status":"completed","output":[null]}'),
            ('json_message_null_content', 'application/json', b'{"status":"completed","output":[{"type":"message","content":null}]}'),
            ('json_null_content_part', 'application/json', b'{"status":"completed","output":[{"type":"message","content":[null]}]}'),
        ]
        for label, ct, payload in bad_responses:
            ok_probe, _c, _d = validate_upstream_inference_payload(
                'responses', ct, payload, allow_max_tokens_incomplete=True,
            )
            self.assertFalse(ok_probe, (label, _c, _d))
        ok_openai_reasoning, _, _ = validate_upstream_inference_payload(
            'responses',
            'application/json',
            b'{"status":"completed","output":[{"id":"rs_1","type":"reasoning","summary":[],"content":null},{"id":"msg_1","type":"message","status":"completed","content":[{"type":"output_text","text":"pong"}]}]}',
            allow_max_tokens_incomplete=True,
        )
        self.assertTrue(ok_openai_reasoning)
        ok_max_tok, _, _ = validate_upstream_inference_payload(
            'responses',
            'text/event-stream',
            b'event: response.incomplete\ndata: {"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}}\n\n',
            allow_max_tokens_incomplete=True,
        )
        self.assertTrue(ok_max_tok)
        ok_strict_runtime, _, _ = validate_upstream_inference_payload(
            'responses',
            'text/event-stream',
            b'event: response.incomplete\ndata: {"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}}\n\n',
            allow_max_tokens_incomplete=False,
        )
        self.assertFalse(ok_strict_runtime)


if __name__ == '__main__':
    unittest.main()
