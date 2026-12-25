"""Zero-dependency loopback protocol translation gateway for Codex app-server / exec.

Translates OpenAI Responses HTTP/SSE requests (``POST /responses`` or ``POST /v1/responses``)
into ``chat_completions`` (OpenAI / DeepSeek / Ollama / vLLM / Azure) or ``anthropic_messages``.
Strictly binds to ``127.0.0.1:0``; upstream API keys remain in host memory only.

Translation, strict SSE assembly, and upstream consumers live in cohesive companion modules:
- ``gateway_translate.py``
- ``gateway_sse_assembler.py``
- ``gateway_consumers.py``
"""

from __future__ import annotations

import atexit
from collections import OrderedDict
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import threading
from urllib.parse import urlsplit

from plumb.executor.gateway_consumers import (
    consume_anthropic_response,
    consume_chat_response,
    extract_stream_error as _extract_stream_error,
)
from plumb.executor.gateway_sse_assembler import (
    ResponsesSSEAssembler,
    SSEFrame,
    UpstreamStreamError,
    _iter_sse_events,
    iter_sse_frames,
)
from plumb.executor.gateway_translate import (
    LEGACY_KEYLESS_PLACEHOLDERS,
    LOOPBACK_PLACEHOLDER_TOKEN,
    SUPPORTED_PROTOCOLS,
    _normalize_responses_input,
    _sanitize_anthropic_tool_id,
    build_upstream_headers,
    infer_default_protocol,
    normalize_responses_wire_base_url,
    resolve_upstream_target_path,
    translate_responses_to_anthropic,
    translate_responses_to_chat_completions,
)

MAX_GATEWAY_REQUEST_BYTES = 64 * 1024 * 1024
MAX_ACTIVE_GATEWAYS = 16
MAX_CALL_ID_ALIASES = 512

__all__ = [
    'LEGACY_KEYLESS_PLACEHOLDERS',
    'LOOPBACK_PLACEHOLDER_TOKEN',
    'MAX_ACTIVE_GATEWAYS',
    'MAX_GATEWAY_REQUEST_BYTES',
    'ProtocolGatewayServer',
    'ResponsesSSEAssembler',
    'SSEFrame',
    'SUPPORTED_PROTOCOLS',
    'UpstreamStreamError',
    '_extract_stream_error',
    '_iter_sse_events',
    '_normalize_responses_input',
    '_read_http_body',
    '_sanitize_anthropic_tool_id',
    'ensure_protocol_gateway',
    'infer_default_protocol',
    'iter_sse_frames',
    'shutdown_all_protocol_gateways',
    'translate_responses_to_anthropic',
    'translate_responses_to_chat_completions',
]


def _read_http_body(rfile, headers, max_bytes: int = MAX_GATEWAY_REQUEST_BYTES) -> bytes:
    if 'chunked' in (headers.get('Transfer-Encoding') or '').lower():
        chunks, total = [], 0
        while True:
            line = rfile.readline(65536)
            if not line:
                raise ValueError('Truncated chunked request stream.')
            n = int(line.split(b';', 1)[0].strip(), 16)
            if n < 0:
                raise ValueError('Negative chunk length.')
            if n == 0:
                while rfile.readline(65536) not in (b'', b'\r\n', b'\n'):
                    pass
                return b''.join(chunks)
            total += n
            if total > max_bytes:
                raise OverflowError('Payload exceeds gateway limit.')
            data = rfile.read(n)
            if len(data) != n or rfile.readline(16) not in (b'\r\n', b'\n'):
                raise ValueError('Malformed chunk payload.')
            chunks.append(data)
    length = int(headers.get('Content-Length', 0))
    if length < 0:
        raise ValueError('Negative Content-Length.')
    if length > max_bytes:
        raise OverflowError('Payload exceeds gateway limit.')
    return rfile.read(length) if length > 0 else b''


class ProtocolGatewayServer:
    """Thread-safe loopback HTTP server translating Responses API into Chat Completions or Anthropic."""

    def __init__(
        self,
        *,
        protocol: str,
        upstream_url: str,
        api_key: str,
        output_schema_mode: str = 'strict',
        timeout_s: float = 300.0,
    ):
        if protocol not in ('chat_completions', 'anthropic_messages'):
            raise ValueError(f'Unsupported gateway protocol: {protocol!r}')
        self.protocol, self.upstream, self.api_key = protocol, urlsplit(upstream_url), api_key
        self.output_schema_mode, self.timeout_s = output_schema_mode, timeout_s
        self._active_requests, self._lock, self._closed = 0, threading.Lock(), False
        self._call_id_aliases: OrderedDict[str, str] = OrderedDict()
        self._server = ThreadingHTTPServer(('127.0.0.1', 0), self._make_handler())
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={'poll_interval': 0.05},
            daemon=True,
        )

    def start(self) -> str:
        self._thread.start()
        return self.base_url

    @property
    def base_url(self) -> str:
        return f'http://127.0.0.1:{self._server.server_address[1]}/v1'

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=2.0)

    def _snapshot_call_id_aliases(self) -> dict[str, str]:
        with self._lock:
            return dict(self._call_id_aliases)

    def _record_call_id_aliases(self, aliases: dict[str, str]) -> None:
        if not aliases:
            return
        with self._lock:
            for synthetic, real_id in aliases.items():
                self._call_id_aliases[synthetic] = real_id
                self._call_id_aliases.move_to_end(synthetic)
            while len(self._call_id_aliases) > MAX_CALL_ID_ALIASES:
                self._call_id_aliases.popitem(last=False)

    def _upstream_headers(self) -> dict[str, str]:
        return build_upstream_headers(self.protocol, self.api_key, accept='text/event-stream')

    def _upstream_target_path(self) -> str:
        return resolve_upstream_target_path(self.upstream.path, self.protocol, query=self.upstream.query)

    def _open_upstream_request(self, target: str, req_body: dict, headers: dict[str, str]):
        conn = (
            http.client.HTTPSConnection(
                self.upstream.hostname,
                self.upstream.port,
                timeout=self.timeout_s,
                context=ssl.create_default_context(),
            )
            if self.upstream.scheme == 'https'
            else http.client.HTTPConnection(
                self.upstream.hostname,
                self.upstream.port,
                timeout=self.timeout_s,
            )
        )
        try:
            conn.request('POST', target, json.dumps(req_body, ensure_ascii=False).encode('utf-8'), headers)
            return conn, conn.getresponse()
        except Exception:
            conn.close()
            raise

    def _make_handler(self):
        gateway = self

        class _GatewayHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self._headers_sent = False
                if not self.path.partition('?')[0].rstrip('/').endswith('/responses'):
                    self.send_error(404, 'Loopback gateway accepts /responses only.')
                    return
                try:
                    raw = _read_http_body(self.rfile, self.headers)
                    payload = json.loads(raw) if raw else {}
                    if not isinstance(payload, dict):
                        raise ValueError('JSON body must be an object.')
                except OverflowError:
                    self.send_error(413, 'Request payload exceeds 64 MiB gateway limit.')
                    return
                except (ValueError, json.JSONDecodeError):
                    self.send_error(400, 'Malformed JSON request.')
                    return

                want_json = payload.get('stream') is False
                assembler = ResponsesSSEAssembler(model=str(payload.get('model') or ''), want_json=want_json)
                with gateway._lock:
                    gateway._active_requests += 1
                try:
                    gateway._proxy_request(self, payload, assembler, want_json=want_json)
                except (OSError, http.client.HTTPException) as error:
                    gateway._emit_handler_error(
                        self,
                        assembler,
                        want_json=want_json,
                        code='upstream_connection_error',
                        message=f'Upstream model connection failed: {type(error).__name__}',
                    )
                except Exception as error:
                    gateway._emit_handler_error(
                        self,
                        assembler,
                        want_json=want_json,
                        code='gateway_internal_error',
                        message=f'Gateway proxy error: {type(error).__name__}: {error}',
                    )
                finally:
                    gateway._record_call_id_aliases(assembler.late_call_id_aliases)
                    with gateway._lock:
                        gateway._active_requests -= 1
                    self.close_connection = True

        return _GatewayHandler

    def _emit_handler_error(
        self,
        handler,
        assembler: ResponsesSSEAssembler,
        *,
        want_json: bool,
        code: str,
        message: str,
    ) -> None:
        try:
            if getattr(handler, '_headers_sent', False) and not want_json:
                handler.wfile.write(assembler.emit_failed(code, message))
                handler.wfile.flush()
            elif not getattr(handler, '_headers_sent', False):
                self._send_json(
                    handler,
                    502,
                    json.dumps({'error': {'code': code, 'type': code, 'message': message}}, ensure_ascii=False).encode('utf-8'),
                )
        except OSError:
            pass

    @staticmethod
    def _send_json(handler, status: int, body: bytes) -> None:
        handler.send_response(status)
        handler.send_header('Content-Type', 'application/json')
        handler.send_header('Content-Length', str(len(body)))
        handler.send_header('Connection', 'close')
        handler.end_headers()
        handler._headers_sent = True
        handler.wfile.write(body)
        handler.wfile.flush()

    def _forward_error_response(self, handler, status: int, err_body: bytes) -> None:
        try:
            parsed = json.loads(err_body)
            if isinstance(parsed, dict) and 'error' not in parsed and 'message' in parsed:
                err_body = json.dumps({'error': {'message': str(parsed['message']), 'type': 'upstream_error'}}).encode('utf-8')
        except (UnicodeDecodeError, json.JSONDecodeError):
            err_body = json.dumps({
                'error': {
                    'message': err_body.decode('utf-8', errors='replace')[:1000] or f'HTTP {status}',
                    'type': 'upstream_error',
                }
            }).encode('utf-8')
        self._send_json(handler, status, err_body)

    def _proxy_request(self, handler, payload: dict, assembler: ResponsesSSEAssembler, *, want_json: bool) -> None:
        target, headers = self._upstream_target_path(), self._upstream_headers()
        aliases = self._snapshot_call_id_aliases()
        req_body = (
            translate_responses_to_chat_completions(
                payload,
                upstream_host=self.upstream.hostname or '',
                output_schema_mode=self.output_schema_mode,
                call_id_aliases=aliases,
            )
            if self.protocol == 'chat_completions'
            else translate_responses_to_anthropic(payload, call_id_aliases=aliases)
        )
        conn, resp = self._open_upstream_request(target, req_body, headers)
        try:
            if (
                self.protocol == 'chat_completions'
                and resp.status == 400
                and isinstance(req_body.get('response_format'), dict)
                and req_body['response_format'].get('type') == 'json_schema'
            ):
                err_raw = resp.read(65536)
                low = err_raw.decode('utf-8', errors='replace').lower()
                if 'response_format' in low or 'json_schema' in low:
                    conn.close()
                    fb = translate_responses_to_chat_completions(
                        payload,
                        upstream_host=self.upstream.hostname or '',
                        output_schema_mode='prompt_only',
                        force_json_object=True,
                        call_id_aliases=aliases,
                    )
                    conn, resp = self._open_upstream_request(target, fb, headers)
                else:
                    self._forward_error_response(handler, resp.status, err_raw)
                    return
            if resp.status >= 400:
                self._forward_error_response(handler, resp.status, resp.read(65536))
                return

            if not want_json:
                handler.send_response(200)
                handler.send_header('Content-Type', 'text/event-stream; charset=utf-8')
                handler.send_header('Cache-Control', 'no-cache')
                handler.send_header('Connection', 'close')
                handler.end_headers()
                handler._headers_sent = True
                if init_b := assembler.ensure_started():
                    handler.wfile.write(init_b)
                    handler.wfile.flush()

            ctype = (resp.getheader('Content-Type') or '').lower()
            terminal = (
                consume_chat_response(resp, ctype, assembler, handler, want_json=want_json)
                if self.protocol == 'chat_completions'
                else consume_anthropic_response(resp, ctype, assembler, handler, want_json=want_json)
            )
            if want_json:
                status_code = 502 if assembler.failed_error is not None else 200
                self._send_json(handler, status_code, terminal)
            else:
                handler.wfile.write(terminal)
                handler.wfile.flush()
        finally:
            conn.close()


_GATEWAY_LOCK = threading.Lock()
_ACTIVE_GATEWAYS: dict[tuple[str, str, str, str], ProtocolGatewayServer] = {}


def ensure_protocol_gateway(
    *,
    protocol: str,
    upstream_url: str,
    api_key: str,
    output_schema_mode: str = 'strict',
) -> str:
    cleaned = (api_key or '').strip()
    norm_key = '' if (not cleaned or cleaned in LEGACY_KEYLESS_PLACEHOLDERS) else cleaned
    cache_key = (protocol, upstream_url, hashlib.sha256(norm_key.encode('utf-8')).hexdigest(), output_schema_mode)
    evicted: list[ProtocolGatewayServer] = []
    with _GATEWAY_LOCK:
        existing = _ACTIVE_GATEWAYS.get(cache_key)
        if existing is not None and not existing._closed and existing._thread.is_alive():
            _ACTIVE_GATEWAYS[cache_key] = _ACTIVE_GATEWAYS.pop(cache_key)
            return existing.base_url
        for k, srv in list(_ACTIVE_GATEWAYS.items()):
            if srv._closed or not srv._thread.is_alive():
                evicted.append(_ACTIVE_GATEWAYS.pop(k))
        server = ProtocolGatewayServer(
            protocol=protocol,
            upstream_url=upstream_url,
            api_key=norm_key,
            output_schema_mode=output_schema_mode,
        )
        url = server.start()
        _ACTIVE_GATEWAYS[cache_key] = server
        while len(_ACTIVE_GATEWAYS) > MAX_ACTIVE_GATEWAYS:
            victim = next(
                (k for k, s in _ACTIVE_GATEWAYS.items() if k != cache_key and s._active_requests == 0),
                next(k for k in _ACTIVE_GATEWAYS if k != cache_key),
            )
            evicted.append(_ACTIVE_GATEWAYS.pop(victim))
    for srv in evicted:
        srv.close()
    return url


def shutdown_all_protocol_gateways() -> None:
    with _GATEWAY_LOCK:
        servers = list(_ACTIVE_GATEWAYS.values())
        _ACTIVE_GATEWAYS.clear()
    for server in servers:
        server.close()


atexit.register(shutdown_all_protocol_gateways)
