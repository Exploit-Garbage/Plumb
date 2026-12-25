"""Short-lived loopback observer for an explicitly requested, target-free provider probe.

Only tool names and value-free tool/output schema shapes leave memory. Authentication and model inputs are forwarded to the fixed
configured upstream and are never logged, persisted or returned in diagnostic exceptions.
"""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import threading
import time
from urllib.parse import urlsplit

from plumb.executor.protocol_gateway import _read_http_body
from plumb.executor.tool_contracts import schema_shape


class CatalogObserver:
    def __init__(self, upstream, *, observation=None):
        self.upstream = urlsplit(upstream)
        self.observation = observation
        self.catalogs, self.errors = [], []
        self.request_shapes = []
        self.http_statuses = []
        self.request_metrics = []
        self.started_at = time.monotonic()
        self.active = 0
        self.lock = threading.Lock()
        self.cleanup_confirmed = False

    def begin_request(self, path):
        endpoint = path.partition('?')[0]
        category = {'/responses': 'responses', '/responses/compact': 'compact'}.get(endpoint, 'other')
        with self.lock:
            row = {'request_index': len(self.request_metrics) + 1, 'endpoint': category,
                   'started_ms': self.elapsed_ms(), 'headers_ms': None, 'first_byte_ms': None,
                   'finished_ms': None, 'response_bytes': 0, 'http_status': None,
                   'response_encoding': None, 'exception_type': None, 'request_rejected': False}
            self.request_metrics.append(row)
            self.active += 1
        return row

    def received_headers(self, row, status, encoding):
        normalized = (encoding or 'identity').strip().lower()
        normalized = normalized if normalized in ('identity', 'gzip', 'deflate', 'br') else 'unknown'
        with self.lock:
            row.update(headers_ms=self.elapsed_ms(), http_status=status, response_encoding=normalized)

    def received_chunk(self, row, size):
        with self.lock:
            if row['first_byte_ms'] is None:
                row['first_byte_ms'] = self.elapsed_ms()
            row['response_bytes'] += size

    def finish_request(self, row):
        with self.lock:
            row['finished_ms'] = self.elapsed_ms()
            self.active -= 1

    def elapsed_ms(self):
        return round((time.monotonic() - self.started_at) * 1000, 3)

    def metrics_snapshot(self):
        with self.lock:
            return [dict(row) for row in self.request_metrics]

    def record(self, body):
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError()
            tools = payload.get('tools', [])
            if not isinstance(tools, list):
                raise ValueError()
            catalog = [_tool_identity(tool) for tool in tools]
        except (ValueError, KeyError, TypeError):
            self.errors.append('Provider request did not expose a JSON tools array.')
            return
        self.catalogs.append(catalog)
        self.request_shapes.append({'output_format': _output_shape(payload)})


def _output_shape(payload):
    # Goal probes need to observe each request's output contract. Retain schema structure,
    # never prompt text, schema names/descriptions, enum values or credential-bearing headers.
    text = payload.get('text')
    output = text.get('format') if isinstance(text, dict) else None
    if output is None:
        output = payload.get('response_format')
    if not isinstance(output, dict):
        return {}
    schema = output.get('json_schema', output)
    if not isinstance(schema, dict):
        return {}
    result = {}
    if output.get('type') in ('text', 'json_object', 'json_schema'):
        result['type'] = output['type']
    if type(schema.get('strict')) is bool:
        result['strict'] = schema['strict']
    if isinstance(schema.get('schema'), dict):
        result['schema'] = schema_shape(schema['schema'])
    return result


def _tool_identity(tool):
    if not isinstance(tool, dict) or not isinstance(tool.get('type'), str):
        raise ValueError('Invalid tool declaration.')
    result = {key: tool[key] for key in ('type', 'name') if key in tool}
    if 'function' in tool:
        result['function'] = {'name': tool['function'].get('name')}
        if 'parameters' in tool['function']:
            result['function']['parameters'] = schema_shape(tool['function']['parameters'])
    if 'parameters' in tool:
        result['parameters'] = schema_shape(tool['parameters'])
    if 'tools' in tool:
        result['tools'] = [_tool_identity(row) for row in tool['tools']]
    return result


def _handler(observer):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            metric = observer.begin_request(self.path)
            try:
                _forward_request(self, observer, metric)
            except (OSError, http.client.HTTPException, ValueError, OverflowError) as error:
                with observer.lock:
                    metric['exception_type'] = type(error).__name__
                observer.errors.append('Probe forwarding failed; no credentials or payload recorded.')
                self.close_connection = True
            finally:
                observer.finish_request(metric)
    return Handler


def _forward_request(handler, observer, metric):
    source = observer.upstream
    body = _read_http_body(handler.rfile, handler.headers)
    observer.record(body)
    prefix = source.path.rstrip('/')
    if prefix.endswith('/responses'):
        prefix = prefix[:-len('/responses')]
    if not handler.path.startswith('/responses') or '?' in handler.path:
        with observer.lock:
            metric['request_rejected'] = True
        handler.send_error(400, 'Only the configured Responses endpoint is supported.')
        return
    timeout_s = 30.0
    if observer.observation is not None:
        if hasattr(observer.observation, 'is_cancelled') and observer.observation.is_cancelled():
            with observer.lock:
                metric['request_rejected'] = True
            handler.send_error(504, 'Capability observation window elapsed.')
            return
        if hasattr(observer.observation, 'execution_remaining_seconds'):
            timeout_s = min(30.0, max(0.1, float(observer.observation.execution_remaining_seconds())))
        elif hasattr(observer.observation, 'remaining_seconds'):
            timeout_s = min(30.0, max(0.1, float(observer.observation.remaining_seconds())))
    if source.scheme == 'https':
        from plumb.adapters.documentation import _ssl_context
        connection = http.client.HTTPSConnection(
            source.hostname, source.port, timeout=timeout_s, context=_ssl_context()
        )
    else:
        connection = http.client.HTTPConnection(source.hostname, source.port, timeout=timeout_s)
    headers = {key: value for key, value in handler.headers.items()
               if key.lower() not in ('host', 'connection', 'transfer-encoding', 'content-length')}
    target_path = f'{prefix}{handler.path}?{source.query}' if source.query else f'{prefix}{handler.path}'
    try:
        connection.request('POST', target_path, body, headers)
        response = connection.getresponse()
        observer.http_statuses.append(response.status)
        observer.received_headers(metric, response.status, response.getheader('Content-Encoding', 'identity'))
        handler.send_response(response.status)
        handler.send_header('Content-Type', response.getheader('Content-Type', 'text/event-stream'))
        # http.client removes transfer framing, but read1 preserves content-coded bytes.
        if (encoding := response.getheader('Content-Encoding')) is not None:
            handler.send_header('Content-Encoding', encoding)
        handler.send_header('Connection', 'close')
        handler.end_headers()
        while chunk := response.read1(65536):
            observer.received_chunk(metric, len(chunk))
            handler.wfile.write(chunk)
            handler.wfile.flush()
    finally:
        connection.close()
        handler.close_connection = True


@contextmanager
def observe_provider(upstream, *, observation=None):
    observer = CatalogObserver(upstream, observation=observation)
    server = ThreadingHTTPServer(('127.0.0.1', 0), _handler(observer))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    thread.start()
    try:
        yield observer, f'http://127.0.0.1:{server.server_address[1]}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        observer.cleanup_confirmed = not thread.is_alive() and observer.active == 0
