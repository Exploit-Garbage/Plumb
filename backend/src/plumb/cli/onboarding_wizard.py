"""Three-step onboarding wizard with a cancellable HTTP probe and optional workspace scope."""

from __future__ import annotations

import errno
import http.client
import io
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from plumb.cli.i18n import tr
from plumb.cli.onboarding_model import (
    EndpointSpec,
    atomic_update_plumb_json,
    is_local_or_private_host,
    load_configured_endpoint,
    load_onboard_prefill,
    parse_and_save_onboard_model,
    workspace_model_readiness,
)
from plumb.executor.gateway_consumers import classify_upstream_content_type, validate_upstream_inference_payload
from plumb.executor.gateway_translate import build_upstream_headers, resolve_upstream_target_path
from plumb.runtime_env import source_environ
from plumb.runtime_secrets import RuntimeConfigError

ONBOARD_PROBE_TIMEOUT_SECONDS: float = 120.0
_PROBE_SLICE_SECONDS: float = 0.2
_MAX_PROBE_BYTES: int = 256 * 1024
_CONTAINER_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')


def _probe_request_body(spec: EndpointSpec) -> bytes:
    if spec.protocol == 'responses':
        payload = {'input': 'ping', 'max_output_tokens': 16}
    else:
        payload = {'messages': [{'role': 'user', 'content': 'ping'}], 'max_tokens': 8}
    return json.dumps({'model': spec.model, 'stream': True, **payload}).encode('utf-8')


class _ProbeCancelled(Exception):
    pass


class _ProbeTimedOut(Exception):
    pass


def _remaining_or_abort(deadline: float, cancel_event: threading.Event | None) -> float:
    if cancel_event is not None and cancel_event.is_set():
        raise _ProbeCancelled()
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise _ProbeTimedOut()
    return rem


def _connect_socket(sock, address, deadline, cancel_event):
    sock.setblocking(False)
    err = sock.connect_ex(address)
    if not err:
        return
    if err not in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN):
        raise OSError(err, os.strerror(err))
    while True:
        rem = _remaining_or_abort(deadline, cancel_event)
        _, ready, _ = select.select([], [sock], [], min(_PROBE_SLICE_SECONDS, rem))
        if ready:
            err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err:
                raise OSError(err, os.strerror(err))
            return


def _tls_handshake(sock, host, deadline, cancel_event):
    ctx = ssl.create_default_context()
    tls_sock = ctx.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
    try:
        while True:
            rem = _remaining_or_abort(deadline, cancel_event)
            try:
                tls_sock.do_handshake()
                return tls_sock
            except ssl.SSLWantReadError:
                select.select([tls_sock], [], [], min(_PROBE_SLICE_SECONDS, rem))
            except ssl.SSLWantWriteError:
                select.select([], [tls_sock], [], min(_PROBE_SLICE_SECONDS, rem))
    except BaseException:
        tls_sock.close()
        raise


def _open_cancellable_socket(
    host: str,
    port: int,
    *,
    use_tls: bool,
    deadline: float,
    cancel_event: threading.Event | None,
) -> socket.socket:
    _remaining_or_abort(deadline, cancel_event)
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    last_error = None
    for family, socktype, proto, _canon, address in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            _connect_socket(sock, address, deadline, cancel_event)
            return _tls_handshake(sock, host, deadline, cancel_event) if use_tls else sock
        except OSError as exc:
            sock.close()
            last_error = exc
        except BaseException:
            sock.close()
            raise
    raise last_error or OSError(f'Failed to connect to {host}:{port}')


def _sendall_cancellable(
    sock: socket.socket,
    data: bytes,
    *,
    deadline: float,
    cancel_event: threading.Event | None,
) -> None:
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        rem = _remaining_or_abort(deadline, cancel_event)
        try:
            n = sock.send(view[sent:])
            if n == 0:
                raise OSError('Socket closed during request send')
            sent += n
        except (BlockingIOError, ssl.SSLWantWriteError):
            select.select([], [sock], [], min(_PROBE_SLICE_SECONDS, rem))
        except ssl.SSLWantReadError:
            select.select([sock], [], [], min(_PROBE_SLICE_SECONDS, rem))


def _recv_cancellable(
    sock: socket.socket,
    bufsize: int,
    *,
    deadline: float,
    cancel_event: threading.Event | None,
) -> bytes:
    while True:
        rem = _remaining_or_abort(deadline, cancel_event)
        try:
            return sock.recv(bufsize)
        except (BlockingIOError, ssl.SSLWantReadError):
            select.select([sock], [], [], min(_PROBE_SLICE_SECONDS, rem))
        except ssl.SSLWantWriteError:
            select.select([], [sock], [], min(_PROBE_SLICE_SECONDS, rem))


def _decode_chunked_status(raw: bytes) -> tuple[bytes, bool]:
    """A zero chunk and complete trailer section delimit the HTTP body."""
    out = bytearray()
    pos = 0
    while pos < len(raw):
        eol = raw.find(b'\r\n', pos)
        if eol < 0:
            break
        token = raw[pos:eol].split(b';', 1)[0].strip()
        if not re.fullmatch(rb'[0-9a-fA-F]+', token):
            break
        size = int(token, 16)
        pos = eol + 2
        if size == 0:
            done = raw.startswith(b'\r\n', pos) or raw.find(b'\r\n\r\n', pos) >= 0
            return bytes(out), done
        end = pos + size
        if raw[end:end + 2] != b'\r\n':
            break
        out.extend(raw[pos:end])
        pos = end + 2
    return bytes(out), False


def _format_probe_validation_failure(code: str, detail: str) -> str:
    if code == 'empty_upstream_stream':
        return tr(
            '端点返回空 SSE 流，未收到任何模型响应事件。',
            'Endpoint returned an empty SSE stream with no model events.',
        )
    if code == 'unsupported_upstream_content_type':
        return tr(
            f'端点返回不受支持的响应媒体类型（需 text/event-stream 或 application/json）：{detail}',
            f'Endpoint returned an unsupported Content-Type (expected text/event-stream or application/json): {detail}',
        )
    if code == 'invalid_upstream_utf8':
        return tr(
            f'端点返回损坏的 UTF-8 字节序列：{detail}',
            f'Endpoint returned malformed UTF-8 byte sequences: {detail}',
        )
    if code in ('malformed_upstream_sse', 'malformed_upstream_content', 'malformed_tool_call', 'malformed_tool_arguments'):
        return tr(
            f'模型响应包含损坏的内容块或非法 SSE/JSON 帧：{detail}',
            f'Model response contained a corrupt content item or malformed SSE/JSON frame: {detail}',
        )
    if code == 'invalid_upstream_json':
        return tr(
            f'端点返回无效或状态矛盾的 JSON 响应结构：{detail}',
            f'Endpoint returned an invalid or contradictory JSON response payload: {detail}',
        )
    if code in ('upstream_stream_truncated', 'upstream_stream_incomplete', 'incomplete_without_reason'):
        return tr(
            f'模型响应未正常完成或缺少有效终态原因/响应项：{detail}',
            f'Incomplete model response (missing valid completion status, reason, or output items): {detail}',
        )
    return tr(
        f'上游模型响应校验未通过（{code}）：{detail}',
        f'Upstream model response failed validation ({code}): {detail}',
    )


def _probe_failure(message: str, *, status: int = 0, **details) -> dict:
    return {'ok': False, 'status': status, 'verified': False, 'message': message, **details}


def _probe_request(spec: EndpointSpec, parsed, path: str, env) -> bytes:
    body = _probe_request_body(spec)
    headers = {
        'Host': parsed.netloc.rsplit('@', 1)[-1],
        **build_upstream_headers(spec.protocol, spec.resolve_key(env), accept='text/event-stream, application/json'),
        'User-Agent': 'Plumb-Onboarding-Probe/1.0',
        'Connection': 'close',
        'Content-Length': str(len(body)),
    }
    header_block = f'POST {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in headers.items()) + '\r\n'
    return header_block.encode('latin-1') + body


def _response_head(read):
    buf = bytearray()
    while len(buf) <= _MAX_PROBE_BYTES:
        chunk = read()
        if not chunk:
            break
        buf.extend(chunk)
        end = buf.find(b'\r\n\r\n')
        if end < 0 or end > _MAX_PROBE_BYTES:
            continue
        head = io.BytesIO(buf[:end + 4])
        status = head.readline().split(None, 2)
        if len(status) < 2 or not status[1].isdigit():
            raise http.client.BadStatusLine('Malformed status')
        return int(status[1]), http.client.parse_headers(head), buf[end + 4:]
    raise http.client.IncompleteRead(b'')


def _validate_payload(spec, content_type, body):
    return validate_upstream_inference_payload(
        spec.protocol, content_type, body, model=spec.model, allow_max_tokens_incomplete=True,
    )


def _read_unframed(read, body, spec, content_type):
    # Some SSE servers keep the connection open even after a terminal event.
    # Only an unframed response may use a short idle window instead of EOF.
    sse = classify_upstream_content_type(content_type) == 'sse'
    while len(body) <= _MAX_PROBE_BYTES:
        terminal = (
            sse and body.endswith((b'\n\n', b'\r\n\r\n'))
            and _validate_payload(spec, content_type, bytes(body))[0]
        )
        try:
            chunk = read(idle=terminal)
        except _ProbeTimedOut:
            if terminal:
                return bytes(body)
            raise
        if not chunk:
            return bytes(body)
        body.extend(chunk)
    return None


def _read_chunked(read, body):
    while len(body) <= _MAX_PROBE_BYTES:
        if body.endswith(b'\r\n\r\n'):
            decoded, complete = _decode_chunked_status(bytes(body))
            if complete:
                return decoded
        chunk = read()
        if not chunk:
            break
        body.extend(chunk)
    return None


def _response_body(read, body, headers, spec, content_type):
    # A valid SSE prefix cannot settle a response with bytes still outstanding.
    transfer = headers.get_all('Transfer-Encoding', [])
    lengths = {value.strip() for value in headers.get_all('Content-Length', [])}
    if transfer:
        if lengths or len(transfer) != 1 or transfer[0].strip().lower() != 'chunked':
            return None
        return _read_chunked(read, body)
    if not lengths:
        return _read_unframed(read, body, spec, content_type)
    if len(lengths) != 1:
        return None
    length = lengths.pop()
    if not length.isdecimal():
        return None
    size = int(length)
    if size > _MAX_PROBE_BYTES:
        return None
    while len(body) < size:
        chunk = read()
        if not chunk:
            return None
        body.extend(chunk)
    return bytes(body[:size])


def _http_error(code, path, spec):
    if code in (401, 403):
        return tr(
            f'流式推理鉴权被拒绝（HTTP {code}），请核对配置的密钥来源或端点权限。',
            f'Streaming inference rejected credentials (HTTP {code}). Check the configured source or endpoint permissions.',
        )
    if code in (404, 405):
        return tr(
            f'模型端点或模型名不被支持（HTTP {code} · POST {path} · {spec.model}）。',
            f'Endpoint path or model unsupported (HTTP {code} · POST {path} · {spec.model}).',
        )
    return tr(
        f'模型推理接口返回异常 HTTP {code}（可按回车重试或输入 s / 按 Esc 跳过）。',
        f'Model inference endpoint returned HTTP {code} (Enter to retry or type s / Esc to skip).',
    )


def _probe_response(sock, spec, path, started, deadline, cancel_event):
    def read(*, idle=False):
        until = min(deadline, time.monotonic() + _PROBE_SLICE_SECONDS) if idle else deadline
        return _recv_cancellable(sock, 4096, deadline=until, cancel_event=cancel_event)

    code, headers, buffered = _response_head(read)
    if not 200 <= code < 300:
        return _probe_failure(_http_error(code, path, spec), status=code)
    content_type = headers.get('Content-Type', '').lower()
    if 'text/html' in content_type or 'application/xhtml' in content_type:
        return _probe_failure(tr(
            '端点返回 HTML 页面，并非有效模型推理 API。',
            'Endpoint returned an HTML page instead of a model inference API.',
        ), status=code)
    body = _response_body(read, buffered, headers, spec, content_type)
    if body is None:
        return _probe_failure(tr(
            'HTTP 响应正文不完整、格式无效或超过探测大小上限。',
            'The HTTP response body was incomplete, malformed, or larger than the probe limit.',
        ), status=code)
    if body.lstrip()[:16].lower().startswith((b'<!doctype', b'<html')):
        return _probe_failure(tr(
            '端点返回了 HTML 内容，并非有效模型推理 API。',
            'Endpoint returned HTML content instead of a model inference API.',
        ), status=code)

    ok, err_code, err_detail = _validate_payload(spec, content_type, body)
    if not ok:
        return _probe_failure(_format_probe_validation_failure(err_code, err_detail), status=code)
    elapsed_ms = max(1, int((time.monotonic() - started) * 1000))
    return {
        'ok': True,
        'status': code,
        'verified': True,
        'message': tr(
            f'✓ 流式推理实测通过（HTTP {code} · {spec.model} · {spec.protocol} · {elapsed_ms}ms）',
            f'✓ Live streaming inference verified (HTTP {code} · {spec.model} · {spec.protocol} · {elapsed_ms}ms)',
        ),
    }


def _exchange(spec, parsed, port, env, timeout_s, cancel_event):
    path = resolve_upstream_target_path(parsed.path, spec.protocol, query=parsed.query)
    request = _probe_request(spec, parsed, path, env)
    started = time.monotonic()
    deadline = started + max(0.05, float(timeout_s))
    sock = _open_cancellable_socket(
        parsed.hostname, port, use_tls=parsed.scheme == 'https', deadline=deadline, cancel_event=cancel_event,
    )
    try:
        _sendall_cancellable(sock, request, deadline=deadline, cancel_event=cancel_event)
        return _probe_response(sock, spec, path, started, deadline, cancel_event)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_model_streaming(
    spec_or_info: EndpointSpec | dict | None,
    *,
    timeout_s: float = ONBOARD_PROBE_TIMEOUT_SECONDS,
    cancel_event: threading.Event | None = None,
    environ: dict | None = None,
) -> dict:
    """Probe one endpoint with a shared deadline for connect, send and receive."""
    env = source_environ() if environ is None else environ
    spec = spec_or_info
    if isinstance(spec, dict):
        spec = EndpointSpec.from_provider(spec, environ=env)
    if not spec or not spec.base_url or not spec.model:
        return _probe_failure(tr('尚未找到待检测的模型端点。', 'No configured model endpoint found to probe.'))
    parsed = urlsplit(spec.base_url)
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    host = parsed.hostname
    try:
        return _exchange(spec, parsed, port, env, timeout_s, cancel_event)
    except RuntimeConfigError:
        return _probe_failure(tr(
            '无法读取已配置的模型密钥，请核对密钥来源后重试。',
            'The configured model credential is unavailable. Check its source and retry.',
        ))
    except _ProbeCancelled:
        return _probe_failure(tr('已取消模型端点实测。', 'Model endpoint probe cancelled.'), cancelled=True)
    except _ProbeTimedOut:
        cap = int(timeout_s)
        return _probe_failure(tr(
            f'流式推理实测超时（已达 {cap}s 上限 · {host}:{port}）；可按回车重试或输入 s / 按 Esc 跳过。',
            f'Streaming inference probe timed out after {cap}s ({host}:{port}). Enter to retry or s / Esc to skip.',
        ), timed_out=True)
    except http.client.HTTPException:
        return _probe_failure(tr('HTTP 响应头不完整或格式无效。', 'Incomplete or invalid HTTP response headers.'))
    except Exception as error:
        return _probe_failure(tr(
            f'连接失败（{type(error).__name__}：{host}:{port}）· 可回车重试或输入 s / 按 Esc 跳过',
            f'Connection failed ({type(error).__name__} to {host}:{port}) · Enter to retry or s / Esc to skip',
        ))


def normalize_ssh_uri(raw_uri: str) -> str:
    """Normalize SCP-style ``ssh://user@host[:port]:/path`` into RFC ``ssh://user@host[:port]/path``."""
    rest = raw_uri[len('ssh://'):]
    bracket_end = rest.find(']')
    colon_slash = rest.find(':/', bracket_end + 1 if bracket_end >= 0 else 0)
    first_slash = rest.find('/')
    if colon_slash >= 0 and (first_slash < 0 or colon_slash < first_slash):
        authority = rest[:colon_slash]
        path_part = rest[colon_slash + 2:]
        return f'ssh://{authority}/{path_part}'
    return raw_uri


def parse_docker_lab_uri(val: str) -> tuple[str, str | None]:
    rest = val[len('docker://'):].strip()
    prod_dir: str | None = None
    if ':/' in rest:
        container, raw_prod = rest.split(':/', 1)
        prod_dir = '/' + raw_prod.lstrip('/')
    elif '/' in rest:
        container, raw_prod = rest.split('/', 1)
        prod_dir = ('/' + raw_prod.lstrip('/')) if raw_prod else None
    else:
        container = rest.rstrip(':')
    container = container.strip()
    if not container or not _CONTAINER_NAME_RE.fullmatch(container):
        raise ValueError(tr(
            'Docker 容器名称无效（示例：docker://my-lab-container:/product）。',
            'Invalid Docker container name (example: docker://my-lab-container:/product).',
        ))
    return container, prod_dir


def apply_docker_lab_config(ws: Path, container: str, prod_dir: str | None) -> None:
    def _mutate(cfg: dict) -> None:
        compute = cfg.setdefault('compute', {})
        nodes = compute.setdefault('nodes', {})
        lab_spec: dict = {
            'transport': 'docker',
            'container': container,
            'host': container,
            'user': 'root',
            'python': 'python3',
            'remote_root': '/opt/plumb-lab',
            'dedicated': True,
            'authorized': True,
            'allow_setup': True,
        }
        if prod_dir:
            lab_spec['product_dir'] = prod_dir
        nodes['lab'] = lab_spec
        compute['default'] = 'lab'
        research = cfg.setdefault('research', {})
        research['default_node'] = 'lab'
        research.setdefault('environment_preparation', 'auto')

    atomic_update_plumb_json(ws, _mutate)


def parse_ssh_lab_uri(val: str) -> tuple[str, str, int, str]:
    normalized_ssh = normalize_ssh_uri(val)
    try:
        parsed = urlsplit(normalized_ssh)
        host = parsed.hostname
        port = parsed.port or 22
    except ValueError as error:
        raise ValueError(tr(
            f'SSH 地址格式无效（示例：ssh://root@192.0.2.10:2222:/product）：{error}',
            f'Invalid SSH URI (example: ssh://root@192.0.2.10:2222:/product): {error}',
        )) from None
    if not host:
        raise ValueError(tr(
            'SSH 地址缺少主机名（示例：ssh://root@192.0.2.10:/product）。',
            'SSH URI missing host (example: ssh://root@192.0.2.10:/product).',
        ))
    user = parsed.username or 'root'
    raw_path = parsed.path.lstrip(':') if parsed.path else ''
    prod_dir = raw_path if raw_path else '/product'
    if not prod_dir.startswith('/'):
        prod_dir = '/' + prod_dir
    return user, host, int(port), prod_dir


def apply_ssh_lab_config(ws: Path, user: str, host: str, port: int, prod_dir: str) -> None:
    def _mutate(cfg: dict) -> None:
        compute = cfg.setdefault('compute', {})
        nodes = compute.setdefault('nodes', {})
        nodes['lab'] = {
            'host': host,
            'port': port,
            'user': user,
            'auth': {'password': {'env': 'PLUMB_LAB_PASSWORD'}},
            'python': 'python3',
            'remote_root': '/opt/plumb-lab',
            'product_dir': prod_dir,
            'dedicated': True,
            'authorized': True,
            'allow_setup': True,
        }
        compute['default'] = 'lab'
        research = cfg.setdefault('research', {})
        research['default_node'] = 'lab'
        research.setdefault('environment_preparation', 'auto')

    atomic_update_plumb_json(ws, _mutate)


def finalize_onboard_scope_notice(
    *,
    kind: str,
    keyless: bool,
    verification_state: str,
    detail: str = '',
    api_key_env: str | None = 'PLUMB_MODEL_API_KEY',
) -> str:
    unverified_zh = '（注：模型端点尚未通过流式推理实测，当前标记为未验证 unverified）' if verification_state != 'verified' else ''
    unverified_en = ' (note: model endpoint was skipped without live probe; marked unverified)' if verification_state != 'verified' else ''
    if kind == 'empty':
        if keyless:
            return tr(
                f'已保存本地免密模型配置{unverified_zh}，现在可以直接与 Plumb 交流！',
                f'Keyless local model configuration saved{unverified_en}. Ready to plan with Plumb!',
            )
        source = tr(f'（密钥从 ${api_key_env} 读取）', f' (reads ${api_key_env})') if api_key_env else ''
        return tr(
            f'已保存模型配置{source}{unverified_zh}。现在可以直接与 Plumb 交流！',
            f'Model configuration saved{source}{unverified_en}. Ready to plan with Plumb!',
        )
    if kind == 'docker':
        return tr(
            f'已保存模型与本地 Docker 实验容器 lab ({detail}){unverified_zh}。',
            f'Saved model & local Docker lab container ({detail}){unverified_en}.',
        )
    if kind == 'ssh':
        return tr(
            f'已保存模型与隔离实验机 lab ({detail}，密码读取 $PLUMB_LAB_PASSWORD){unverified_zh}。',
            f'Saved model & isolated lab node ({detail}, reads $PLUMB_LAB_PASSWORD){unverified_en}.',
        )
    return tr(
        f'已保存模型与本地授权目录：{detail}{unverified_zh}',
        f'Saved model and authorized read_roots ({detail}){unverified_en}.',
    )
