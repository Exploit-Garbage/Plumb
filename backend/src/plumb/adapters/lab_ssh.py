"""SSH transport for a dedicated lab; credentials never enter argv or receipts."""

import atexit
import base64
import codecs
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import time
import threading

from plumb.adapters.lab_bootstrap import bootstrap_command

_RUNNER = Path(__file__).with_name('lab_runner.py')
RUNNER_PROTOCOL = 'lab-runner/v2'
LEGACY_OPTIONAL_LAB_DEPENDENCY_ERROR = 'Remote labs require the optional plumb[lab] dependency.'
CHANNEL_REQUEST_TIMEOUT = 15
RECEIPT_STALL_SECONDS = 30.0
RECEIPT_DRAIN_AFTER_EXIT_SECONDS = 2.0
RECEIPT_PROBE_INTERVAL_SECONDS = 30.0
REMOTE_CANCELLATION_GRACE_SECONDS = 25.0
MAX_RUNNER_RECEIPT_BYTES = 64 * 1024
MAX_CAPTURED_HEAD_CHARS = 64 * 1024
MAX_CAPTURED_TAIL_CHARS = 192 * 1024
SSH_POOL_IDLE_TTL_SECONDS = 300.0
SSH_POOL_KEEPALIVE_SECONDS = 30
SSH_POOL_MAX_CHANNELS_PER_CONN = 6


class LabDependencyError(RuntimeError):
    """Raised before any remote submission when a local lab extra is missing."""

    def __init__(self, missing_dependency):
        super().__init__(LEGACY_OPTIONAL_LAB_DEPENDENCY_ERROR)
        self.missing_dependency = missing_dependency


class SSHLab:
    runner_protocol = RUNNER_PROTOCOL

    def __init__(self, node):
        self.node = node
        self.client = None
        self.proxy_client = None
        self.proxy_clients = ()

    def __enter__(self):
        client, proxy_clients = None, ()
        try:
            client, proxy_clients = self._connect_path(self.node)
        except Exception:
            if client is not None:
                client.close()
            for connected_client in proxy_clients:
                connected_client.close()
            raise
        self.client = client
        self.proxy_clients = tuple(proxy_clients)
        self.proxy_client = proxy_clients[0] if proxy_clients else None
        return self

    def __exit__(self, *_):
        self.client.close()
        for connected_client in self.proxy_clients:
            connected_client.close()

    def _connect_path(self, node):
        """Connect node and return its SSH client plus all jump clients.

        The returned jump order is immediate proxy first, then each upstream hop.
        This supports an explicit jump chain instead of silently connecting the
        first proxy directly from the local host.
        """
        jump_client, upstream_clients, client, sock = None, (), None, None
        try:
            if getattr(node, "proxy", None) is not None:
                jump_client, upstream_clients = self._connect_path(node.proxy)
                sock = jump_client.get_transport().open_channel(
                    "direct-tcpip",
                    (node.host, node.port),
                    ("0.0.0.0", 0),
                    timeout=CHANNEL_REQUEST_TIMEOUT,
                )
            client = self._connect_node(node, sock=sock)
        except Exception:
            if client is not None:
                client.close()
            for connected_client in ((jump_client, *upstream_clients)
                                     if jump_client is not None else upstream_clients):
                connected_client.close()
            raise
        return client, ((jump_client, *upstream_clients)
                        if jump_client is not None else upstream_clients)

    def _connect_node(self, node, *, sock=None):
        try:
            import paramiko
        except ModuleNotFoundError as error:
            if error.name != 'paramiko':
                raise
            raise LabDependencyError(error.name) from None
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        # Keep SSH's existing host trust; password authentication must not imply host trust.
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(node.host, port=node.port, username=node.user,
                           password=node.auth.password, key_filename=node.auth.identity_file,
                           look_for_keys=node.auth.password is None,
                           allow_agent=node.auth.password is None,
                           timeout=15, auth_timeout=15, banner_timeout=15, sock=sock)
        except Exception:
            client.close()
            raise
        return client

    def run(self, command, cwd, *, receipt_path=None, cancelled=None, on_output=None,
            runtime=None, source_read=None, execution_timeout_s=None, cleanup_paths=None):
        channel, stage = None, 'open_channel'
        envelope = _runner_envelope(receipt_path, runtime) if receipt_path else None
        try:
            channel = self.client.get_transport().open_session(timeout=15)
            stage = 'exec_request'
            _exec_command(channel, _runner_command(self.node.python, envelope))
            stage = 'submit_request'
            request = {'command': command, 'cwd': cwd}
            if source_read is not None:
                request['source_read'] = source_read
            if execution_timeout_s is not None:
                request['execution_timeout_s'] = execution_timeout_s
            if cleanup_paths is not None:
                request['cleanup_paths'] = list(cleanup_paths)
            if envelope is None:
                request.update(receipt_path=receipt_path, runtime=runtime)
            channel.sendall(json.dumps(request) + '\n')
            stage = 'stream'
            result = _read_run(channel, cancelled, on_output,
                               receipt_probe=self._final_receipt_probe(envelope) if envelope else None,
                               execution_timeout_s=execution_timeout_s)
        except Exception as error:
            result = _submission_failure(error, stage)
            if envelope is not None and stage in ('exec_request', 'submit_request'):
                try:
                    recovered = self._read_final_receipt(envelope)
                except Exception:
                    recovered = None
                if (isinstance(recovered, dict) and recovered.get('event') == 'finished'
                        and recovered.get('cleanup_confirmed') is True):
                    result = {
                        **result,
                        'cleanup_confirmed': True,
                        'runner_receipt': recovered,
                        'receipt_recovered_after_submission_error': True,
                    }
        finally:
            close_error = _close_channel(channel)
        return {**_channel_result(result, close_error), 'runner_protocol': RUNNER_PROTOCOL if envelope else None,
                'submission_stage': stage,
                'target_submitted': True if stage == 'stream' else None if stage == 'submit_request' else False}

    def _final_receipt_probe(self, envelope):
        def probe():
            return self._read_final_receipt(envelope)
        return probe

    def observe(self, descriptor, offset=0, limit=65536, *, receipt_path=None, runtime=None,
                cancelled=None, on_output=None):
        script = Path(__file__).with_name('lab_observation.py').read_text(encoding='utf-8')
        request = {'descriptor': descriptor, 'offset': offset, 'limit': limit}
        command = shlex.join([self.node.python, '-c', script, json.dumps(request)])
        result = self.run(command, '/', receipt_path=receipt_path, runtime=runtime,
                          cancelled=cancelled, on_output=on_output)
        if result['status'] != 'succeeded' or not result.get('output_complete'):
            return result
        try:
            body = json.loads(result['stdout'])
            if body['status'] == 'succeeded' and isinstance(body['observation'], dict):
                return {**result, 'observation': body['observation']}
            if (body['status'] == 'blocked' and isinstance(body['blocker_code'], str)
                    and isinstance(body['error'], str)):
                return {**result, 'status': 'blocked', 'blocker_code': body['blocker_code'],
                        'error': body['error']}
        except (ValueError, KeyError, TypeError):
            pass
        return {**result, 'status': 'blocked', 'blocker_code': 'observation_result_invalid',
                'error': 'The fixed reader did not return a complete observation.'}

    def _read_final_receipt(self, envelope):
        """Read a matching final receipt when the stream cannot prove completion."""
        if envelope.get('runner_protocol') != RUNNER_PROTOCOL:
            return None
        path, operation_id = envelope.get('receipt_path'), envelope.get('operation_id')
        if not isinstance(path, str) or not isinstance(operation_id, str):
            return None
        try:
            with self._sftp() as sftp:
                import stat

                attributes = sftp.lstat(path)
                if (not stat.S_ISREG(attributes.st_mode)
                        or attributes.st_size > MAX_RUNNER_RECEIPT_BYTES):
                    return None
                with sftp.open(path, 'rb') as source:
                    data = source.read(MAX_RUNNER_RECEIPT_BYTES + 1)
        except (FileNotFoundError, OSError, ValueError):
            return None
        if len(data) > MAX_RUNNER_RECEIPT_BYTES:
            return None
        try:
            receipt = json.loads(data)
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(receipt, dict):
            return None
        if (receipt.get('runner_protocol') != RUNNER_PROTOCOL
                or receipt.get('operation_id') != operation_id
                or receipt.get('event') != 'finished'):
            return None
        return receipt

    def reconcile_receipt(self, path):
        envelope = {**_runner_envelope(path), 'reconcile': True}
        channel = self.client.get_transport().open_session(timeout=15)
        try:
            _exec_command(channel, _runner_command(self.node.python, envelope))
            result = _read_run(channel, None, None)
            return result.get('runner_receipt') or {
                'event': 'failed', 'cleanup_confirmed': False, 'error': result.get('error')}
        finally:
            channel.close()

    def bootstrap(self, *, receipt_path, cancelled=None, on_output=None):
        command = bootstrap_command(self.node.python, receipt_path)
        channel, stage = None, 'open_channel'
        try:
            channel = self.client.get_transport().open_session(timeout=15)
            stage = 'exec_request'
            _exec_command(channel, command)
            stage = 'stream'
            result = _read_bootstrap(channel, cancelled, on_output)
            if result['status'] != 'cancelled':
                receipt = self.read_receipt(receipt_path)
                result['cleanup_confirmed'] = bool(receipt and receipt.get('cleanup_confirmed'))
                if not result['cleanup_confirmed']:
                    result['status'] = 'failed'
        except Exception as error:
            result = _submission_failure(error, stage)
        finally:
            close_error = _close_channel(channel)
        return {**_channel_result(result, close_error), 'submission_stage': stage,
                'target_submitted': False if stage == 'open_channel' else None if stage == 'exec_request' else True}

    def upload(self, source, destination, *, cancelled=None):
        with self._sftp() as sftp:
            files = []
            _upload(sftp, source, PurePosixPath(destination), source, cancelled, files)
        return {'status': 'succeeded', 'exit_code': 0, 'stdout': '', 'stderr': '',
                'cleanup_confirmed': True, 'remote_path': destination, 'files': files}

    def read_receipt(self, path):
        with self._sftp() as sftp:
            try:
                with sftp.open(path) as source:
                    return json.load(source)
            except FileNotFoundError:
                return None

    def inspect(self, path, *, cancelled=None):
        with self._sftp() as sftp:
            if cancelled and cancelled():
                raise InterruptedError('Inspection cancelled before reading the remote path.')
            stat = sftp.stat(path)
            import stat as modes
            entries = []
            if modes.S_ISDIR(stat.st_mode):
                entries = _list_entries(sftp, path, cancelled)
            body = {'path': path, 'bytes': stat.st_size, 'mode': stat.st_mode, 'entries': entries}
        return {'status': 'succeeded', 'exit_code': 0, 'cleanup_confirmed': True,
                'stdout': json.dumps(body, ensure_ascii=False), 'stderr': '', 'inspection': body}

    def read(self, path, offset=0, limit=65536, *, cancelled=None):
        body, data = self._file_page(path, offset, limit, cancelled, text=True)
        body.update(text=data.decode('utf-8', errors='replace'), encoding='utf-8, replacement on invalid bytes')
        return _read_result(body)

    def read_bytes(self, path, offset=0, limit=65536, *, cancelled=None):
        body, data = self._file_page(path, offset, limit, cancelled)
        body.update(data_base64=base64.b64encode(data).decode('ascii'), encoding='base64')
        return _read_result(body)

    def receive_artifact(self, path, expected_bytes, write, *, cancelled=None, max_bytes=None):
        """Stream one regular file to a host sink; return metadata, never its content."""
        with self._sftp() as sftp:
            _discard_symlinked_ancestors(sftp, path, cancelled)
            sftp._batch_write_sink = write
            digest, _received, size = self._receive_regular_file(
                sftp, path, expected_bytes, cancelled, max_bytes=max_bytes)
            sftp._batch_write_sink = None
        return {'status': 'succeeded', 'exit_code': 0, 'cleanup_confirmed': True,
                'stdout': '', 'stderr': '', 'bytes': size, 'sha256': digest.hexdigest()}

    def receive_artifact_batch(self, requests, receiver, *, cancelled=None, max_bytes=None):
        """Receive many regular files over one SFTP session; emit exact bytes to a host sink."""
        files, total = [], 0
        with self._sftp() as sftp:
            for index, request in enumerate(requests):
                _discard_symlinked_ancestors(sftp, request['path'], cancelled)
                digest, data, size = self._receive_regular_file(
                    sftp, request['path'], None, cancelled, max_bytes=max_bytes)
                receipt = {**request, 'index': index, 'bytes': size,
                           'sha256': digest.hexdigest()}
                receiver(receipt, data)
                files.append({key: receipt[key] for key in ('index', 'relative_path', 'path', 'bytes', 'sha256')})
                total += size
        return {'status': 'succeeded', 'exit_code': 0, 'cleanup_confirmed': True,
                'stdout': '', 'stderr': '', 'files': files, 'count': len(files), 'bytes': total}

    @staticmethod
    def _receive_regular_file(sftp, path, expected_bytes, cancelled, *, max_bytes=None):
        import hashlib
        import stat

        if expected_bytes is not None and (type(expected_bytes) is not int or expected_bytes < 1):
            raise ValueError('Expected artifact byte size must be a positive integer.')
        if max_bytes is not None and (type(max_bytes) is not int or max_bytes < 1):
            raise ValueError('Artifact size limit must be a positive integer.')
        digest, received, complete = hashlib.sha256(), 0, bytearray()
        sink = getattr(sftp, '_batch_write_sink', None)
        with sftp.open(path, 'rb') as source:
            before = source.stat()
            if not stat.S_ISREG(before.st_mode):
                raise ValueError('Artifact source must be a regular file.')
            if expected_bytes is not None and before.st_size != expected_bytes:
                raise ValueError('Source must be a regular file of the expected byte size.')
            size = expected_bytes if expected_bytes is not None else before.st_size
            if max_bytes is not None and size > max_bytes:
                raise ValueError(f'Artifact source exceeds its {max_bytes}-byte size limit.')
            while True:
                if cancelled and cancelled():
                    raise InterruptedError('Artifact reception cancelled.')
                # The initial stat is the bound even when the author supplied no byte count.
                data = source.read(min(65536, size - received + 1))
                if not data:
                    break
                received += len(data)
                if received > size:
                    raise ValueError('Source grew during artifact reception.')
                digest.update(data)
                if sink is None:
                    complete.extend(data)
                else:
                    sink(data)
            after = source.stat()
        if received != size or after.st_size != size or after.st_mtime != before.st_mtime:
            raise ValueError('Source changed during artifact reception.')
        return digest, bytes(complete), size

    def _file_page(self, path, offset, limit, cancelled, *, text=False):
        with self._sftp() as sftp:
            if cancelled and cancelled():
                raise InterruptedError('Remote file reading cancelled.')
            with sftp.open(path, 'rb') as source:
                size = source.stat().st_size
                source.seek(offset)
                data = source.read(limit)
                if text:
                    data = _text_page_bytes(source, data, offset, size, cancelled)
        return {'path': path, 'offset': offset, 'bytes': len(data), 'size': size,
                'next_offset': offset + len(data) if offset + len(data) < size else None}, data

    def material(self, path, member=None, offset=0, *, query=None, cancelled=None, on_output=None):
        from plumb.adapters.lab_material import inspect_material

        with self._sftp() as sftp:
            body = inspect_material(sftp, path, member=member, offset=offset, query=query,
                                    cancelled=cancelled, on_output=on_output)
        error = body.get('selection_error')
        return {'status': 'failed' if error else 'succeeded', 'exit_code': None if error else 0,
                'cleanup_confirmed': True, 'stdout': json.dumps(body, ensure_ascii=False),
                'stderr': '', 'material': body,
                **({'error': error['message'], 'code': error['code'], 'deterministic': True,
                    'validation': error} if error else {})}

    def _sftp(self):
        import paramiko

        channel = self.client.get_transport().open_session(timeout=15)
        try:
            channel.settimeout(15)
            _channel_request(channel, lambda: channel.invoke_subsystem('sftp'))
            return paramiko.SFTPClient(channel)
        except Exception:
            _close_channel(channel)
            raise


def _text_page_bytes(source, data, offset, size, cancelled):
    if not data and offset < size:
        raise OSError('Remote text page ended before its reported size.')
    decoder = codecs.getincrementaldecoder('utf-8')('replace')
    decoder.decode(data, final=offset + len(data) >= size)
    consumed = len(data) - len(decoder.getstate()[0])
    if consumed or not data:
        return data[:consumed]
    # Keep ordinary pages within their byte limit. Only an incomplete first
    # character needs extra bytes to avoid returning the same continuation forever.
    for _ in range(3):
        if cancelled and cancelled():
            raise InterruptedError('Remote file reading cancelled.')
        extra = source.read(1)
        if not extra:
            raise OSError('Remote text page ended before its reported size.')
        data += extra
        decoder.decode(extra, final=offset + len(data) >= size)
        consumed = len(data) - len(decoder.getstate()[0])
        if consumed:
            break
    return data[:consumed]


def _submission_failure(error, stage):
    # No exec was sent while opening the channel. This operation owns no
    # command process; it says nothing about previously deployed services.
    return {'status': 'failed', 'exit_code': None, 'stdout': '', 'stderr': '',
            'error': str(error), 'cleanup_confirmed': stage == 'open_channel',
            'cleanup_scope': 'command_process_group'}


def _close_channel(channel):
    if channel is None:
        return None
    try:
        channel.close()
    except Exception as error:
        return str(error)
    return None


def _channel_result(result, close_error):
    if close_error is None:
        return result
    # Channel teardown cannot erase an earlier failure or a final remote receipt.
    return {**result, 'status': 'failed' if result['status'] == 'succeeded' else result['status'],
            'error': result.get('error') or f'SSH channel close failed: {close_error}',
            'channel_close_error': close_error}


def _read_run(channel, cancelled, on_output, receipt_probe=None, execution_timeout_s=None):
    state = {'stdout': [], 'stderr': [], 'receipt': None, 'buffer': b'', 'pid': None,
             'decoders': {key: codecs.getincrementaldecoder('utf-8')('replace')
                          for key in ('stdout', 'stderr')}}
    try:
        return _read_frames(channel, state, cancelled, on_output, receipt_probe, execution_timeout_s)
    except Exception as error:
        # An interrupted SSH stream still has useful observations; probe any durable final receipt
        # before falling back to unknown cleanup (never marking output_complete or succeeded).
        state['transport_error'] = str(error)
        _recover_final_receipt(state, receipt_probe, 'transport_error')
        return _result(state)


def _read_frames(channel, state, cancelled, on_output, receipt_probe=None, execution_timeout_s=None):
    cancel_at = None
    deadline_at = (time.monotonic() + execution_timeout_s
                   if isinstance(execution_timeout_s, (int, float))
                   and not isinstance(execution_timeout_s, bool) and execution_timeout_s > 0 else None)
    if deadline_at is not None:
        state['execution_timeout_s'] = execution_timeout_s
    exit_observed_at = None
    next_receipt_probe = time.monotonic() + RECEIPT_STALL_SECONDS
    while True:
        activity = _drain(channel, state, on_output)
        if state['receipt'] is not None:
            return _result(state)
        now = time.monotonic()
        deadline_exceeded = deadline_at is not None and now >= deadline_at
        if (cancelled and cancelled() or deadline_exceeded) and cancel_at is None:
            channel.sendall('{"cancel":true}\n')
            cancel_at = time.monotonic()
            if deadline_exceeded:
                state['execution_deadline_exceeded'] = True
        if cancel_at is not None and time.monotonic() - cancel_at > REMOTE_CANCELLATION_GRACE_SECONDS:
            if not _recover_final_receipt(state, receipt_probe, 'cancel'):
                state['stderr'].append('Remote cancellation has no confirmed cleanup receipt.')
            return _result(state)
        if activity:
            next_receipt_probe = now + RECEIPT_STALL_SECONDS
        elif receipt_probe is not None and now >= next_receipt_probe:
            next_receipt_probe = now + RECEIPT_PROBE_INTERVAL_SECONDS
            if _recover_final_receipt(state, receipt_probe, 'stall'):
                return _result(state)
        if channel.exit_status_ready():
            # Paramiko can report exit before buffered stream frames become recv-ready.
            # Keep draining briefly; only then probe the final receipt or preserve the
            # existing missing-receipt failure for a genuinely incomplete execution.
            if exit_observed_at is None:
                exit_observed_at = now
            if (not channel.recv_ready() and not channel.recv_stderr_ready()
                    and now - exit_observed_at >= RECEIPT_DRAIN_AFTER_EXIT_SECONDS):
                _recover_final_receipt(state, receipt_probe, 'exit')
                return _result(state)
        time.sleep(0.01)


def _recover_final_receipt(state, probe, reason):
    if probe is None:
        return False
    try:
        receipt = probe()
    except Exception as error:
        state.setdefault('receipt_probe_errors', []).append(str(error))
        return False
    if receipt is None:
        return False
    # A durable receipt proves command cleanup, not that every output frame reached us.
    state['receipt'] = receipt
    state['receipt_recovery'] = reason
    return True


def _append_captured(state, kind, text, on_output=None):
    if not text:
        return
    caps = state.setdefault('_stream_caps', {})
    tracker = caps.setdefault(kind, {'head_chars': 0, 'after_head_chars': 0, 'tail': []})
    head_limit = MAX_CAPTURED_HEAD_CHARS
    tail_limit = MAX_CAPTURED_TAIL_CHARS
    if tracker['head_chars'] < head_limit:
        take = min(len(text), head_limit - tracker['head_chars'])
        head_piece = text[:take]
        state[kind].append(head_piece)
        tracker['head_chars'] += take
        if on_output:
            on_output(kind, head_piece)
        overflow = text[take:]
    else:
        overflow = text
    if overflow:
        tracker['after_head_chars'] += len(overflow)
        if tail_limit > 0:
            if len(overflow) >= tail_limit:
                tracker['tail'] = [overflow[-tail_limit:]]
                tracker['tail_chars'] = tail_limit
            else:
                tracker['tail'].append(overflow)
                tracker['tail_chars'] = tracker.get('tail_chars', 0) + len(overflow)
                while tracker['tail_chars'] > tail_limit and tracker['tail']:
                    excess = tracker['tail_chars'] - tail_limit
                    first = tracker['tail'][0]
                    if len(first) <= excess:
                        tracker['tail'].pop(0)
                        tracker['tail_chars'] -= len(first)
                    else:
                        tracker['tail'][0] = first[excess:]
                        tracker['tail_chars'] -= excess


def _finalize_captured(state, kind):
    caps = state.get('_stream_caps') or {}
    tracker = caps.get(kind)
    if not tracker or tracker['after_head_chars'] == 0:
        return ''.join(state[kind])
    tail_text = ''.join(tracker['tail'])
    omitted = tracker['after_head_chars'] - len(tail_text)
    if omitted > 0:
        total = tracker['head_chars'] + tracker['after_head_chars']
        notice = (
            f'\n[... plumb: truncated {omitted} middle chars of {kind} on local receiver '
            f'({total} chars total; kept first {tracker["head_chars"]} + last {len(tail_text)} chars) ...]\n'
        )
        return ''.join(state[kind]) + notice + tail_text
    return ''.join(state[kind]) + tail_text


def _drain(channel, state, on_output):
    activity = False
    for _ in range(16):
        if not channel.recv_ready():
            break
        activity = True
        state['buffer'] += channel.recv(65536)
        while b'\n' in state['buffer']:
            line, state['buffer'] = state['buffer'].split(b'\n', 1)
            _frame(json.loads(line), state, on_output)
    for _ in range(16):
        if not channel.recv_stderr_ready():
            break
        activity = True
        text = channel.recv_stderr(65536).decode('utf-8', errors='replace')
        _append_captured(state, 'stderr', text, on_output)
    return activity


def _frame(frame, state, on_output):
    kind = frame['event']
    if kind in ('stdout', 'stderr'):
        text = state['decoders'][kind].decode(base64.b64decode(frame['data']))
        _append_captured(state, kind, text, on_output)
    elif kind == 'started':
        state['pid'] = frame['pid']
    elif kind in ('finished', 'failed'):
        state['receipt'] = frame


def _result(state):
    for kind, decoder in state['decoders'].items():
        tail_piece = decoder.decode(b'', final=True)
        if tail_piece:
            _append_captured(state, kind, tail_piece)
    receipt = state['receipt'] or {}
    status = 'cancelled' if receipt.get('cancelled') else 'failed'
    if (not receipt.get('cancelled') and receipt.get('exit_code') == 0
            and receipt.get('cleanup_confirmed') and not receipt.get('error')
            and not state.get('transport_error')):
        status = 'succeeded'
    deadline_exceeded = bool(state.get('execution_deadline_exceeded'))
    timed_out = bool(receipt.get('timed_out') or deadline_exceeded)
    missing_receipt_error = (None if receipt else 'Remote execution receipt is missing.')
    if timed_out:
        # A late final receipt can prove cleanup, but cannot undo an expired call window.
        status = 'failed'
        missing_receipt_error = 'Remote execution exceeded its execution deadline.'
    return {'status': status, 'exit_code': receipt.get('exit_code'), 'pid': state['pid'],
            'stdout': _finalize_captured(state, 'stdout'), 'stderr': _finalize_captured(state, 'stderr'),
            'cleanup_confirmed': receipt.get('cleanup_confirmed', False),
            'error': state.get('transport_error') or receipt.get('error') or missing_receipt_error,
            'cleanup_scope': 'command_process_group', 'runner_receipt': receipt,
            'output_complete': (
                bool(receipt and receipt.get('cleanup_confirmed') is True
                     and not receipt.get('reconciled_after_unconfirmed_finish'))
                and not state.get('receipt_recovery')
                and not state.get('transport_error')
            ),
            'receipt_recovered_after_stall': state.get('receipt_recovery') == 'stall',
            'receipt_recovered_after_exit': state.get('receipt_recovery') == 'exit',
            'receipt_recovered_after_cancel': state.get('receipt_recovery') == 'cancel',
            'receipt_recovered_after_transport_error': state.get('receipt_recovery') == 'transport_error',
            **({'cleanup_paths_removed': receipt['cleanup_paths_removed']}
               if 'cleanup_paths_removed' in receipt else {}),
            **({'cleanup_paths_errors': receipt['cleanup_paths_errors']}
               if 'cleanup_paths_errors' in receipt else {}),
            **({'cleanup_elapsed_s': receipt['cleanup_elapsed_s']}
               if 'cleanup_elapsed_s' in receipt else {}),
            **({'timed_out': True,
                'error_code': receipt.get('error_code') or 'command_timeout',
                'timeout_source': (receipt.get('timeout_source')
                                   or ('remote_command_timeout' if receipt.get('timed_out')
                                       else 'ssh_deadline_exceeded')),
                'effective_execution_timeout_s': receipt.get('effective_execution_timeout_s',
                                                            state.get('execution_timeout_s')),
                'elapsed_s': receipt.get('elapsed_s')} if timed_out else {})}


def _runner_envelope(path, runtime=None):
    return {'runner_protocol': RUNNER_PROTOCOL, 'operation_id': PurePosixPath(path).stem,
            'receipt_path': path, 'runtime': runtime}


def _runner_command(python, envelope):
    source = _RUNNER.read_text()
    argv = [python, '-u', '-c', source]
    return shlex.join([*argv, json.dumps(envelope)] if envelope else argv)


def _read_result(body):
    return {'status': 'succeeded', 'exit_code': 0, 'cleanup_confirmed': True,
            'stdout': json.dumps(body, ensure_ascii=False), 'stderr': '', 'document': body}


def _exec_command(channel, command):
    _channel_request(channel, lambda: channel.exec_command(command))


def _channel_request(channel, action):
    channel.settimeout(CHANNEL_REQUEST_TIMEOUT)
    complete, errors = threading.Event(), []
    def request():
        try:
            action()
        except Exception as error:
            errors.append(error)
        finally:
            complete.set()
    worker = threading.Thread(target=request, daemon=True)
    worker.start()
    if not complete.wait(CHANNEL_REQUEST_TIMEOUT):
        close_error = _close_channel(channel)
        worker.join(timeout=2)
        message = f'SSH command/subsystem request did not acknowledge within {CHANNEL_REQUEST_TIMEOUT:g} seconds.'
        if close_error is not None:
            message += f' Channel close also failed: {close_error}'
        raise TimeoutError(message)
    if errors:
        raise errors[0]


def _read_bootstrap(channel, cancelled, on_output):
    output = {'stdout': [], 'stderr': []}
    while True:
        _drain_bootstrap(channel, output, on_output)
        if cancelled and cancelled():
            return {'status': 'cancelled', 'exit_code': None, 'cleanup_confirmed': False,
                    **{key: ''.join(value) for key, value in output.items()}}
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            code = channel.recv_exit_status()
            return {'status': 'succeeded' if code == 0 else 'failed', 'exit_code': code,
                    'cleanup_confirmed': False,
                    **{key: ''.join(value) for key, value in output.items()}}
        time.sleep(0.01)


def _drain_bootstrap(channel, output, on_output):
    for kind, ready, receive in (('stdout', channel.recv_ready, channel.recv),
                                 ('stderr', channel.recv_stderr_ready, channel.recv_stderr)):
        for _ in range(16):
            if not ready():
                break
            text = receive(65536).decode('utf-8', errors='replace')
            output[kind].append(text)
            if on_output:
                on_output(kind, text)



def _session_check_root(path):
    parts = PurePosixPath(path).parts
    for index in range(len(parts) - 2, 0, -1):
        if parts[index] == 'sessions' and index + 1 < len(parts):
            return PurePosixPath(*parts[:index + 2])
    return PurePosixPath('/')


def _discard_symlinked_ancestors(sftp, path, cancelled=None, *, root=None):
    import stat

    target = PurePosixPath(path)
    base = PurePosixPath(root) if root is not None else _session_check_root(target)
    if base != PurePosixPath('/') and target.is_relative_to(base):
        current = base
        rel_parts = target.relative_to(base).parts
    else:
        current = PurePosixPath('/')
        rel_parts = target.parts[1:]
    for part in rel_parts:
        if cancelled and cancelled():
            raise InterruptedError('Artifact reception cancelled.')
        current /= part
        if stat.S_ISLNK(sftp.lstat(str(current)).st_mode):
            raise ValueError('Artifact reception cannot follow symlinks.')

def _mkdirs(sftp, destination):
    current = PurePosixPath('/')
    for part in destination.parts[1:]:
        current /= part
        try:
            sftp.stat(str(current))
        except FileNotFoundError:
            sftp.mkdir(str(current))


def _list_entries(sftp, path, cancelled):
    entries = []
    for row in sftp.listdir_iter(path, read_aheads=1):
        if cancelled and cancelled():
            raise InterruptedError('Inspection cancelled during remote directory enumeration.')
        entries.append({'name': row.filename, 'bytes': row.st_size, 'mode': row.st_mode})
    return entries


def _upload(sftp, source, destination, root, cancelled, files):
    if cancelled and cancelled():
        raise InterruptedError('Upload cancelled; already uploaded files remain in the task directory.')
    _mkdirs(sftp, destination.parent)
    if source.is_symlink():
        target = source.resolve(strict=True)
        if not target.is_relative_to(root):
            raise ValueError('An upload symlink points outside the authorized input directory.')
        sftp.symlink(os.path.relpath(target, source.parent), str(destination))
        return
    if source.is_dir():
        _mkdirs(sftp, destination)
        for child in sorted(source.iterdir()):
            _upload(sftp, child, destination / child.name, root, cancelled, files)
        return
    if not source.is_file():
        raise ValueError('Upload contains a nonregular file.')
    def progress(_sent, _total):
        if cancelled and cancelled():
            raise InterruptedError('Upload cancelled; partial remote input remains.')
    sftp.put(str(source), str(destination), callback=progress)
    sftp.chmod(str(destination), source.stat().st_mode & 0o777)
    files.append({'path': str(destination), 'bytes': source.stat().st_size})


def _node_pool_key(node):
    if node is None:
        return None
    auth = getattr(node, 'auth', None)
    raw_password = getattr(auth, 'password', None)
    pw_digest = (
        hashlib.sha256(raw_password.encode('utf-8')).hexdigest()
        if isinstance(raw_password, str) else None
    )
    identity_file = getattr(auth, 'identity_file', None)
    proxy_key = _node_pool_key(getattr(node, 'proxy', None))
    return (
        getattr(node, 'host', ''),
        getattr(node, 'port', 22),
        getattr(node, 'user', ''),
        pw_digest,
        identity_file,
        proxy_key,
    )


def _client_alive(client, proxy_clients=()) -> bool:
    if client is None:
        return False
    try:
        transport = client.get_transport()
        if transport is None or not transport.is_active():
            return False
        for pclient in proxy_clients:
            ptransport = pclient.get_transport()
            if ptransport is None or not ptransport.is_active():
                return False
    except Exception:
        return False
    return True


def _close_clients(client, proxy_clients=()) -> None:
    if client is not None:
        try:
            client.close()
        except Exception:
            pass
    for pclient in proxy_clients:
        try:
            pclient.close()
        except Exception:
            pass


class _PooledConnection:
    __slots__ = ('client', 'proxy_clients', 'active_channels', 'last_used', 'broken')

    def __init__(self, client, proxy_clients):
        self.client = client
        self.proxy_clients = tuple(proxy_clients)
        self.active_channels = 1
        self.last_used = time.monotonic()
        self.broken = False


_NON_TRANSPORT_EXCEPTIONS = (
    FileNotFoundError,
    PermissionError,
    ValueError,
    InterruptedError,
    IsADirectoryError,
    NotADirectoryError,
)
SSH_POOL_MAX_IDLE_PER_KEY = 2


class SSHConnectionPool:
    """Thread-safe Paramiko transport pool multiplexing channels per node without weakening isolation.

    Each lab operation still runs in its own SSH channel, remote process group, receipt lock,
    and cleanup_confirmed verification; pooling only removes redundant TCP + SSH + ProxyJump
    handshakes across dozens of sequential/parallel calls during deployment and extraction.
    """

    def __init__(
        self,
        *,
        idle_ttl_s: float = SSH_POOL_IDLE_TTL_SECONDS,
        max_channels_per_conn: int = SSH_POOL_MAX_CHANNELS_PER_CONN,
        max_idle_per_key: int = SSH_POOL_MAX_IDLE_PER_KEY,
    ):
        self._lock = threading.Lock()
        self._buckets: dict[tuple, list[_PooledConnection]] = {}
        self._idle_ttl_s = idle_ttl_s
        self._max_channels = max_channels_per_conn
        self._max_idle_per_key = max_idle_per_key

    def acquire(self, node, connector, *, force_fresh: bool = False) -> tuple[tuple, _PooledConnection, bool]:
        key = _node_pool_key(node)
        now = time.monotonic()
        to_close: list[_PooledConnection] = []
        reused_entry = None
        with self._lock:
            self._prune_locked(now, to_close)
            if not force_fresh:
                bucket = self._buckets.get(key) or []
                for entry in bucket:
                    if (
                        not entry.broken
                        and entry.active_channels < self._max_channels
                        and _client_alive(entry.client, entry.proxy_clients)
                    ):
                        entry.active_channels += 1
                        entry.last_used = now
                        reused_entry = entry
                        break
        for dead in to_close:
            _close_clients(dead.client, dead.proxy_clients)
        if reused_entry is not None:
            return key, reused_entry, True

        client, proxy_clients = connector(node)
        for conn in (client, *proxy_clients):
            try:
                transport = conn.get_transport()
                if transport is not None:
                    transport.set_keepalive(SSH_POOL_KEEPALIVE_SECONDS)
            except Exception:
                pass
        entry = _PooledConnection(client, proxy_clients)
        with self._lock:
            self._buckets.setdefault(key, []).append(entry)
        return key, entry, False

    def release(self, key, entry: _PooledConnection, *, broken: bool = False) -> None:
        to_close: list[_PooledConnection] = []
        with self._lock:
            entry.active_channels = max(0, entry.active_channels - 1)
            entry.last_used = time.monotonic()
            if broken or entry.broken or not _client_alive(entry.client, entry.proxy_clients):
                entry.broken = True
                if entry.active_channels == 0:
                    bucket = self._buckets.get(key)
                    if bucket and entry in bucket:
                        bucket.remove(entry)
                        if not bucket:
                            self._buckets.pop(key, None)
                    to_close.append(entry)
            elif entry.active_channels == 0:
                bucket = self._buckets.get(key) or []
                idle = [row for row in bucket if row.active_channels == 0 and not row.broken]
                if len(idle) > self._max_idle_per_key:
                    idle.sort(key=lambda row: row.last_used)
                    for extra in idle[:-self._max_idle_per_key]:
                        if extra in bucket:
                            bucket.remove(extra)
                            to_close.append(extra)
                    if not bucket:
                        self._buckets.pop(key, None)
        for dead in to_close:
            _close_clients(dead.client, dead.proxy_clients)

    def _prune_locked(self, now: float, to_close: list[_PooledConnection]) -> None:
        for key in list(self._buckets):
            bucket = self._buckets[key]
            kept: list[_PooledConnection] = []
            for entry in bucket:
                idle_expired = entry.active_channels == 0 and (now - entry.last_used) >= self._idle_ttl_s
                dead = entry.active_channels == 0 and (
                    entry.broken or not _client_alive(entry.client, entry.proxy_clients)
                )
                if idle_expired or dead:
                    to_close.append(entry)
                else:
                    kept.append(entry)
            if kept:
                self._buckets[key] = kept
            else:
                self._buckets.pop(key, None)

    def close_all(self) -> None:
        to_close: list[_PooledConnection] = []
        with self._lock:
            for key in list(self._buckets):
                bucket = self._buckets[key]
                still_active: list[_PooledConnection] = []
                for entry in bucket:
                    entry.broken = True
                    if entry.active_channels == 0:
                        to_close.append(entry)
                    else:
                        still_active.append(entry)
                if still_active:
                    self._buckets[key] = still_active
                else:
                    self._buckets.pop(key, None)
        for entry in to_close:
            _close_clients(entry.client, entry.proxy_clients)


_SSH_POOL = SSHConnectionPool()
atexit.register(_SSH_POOL.close_all)


def close_ssh_pool() -> None:
    _SSH_POOL.close_all()


class _PooledSSHLab(SSHLab):
    """SSHLab variant backed by ``SSHConnectionPool`` with automatic stale-channel recovery."""

    runner_protocol = RUNNER_PROTOCOL

    def __init__(self, node, *, pool: SSHConnectionPool = _SSH_POOL):
        super().__init__(node)
        self._pool = pool
        self._pool_key = None
        self._pool_entry = None
        self._reused_from_pool = False
        self._broken = False

    def __enter__(self):
        key, entry, reused = self._pool.acquire(self.node, self._connect_path)
        self._pool_key = key
        self._pool_entry = entry
        self._reused_from_pool = reused
        self._broken = False
        self.client = entry.client
        self.proxy_clients = entry.proxy_clients
        self.proxy_client = entry.proxy_clients[0] if entry.proxy_clients else None
        return self

    def __exit__(self, exc_type, _exc_val, _exc_tb):
        if self._pool_entry is not None:
            is_transport_error = exc_type is not None and not issubclass(exc_type, _NON_TRANSPORT_EXCEPTIONS)
            broken = self._broken or is_transport_error
            self._pool.release(self._pool_key, self._pool_entry, broken=broken)
            self._pool_entry = None
            self.client = None
            self.proxy_clients = ()
            self.proxy_client = None

    def _reconnect_fresh(self) -> None:
        if self._pool_entry is not None:
            self._pool.release(self._pool_key, self._pool_entry, broken=True)
            self._pool_entry = None
        key, entry, reused = self._pool.acquire(self.node, self._connect_path, force_fresh=True)
        self._pool_key = key
        self._pool_entry = entry
        self._reused_from_pool = reused
        self._broken = False
        self.client = entry.client
        self.proxy_clients = entry.proxy_clients
        self.proxy_client = entry.proxy_clients[0] if entry.proxy_clients else None

    def run(self, command, cwd, *, receipt_path=None, cancelled=None, on_output=None,
            runtime=None, source_read=None, execution_timeout_s=None, cleanup_paths=None):
        result = super().run(
            command, cwd, receipt_path=receipt_path, cancelled=cancelled, on_output=on_output,
            runtime=runtime, source_read=source_read, execution_timeout_s=execution_timeout_s,
            cleanup_paths=cleanup_paths,
        )
        # If a pooled transport died before exec_command was sent (open_channel, target_submitted=False),
        # transparently open a guaranteed-fresh transport and retry once cleanly.
        if (
            self._reused_from_pool
            and result.get('status') == 'failed'
            and result.get('submission_stage') == 'open_channel'
            and result.get('target_submitted') is False
        ):
            self._reconnect_fresh()
            result = super().run(
                command, cwd, receipt_path=receipt_path, cancelled=cancelled, on_output=on_output,
                runtime=runtime, source_read=source_read, execution_timeout_s=execution_timeout_s,
                cleanup_paths=cleanup_paths,
            )
        if result.get('submission_stage') in ('open_channel', 'exec_request') or result.get('channel_close_error'):
            self._broken = True
        return result

    def bootstrap(self, *, receipt_path, cancelled=None, on_output=None):
        result = super().bootstrap(receipt_path=receipt_path, cancelled=cancelled, on_output=on_output)
        if (
            self._reused_from_pool
            and result.get('status') == 'failed'
            and result.get('submission_stage') == 'open_channel'
            and result.get('target_submitted') is False
        ):
            self._reconnect_fresh()
            result = super().bootstrap(receipt_path=receipt_path, cancelled=cancelled, on_output=on_output)
        if result.get('submission_stage') in ('open_channel', 'exec_request') or result.get('channel_close_error'):
            self._broken = True
        return result

    def reconcile_receipt(self, path):
        try:
            return super().reconcile_receipt(path)
        except Exception:
            self._reconnect_fresh()
            try:
                return super().reconcile_receipt(path)
            except Exception:
                self._broken = True
                raise

    def _sftp(self):
        try:
            return super()._sftp()
        except Exception:
            self._reconnect_fresh()
            try:
                return super()._sftp()
            except Exception:
                self._broken = True
                raise


def pooled_ssh_transport(node, *, pool: SSHConnectionPool = _SSH_POOL) -> _PooledSSHLab:
    return _PooledSSHLab(node, pool=pool)
