"""Owned app-server process and newline JSON-RPC transport; no model policy lives here."""

import io
import json
import os
import queue
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from plumb.executor.codex import CodexError, _signal_group, _wait_for_group
from plumb.executor.codex_environment import reconcile_shadow_auth_on_close
from plumb.executor.events import flush_publishers
from plumb.executor.host_calls import subprocess_environment


class RpcError(CodexError):
    def __init__(self, method, body):
        super().__init__(f'Codex app-server {method}: {body.get("message", body)}')
        self.body = body


class AppServerTransport:
    def __init__(self, args, request, *, codex_home=None, isolated_codex_home=None,
                 codex_home_info=None, runtime_dir=None):
        self.request = request
        self.codex_home = Path(codex_home).resolve() if codex_home is not None else None
        self.isolated_codex_home = (Path(isolated_codex_home).resolve()
                                    if isolated_codex_home is not None else None)
        self.codex_home_info = dict(codex_home_info) if codex_home_info else None
        self.runtime_dir = Path(runtime_dir).resolve() if runtime_dir is not None else None
        self.oauth_refresh_isolated = False
        self.isolation_breach = None
        self.messages = queue.Queue()
        self.stdout = []
        self.stderr = []
        self._next_id = 0
        self.process = None
        self.readers = []
        self.args = args
        self.forced_shutdown = False
        self.started_at = None
        self.before_cleanup_exit_code = None
        self.cleanup_signals = []
        self._io_lock = threading.Lock()
        self._io = {name: {'bytes': 0, 'eof': False, 'first_receive_s': None}
                    for name in ('stdout', 'stderr')}
        self.reader_errors = {}
        self._watched_responses = {}
        self._completed_turns = {}
        self.last_stdout_monotonic = None
        self._cleanup_confirmed = False

    def start(self):
        descriptor = self.request.resource_lock_fd
        command = (sys.executable, str(Path(__file__).with_name('app_server_guard.py')),
                   str(descriptor if descriptor is not None else -1), *self.args)
        self.started_at = time.monotonic()
        self.process = subprocess.Popen(
            command, cwd=self.request.session_dir, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            env=subprocess_environment(self.request, codex_home=self.codex_home),
            pass_fds=(descriptor,) if descriptor is not None else ())
        self._start_reader(self.process.stdout, self.stdout, True)
        self._start_reader(self.process.stderr, self.stderr, False)
        from plumb.persistence.session_runtime import _process_identity
        identity = _process_identity(self.process.pid)
        spawned_frame = {'phase': 'spawned', 'process_group': self.process.pid, 'wall': time.time(),
                         **({'process_identity': identity} if identity else {})}
        if self.codex_home_info:
            spawned_frame['codex_home_mode'] = self.codex_home_info.get('mode')
        self.publish(spawned_frame)
        self.write({'parent_pid': os.getpid()})

    def _start_reader(self, stream, capture, rpc):
        reader = threading.Thread(target=self._read, args=(stream, capture, rpc), daemon=True)
        self.readers.append(reader)
        reader.start()

    def _read(self, stream, capture, rpc):
        name, pending = 'stdout' if rpc else 'stderr', b''
        try:
            while chunk := os.read(stream.fileno(), 65536):
                self._capture(name, capture, chunk)
                if not rpc:
                    continue
                pending += chunk
                while b'\n' in pending:
                    line, pending = pending.split(b'\n', 1)
                    self._enqueue(line)
            with self._io_lock:
                self._io[name]['eof'] = True
            if rpc and pending:
                self._enqueue(pending)
        except OSError as error:
            with self._io_lock:
                self.reader_errors[name] = str(error)
            self.messages.put(CodexError(f'Codex app-server {name} reader failed: {error}',
                                        diagnostics={'error_kind': 'transport_read_error'}))
        finally:
            if rpc:
                self.messages.put(None)
            stream.close()

    def _capture(self, name, capture, chunk):
        now = time.monotonic()
        with self._io_lock:
            capture.append(chunk)
            state = self._io[name]
            state['bytes'] += len(chunk)
            if state['first_receive_s'] is None:
                state['first_receive_s'] = now - self.started_at
            if name == 'stdout' and chunk:
                self.last_stdout_monotonic = now

    def last_activity_monotonic(self):
        with self._io_lock:
            return self.last_stdout_monotonic

    def _enqueue(self, line):
        # Timestamp watched replies and turn completions before FIFO consumption can be
        # delayed by host work. The reader never applies notifications, executes tools or
        # publishes receipts.
        with self._io_lock:
            self._remember_response(line)
            self._remember_turn_completion(line)
            self.messages.put(line)

    def _remember_turn_completion(self, line):
        if not isinstance(line, (bytes, bytearray)) or b'turn/completed' not in line:
            return
        received_at = time.monotonic()
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return  # receive() retains ordered protocol validation.
        if not isinstance(message, dict) or message.get('method') != 'turn/completed':
            return
        params = message.get('params')
        if not isinstance(params, dict):
            return
        thread_id = params.get('threadId')
        turn = params.get('turn')
        # Align strictly with Notification.turn_id: explicit turnId: null must NOT fall back to turn.id.
        if 'turnId' in params:
            turn_id = params['turnId']
        else:
            turn_id = turn.get('id') if isinstance(turn, dict) else None
        status = turn.get('status') if isinstance(turn, dict) else None
        if isinstance(thread_id, str) and thread_id and isinstance(turn_id, str) and turn_id:
            self._completed_turns.setdefault((thread_id, turn_id), (received_at, status))

    def turn_deadline_state(self, thread_id, turn_id, deadline):
        """Return ``(completed_at, expired)`` atomically under the reader lock.

        A ``turn/completed`` notification that arrived at or before ``deadline`` is timely
        even if FIFO consumption lagged behind; one arriving strictly after ``deadline``
        remains expired.
        """
        with self._io_lock:
            entry = self._completed_turns.get((thread_id, turn_id)) if thread_id and turn_id else None
            completed_at = entry[0] if entry is not None else None
            if deadline is None:
                return completed_at, False
            if completed_at is not None and completed_at <= deadline:
                return completed_at, False
            expired = time.monotonic() >= deadline and (completed_at is None or completed_at > deadline)
            return completed_at, expired

    def has_pending_messages(self):
        return not self.messages.empty()

    def _remember_response(self, line):
        if not self._watched_responses:
            return
        received_at = time.monotonic()
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return  # receive() retains ordered protocol validation.
        if not isinstance(message, dict) or 'method' in message:
            return
        identifier = message.get('id')
        if (isinstance(identifier, (str, int)) and identifier in self._watched_responses
                and self._watched_responses[identifier] is None):
            self._watched_responses[identifier] = received_at

    def response_deadline(self, identifier, deadline):
        # Registration, arrival and expiry share a lock: a boundary race cannot turn
        # a timely recorded reply into a missing one, or a late reply into an ACK.
        with self._io_lock:
            received_at = self._watched_responses[identifier]
            expired = time.monotonic() >= deadline and (received_at is None or received_at > deadline)
            return received_at, expired

    def forget_response(self, identifier):
        with self._io_lock:
            del self._watched_responses[identifier]

    def write(self, body, *, timeout: float = 30.0):
        payload = json.dumps(body, ensure_ascii=False).encode() + b'\n'
        stdin = self.process.stdin
        try:
            fd = stdin.fileno()
        except (AttributeError, ValueError, io.UnsupportedOperation, OSError):
            fd = None
        try:
            if fd is None:
                stdin.write(payload)
                stdin.flush()
                return
            stdin.flush()
            deadline = time.monotonic() + max(0.5, float(timeout))
            os.set_blocking(fd, False)
            view = memoryview(payload)
            while view:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CodexError(f'Codex app-server input stream stalled for {timeout:.1f}s')
                _, ready, _ = select.select([], [fd], [], min(0.25, remaining))
                if not ready:
                    continue
                try:
                    written = os.write(fd, view)
                except BlockingIOError:
                    continue
                if written <= 0:
                    raise BrokenPipeError('Codex app-server closed stdin')
                view = view[written:]
        except CodexError:
            raise
        except (BrokenPipeError, OSError) as error:
            raise CodexError('Codex app-server closed its input stream') from error

    def send(self, method, params, *, watch_response=False):
        self._next_id += 1
        if watch_response:
            with self._io_lock:
                self._watched_responses[self._next_id] = None
        try:
            self.write({'id': self._next_id, 'method': method, 'params': params})
        except Exception:
            if watch_response:
                self.forget_response(self._next_id)
            raise
        return self._next_id

    def _flush_publishers(self, *, only_if_due: bool = False):
        publish_runtime = getattr(self.request, 'publish_runtime', None)
        if publish_runtime is None:
            return
        try:
            flush_publishers(publish_runtime, only_if_due=only_if_due)
        except Exception:
            pass

    def _decode_line(self, line):
        if line is None:
            self._flush_publishers()
            raise CodexError('Codex app-server closed before the requested operation completed')
        if isinstance(line, CodexError):
            self._flush_publishers()
            raise line
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            self._flush_publishers()
            raise CodexError('Codex app-server emitted invalid JSON-RPC') from error
        if not isinstance(message, dict):
            self._flush_publishers()
            raise CodexError('Codex app-server emitted a non-object JSON-RPC message')
        return message

    def receive(self, timeout=0.05):
        try:
            line = self.messages.get(timeout=timeout)
        except queue.Empty:
            self._flush_publishers(only_if_due=True)
            return None
        return self._decode_line(line)

    def receive_nowait(self):
        try:
            line = self.messages.get_nowait()
        except queue.Empty:
            return None
        return self._decode_line(line)

    def publish(self, frame):
        if self.request.publish_runtime is not None:
            return self.request.publish_runtime(frame)

    @property
    def raw(self):
        return b''.join(self.stdout).decode('utf-8', 'replace')

    @property
    def diagnostics(self):
        with self._io_lock:
            io_state = {name: dict(values) for name, values in self._io.items()}
            errors = dict(self.reader_errors)
            completed_turns = len(self._completed_turns)
        result = {'transport': 'app-server', 'process_started': self.process is not None,
                  'exit_code': self.process.returncode if self.process else None,
                  'before_cleanup_exit_code': self.before_cleanup_exit_code,
                  'forced_shutdown': self.forced_shutdown, 'cleanup_signals': list(self.cleanup_signals),
                  'local_process_cleanup_confirmed': bool(self._cleanup_confirmed),
                  'queue_depth': self.messages.qsize(), 'completed_turns_observed': completed_turns,
                  'io': io_state, 'reader_errors': errors,
                  'stderr': b''.join(self.stderr).decode('utf-8', 'replace')}
        if self.codex_home_info:
            result['codex_home_mode'] = self.codex_home_info.get('mode')
        if self.oauth_refresh_isolated:
            result['oauth_refresh_isolated'] = True
        if self.isolation_breach is not None:
            result['codex_home_isolation_breached'] = dict(self.isolation_breach)
        return result

    def close(self, *, fast_abort: bool = False):
        if self.process is None:
            self._flush_publishers()
            return
        cleanup = False
        failure = {}
        try:
            self._close_group(fast_abort=fast_abort)
            cleanup = True
        except CodexError as error:
            failure = {**error.diagnostics, 'cleanup_error': str(error)}
            raise
        finally:
            self._cleanup_confirmed = bool(cleanup)
            if cleanup and self.isolated_codex_home is not None:
                try:
                    if reconcile_shadow_auth_on_close(self.isolated_codex_home):
                        self.oauth_refresh_isolated = True
                except OSError:
                    pass
            if cleanup and self._should_prune_unisolated_state_cache():
                self._prune_state_cache_dir()
            for reader in self.readers:
                reader.join(timeout=0.5)
            self._flush_publishers()
            try:
                self.publish({**failure, 'phase': 'finished', 'process_group': self.process.pid,
                              'cleanup_confirmed': cleanup, **self.diagnostics})
            except Exception as error:
                # Reporting failure cannot erase the cleanup observation already made above.
                raise CodexError('Could not publish app-server cleanup receipt: ' + str(error),
                    cleanup_confirmed=cleanup, diagnostics={**failure,
                        'error_kind': 'runtime_receipt_error', 'publication_phase': 'finished'}) from error

    def _should_prune_unisolated_state_cache(self):
        if self.runtime_dir is None:
            return False
        if self.isolation_breach is not None:
            return True
        return bool(self.codex_home_info and not self.codex_home_info.get('isolated', True))

    def _prune_state_cache_dir(self):
        # When rollouts live in host CODEX_HOME (keyring fallback or wrapper override),
        # state_5.sqlite inside .codex-runtime/state is pure disposable backfill cache.
        state_dir = self.runtime_dir / 'state'
        if (self.runtime_dir.name == '.codex-runtime'
                and not self.runtime_dir.is_symlink()
                and state_dir.is_dir()
                and not state_dir.is_symlink()):
            try:
                shutil.rmtree(state_dir)
            except OSError:
                pass

    def _close_group(self, *, fast_abort: bool = False):
        self.before_cleanup_exit_code = self.process.poll()
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass  # The server may already have closed its read end after a protocol error.
        eof_grace_s = 0.05 if fast_abort else 1.5
        term_grace_s = 0.35 if fast_abort else 1.5
        if _wait_for_group(self.process, eof_grace_s):
            return
        self.forced_shutdown = True
        self.cleanup_signals.append('SIGTERM')
        _signal_group(self.process, signal.SIGTERM)
        if _wait_for_group(self.process, term_grace_s):
            return
        self.cleanup_signals.append('SIGKILL')
        _signal_group(self.process, signal.SIGKILL)
        if not _wait_for_group(self.process, 2.0):
            raise CodexError('Could not confirm app-server process cleanup', cleanup_confirmed=False)
