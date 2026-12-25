"""Local Docker container lab transport driving ``lab_runner.py`` (``lab-runner/v2``).

Preserves 100% of Plumb's durable cleanup-confirmation redlines (exact ``lab-runner/v2`` receipt
matching, ``O_NOFOLLOW`` host-volume boundary checks, and container-scoped symlink isolation).
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import select
import shutil
import stat
import subprocess
import time
from types import SimpleNamespace

from plumb.adapters.lab_bootstrap import bootstrap_command
from plumb.adapters.lab_common import (
    MAX_RUNNER_RECEIPT_BYTES,
    RUNNER_PROTOCOL,
    _read_result,
    _runner_envelope,
    _text_page_bytes,
    format_material_result,
    open_nofollow_regular_file,
    receive_host_regular_file_bytes,
    resolve_volume_host_path,
    run_observe,
)

_RUNNER_PATH = Path(__file__).with_name('lab_runner.py')

_CONTAINER_FS_SCRIPT = r"""
import base64, json, os, stat, sys
req = json.loads(sys.argv[1])
op, p = req["op"], req.get("path", "")
if op == "stat":
    if not os.path.exists(p): sys.exit(44)
    st = os.stat(p)
    print(json.dumps({"st_mode": st.st_mode, "st_size": st.st_size}))
elif op == "read_cap":
    if not os.path.exists(p): sys.exit(44)
    with open(p, "rb") as f: sys.stdout.buffer.write(f.read(int(req["max"])))
elif op == "read_receipt":
    if not os.path.lexists(p): sys.exit(44)
    st = os.lstat(p)
    if not stat.S_ISREG(st.st_mode) or st.st_size > int(req["max"]): sys.exit(2)
    with open(p, "rb") as f: sys.stdout.buffer.write(f.read())
elif op == "inspect":
    if not os.path.exists(p): sys.exit(44)
    st = os.stat(p)
    entries = [{"name": n, "bytes": c.st_size, "mode": c.st_mode}
               for n in (sorted(os.listdir(p)) if stat.S_ISDIR(st.st_mode) else ())
               for c in (os.lstat(os.path.join(p, n)),)]
    print(json.dumps({"path": p, "bytes": st.st_size, "mode": st.st_mode, "entries": entries}))
elif op == "read_slice":
    if not os.path.exists(p): sys.exit(44)
    with open(p, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        f.seek(int(req["offset"]))
        data = f.read(int(req["limit"]))
    print(json.dumps({"size": size, "b64": base64.b64encode(data).decode("ascii")}))
elif op == "write_file":
    cur = "/"
    segs = [s for s in p.split("/") if s]
    for idx, seg in enumerate(segs):
        cur = os.path.join(cur, seg)
        if os.path.islink(cur):
            sys.stderr.write("Symlink rejected in destination path\n")
            sys.exit(2)
        if idx < len(segs) - 1 and not os.path.exists(cur):
            os.mkdir(cur)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(p, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(sys.stdin.buffer.read())
elif op == "receive_artifact":
    if not os.path.lexists(p): sys.exit(44)
    cur = "/"
    for seg in [s for s in p.split("/") if s]:
        cur = os.path.join(cur, seg)
        if os.path.islink(cur): sys.stderr.write("Symlink rejected in artifact path\n"); sys.exit(2)
    st1 = os.lstat(p)
    if not stat.S_ISREG(st1.st_mode): sys.stderr.write("Artifact source must be a regular file.\n"); sys.exit(2)
    if req.get("expected") is not None and st1.st_size != req["expected"]: sys.stderr.write("Source size mismatch\n"); sys.exit(2)
    if req.get("max") is not None and st1.st_size > req["max"]: sys.stderr.write("Artifact exceeds size limit\n"); sys.exit(2)
    with open(p, "rb") as f:
        data, st2 = f.read(st1.st_size + 1), os.fstat(f.fileno())
    if len(data) != st1.st_size or st2.st_size != st1.st_size or st2.st_mtime != st1.st_mtime:
        sys.stderr.write("Source changed during reception\n"); sys.exit(2)
    sys.stdout.buffer.write(data)
else:
    sys.exit(2)
"""


DOCKER_CANCELLATION_GRACE_SECONDS = 15.0
DOCKER_STDIN_WRITE_TIMEOUT_SECONDS = 5.0


def _write_pipe_bounded(stream, payload: bytes, *, timeout_s: float = DOCKER_STDIN_WRITE_TIMEOUT_SECONDS, cancelled=None) -> None:
    """Write ``payload`` to a subprocess pipe with bounded ``select`` timeout so pipes never hang."""
    fd = stream.fileno()
    os.set_blocking(fd, False)
    view = memoryview(payload)
    written = 0
    deadline = time.monotonic() + max(0.05, float(timeout_s))
    while written < len(view):
        if cancelled and cancelled():
            raise InterruptedError('Cancelled while writing to container stdin pipe.')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Timed out writing request to container stdin pipe.')
        _, writable, _ = select.select([], [fd], [], min(0.05, remaining))
        if not writable:
            continue
        try:
            n = os.write(fd, view[written:])
        except BlockingIOError:
            continue
        if n <= 0:
            raise BrokenPipeError('Container stdin pipe closed unexpectedly.')
        written += n


class DockerLabTransport:
    """``LabService`` transport driving a local Docker container with strict ``lab-runner/v2`` receipts."""

    runner_protocol = RUNNER_PROTOCOL

    def __init__(self, node, *, docker_executable: str = 'docker'):
        self.node, self.docker_executable = node, docker_executable
        self.container = getattr(node, 'container', None) or node.host
        self.host_volume_root = Path(node.host_volume_root).resolve() if getattr(node, 'host_volume_root', None) else None
        self.remote_root = PurePosixPath(getattr(node, 'remote_root', '/opt/plumb-lab') or '/opt/plumb-lab')

    def __enter__(self):
        if not shutil.which(self.docker_executable):
            raise FileNotFoundError(f'Docker CLI executable not found: {self.docker_executable}')
        return self

    def __exit__(self, *_exc):
        return False

    def _docker_exec_argv(self, *cmd: str) -> list[str]:
        user = str(getattr(self.node, 'user', '') or '').strip()
        return [self.docker_executable, 'exec', '-i', *(['-u', user] if user else []), self.container, *cmd]

    def _resolve_mapped_host_path(self, remote_posix: str, *, reject_symlinks: bool = True) -> Path | None:
        return resolve_volume_host_path(self.host_volume_root, self.remote_root, remote_posix, reject_symlinks=reject_symlinks)

    def _exec_fs_op(self, op: str, *, stdin_bytes: bytes = b'', timeout: float = 30.0, **params) -> bytes:
        res = subprocess.run(
            self._docker_exec_argv(self.node.python, '-c', _CONTAINER_FS_SCRIPT, json.dumps({'op': op, **params})),
            input=stdin_bytes, capture_output=True, timeout=timeout, check=False,
        )
        if res.returncode == 44:
            raise FileNotFoundError(res.stderr.decode('utf-8', errors='replace').strip() or 'Remote path not found')
        if res.returncode != 0:
            raise ValueError(res.stderr.decode('utf-8', errors='replace').strip() or f'Container file op exited {res.returncode}')
        return res.stdout

    def run(self, command: str, cwd: str, *, receipt_path: str | None = None, cancelled=None, on_output=None,
            runtime: dict | None = None, source_read: dict | None = None, execution_timeout_s: float | None = None,
            cleanup_paths=None) -> dict:
        envelope = _runner_envelope(receipt_path, runtime) if receipt_path else None
        runner_args = [self.node.python, '-u', '-c', _RUNNER_PATH.read_text(encoding='utf-8'),
                       *([json.dumps(envelope)] if envelope is not None else [])]
        stage, proc = 'open_channel', None
        try:
            proc = subprocess.Popen(self._docker_exec_argv(*runner_args),
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stage = 'submit_request'
            req: dict = {'command': command, 'cwd': cwd}
            for k, v in (('source_read', source_read), ('execution_timeout_s', execution_timeout_s)):
                if v is not None:
                    req[k] = v
            if cleanup_paths is not None:
                req['cleanup_paths'] = list(cleanup_paths)
            if envelope is None:
                req.update(receipt_path=receipt_path, runtime=runtime)
            assert proc.stdin is not None
            _write_pipe_bounded(proc.stdin, (json.dumps(req) + '\n').encode('utf-8'), cancelled=cancelled)
            stage = 'stream'
            result = self._stream_runner(proc, envelope=envelope, cancelled=cancelled,
                                         on_output=on_output, execution_timeout_s=execution_timeout_s)
        except Exception as error:
            result = {'status': 'failed', 'exit_code': None, 'stdout': '', 'stderr': '',
                      'error': str(error), 'cleanup_confirmed': stage == 'open_channel',
                      'cleanup_scope': 'command_process_group'}
            if envelope is not None and stage != 'open_channel':
                recovered = self._read_final_receipt(envelope)
                if isinstance(recovered, dict) and recovered.get('event') == 'finished' and recovered.get('cleanup_confirmed') is True:
                    result = {**result, 'cleanup_confirmed': True, 'runner_receipt': recovered,
                              'receipt_recovered_after_submission_error': True}
        finally:
            if proc is not None:
                for s in (proc.stdin, proc.stdout, proc.stderr):
                    if s is not None:
                        try:
                            s.close()
                        except OSError:
                            pass
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        return {**result, 'runner_protocol': RUNNER_PROTOCOL if envelope else None, 'submission_stage': stage,
                'target_submitted': True if stage == 'stream' else (None if stage == 'submit_request' else False)}

    def _stream_runner(self, proc: subprocess.Popen, *, envelope: dict | None, cancelled, on_output,
                       execution_timeout_s: float | None) -> dict:
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        stdout_chunks, stderr_chunks, final_receipt = [], [], None
        buf, cancel_sent, timed_out = b'', False, False
        deadline = (time.monotonic() + float(execution_timeout_s)
                    if isinstance(execution_timeout_s, (int, float)) and not isinstance(execution_timeout_s, bool) and execution_timeout_s > 0
                    else None)
        stderr_decoder = codecs.getincrementaldecoder('utf-8')('replace')

        def _consume_line(raw_line: bytes) -> None:
            nonlocal final_receipt
            if not raw_line.strip():
                return
            try:
                frame = json.loads(raw_line.decode('utf-8', errors='replace'))
            except json.JSONDecodeError:
                return
            if not isinstance(frame, dict):
                return
            ev = frame.get('event')
            if ev in ('stdout', 'stderr'):
                b64 = frame.get('data') or frame.get('data_base64')
                text = base64.b64decode(b64).decode('utf-8', errors='replace') if isinstance(b64, str) else str(frame.get('text') or '')
                if text:
                    (stderr_chunks if ev == 'stderr' else stdout_chunks).append(text)
                    if on_output is not None:
                        on_output(ev, text)
            elif ev in ('finished', 'failed', 'cancelled'):
                final_receipt = frame

        def _drain_fd(stream) -> bool:
            nonlocal buf
            while True:
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    return True
                if not chunk:
                    return False
                if stream is proc.stdout:
                    buf += chunk
                    while b'\n' in buf:
                        line, buf = buf.split(b'\n', 1)
                        _consume_line(line)
                elif err_txt := stderr_decoder.decode(chunk, final=False):
                    stderr_chunks.append(err_txt)
                    if on_output is not None:
                        on_output('stderr', err_txt)

        open_fds, cancel_deadline = [proc.stdout, proc.stderr], None
        while open_fds:
            now = time.monotonic()
            if not cancel_sent:
                want_cancel = bool(cancelled and cancelled())
                if not want_cancel and deadline is not None and now >= deadline:
                    timed_out = want_cancel = True
                if want_cancel:
                    cancel_sent, cancel_deadline = True, now + DOCKER_CANCELLATION_GRACE_SECONDS
                    if proc.stdin is not None:
                        try:
                            _write_pipe_bounded(proc.stdin, b'{"cancel":true}\n', timeout_s=1.0)
                            proc.stdin.close()
                        except (OSError, TimeoutError, InterruptedError):
                            pass
            elif cancel_deadline is not None and now >= cancel_deadline and proc.poll() is None:
                proc.kill()
                break

            exited_before_select = proc.poll() is not None
            ready, _, _ = select.select(open_fds, [], [], 0.05)
            for s in list(ready):
                if not _drain_fd(s):
                    open_fds.remove(s)
            if exited_before_select and not ready:
                for s in list(open_fds):
                    if not _drain_fd(s):
                        open_fds.remove(s)
                break

        for s in list(open_fds):
            _drain_fd(s)
        if tail_err := stderr_decoder.decode(b'', final=True):
            stderr_chunks.append(tail_err)
        for line in buf.splitlines():
            _consume_line(line)
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=1.0)

        recovered = False
        if final_receipt is None and envelope is not None and (disk_rec := self._read_final_receipt(envelope)) is not None:
            final_receipt, recovered = disk_rec, True

        stdout_str, stderr_str = ''.join(stdout_chunks), ''.join(stderr_chunks)
        if not isinstance(final_receipt, dict):
            return {'status': 'cancelled' if (cancel_sent and not timed_out) else 'failed', 'exit_code': None,
                    'stdout': stdout_str, 'stderr': stderr_str,
                    'error': 'Container runner stream ended without a durable final receipt.',
                    'cleanup_confirmed': False, 'output_complete': False, **({'timed_out': True} if timed_out else {})}

        matches = final_receipt.get('event') == 'finished' and (
            envelope is None or (final_receipt.get('runner_protocol') == RUNNER_PROTOCOL
                                 and final_receipt.get('operation_id') == envelope['operation_id'])
        )
        cleanup_ok = bool(matches and final_receipt.get('cleanup_confirmed') is True)
        unconfirmed_rec = bool(
            final_receipt.get('reconciled_after_unconfirmed_finish')
            or final_receipt.get('reconciled_after_runner_crash')
        )
        exit_code, is_timed_out = final_receipt.get('exit_code'), bool(timed_out or final_receipt.get('timed_out'))
        ok_run = matches and cleanup_ok and not recovered and not unconfirmed_rec and not is_timed_out
        status = ('failed' if is_timed_out else 'cancelled' if final_receipt.get('cancelled')
                  else 'succeeded' if (ok_run and exit_code == 0 and not final_receipt.get('error')) else 'failed')

        res: dict = {'status': status, 'exit_code': exit_code, 'stdout': stdout_str, 'stderr': stderr_str,
                     'cleanup_confirmed': cleanup_ok, 'cleanup_scope': 'command_process_group',
                     'output_complete': bool(ok_run), 'runner_receipt': final_receipt}
        if recovered:
            res.update(receipt_recovered_after_exit=True, error='Runner stream dropped before final frame; receipt recovered from disk.')
        elif is_timed_out:
            res.update(timed_out=True, error_code=final_receipt.get('error_code') or 'command_timeout',
                       error=str(final_receipt.get('error') or f'Command exceeded execution_timeout_s ({execution_timeout_s}s).'))
        elif final_receipt.get('error'):
            res['error'] = str(final_receipt['error'])
        elif not cleanup_ok:
            res['error'] = 'Durable cleanup receipt was not confirmed by lab-runner/v2.'
        return res

    def _read_final_receipt(self, envelope: dict) -> dict | None:
        path, op_id = envelope.get('receipt_path'), envelope.get('operation_id')
        if envelope.get('runner_protocol') != RUNNER_PROTOCOL or not isinstance(path, str) or not isinstance(op_id, str):
            return None
        body = self.read_receipt(path)
        return body if (isinstance(body, dict) and body.get('runner_protocol') == RUNNER_PROTOCOL
                        and body.get('operation_id') == op_id and body.get('event') == 'finished') else None

    def reconcile_receipt(self, path: str) -> dict:
        envelope = {**_runner_envelope(path), 'reconcile': True}
        try:
            res = subprocess.run(
                self._docker_exec_argv(self.node.python, '-u', '-c', _RUNNER_PATH.read_text(encoding='utf-8'), json.dumps(envelope)),
                capture_output=True, text=True, timeout=15, check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return {'event': 'failed', 'cleanup_confirmed': False, 'error': f'reconcile_failed: {type(exc).__name__}: {exc}'}
        for line in reversed(res.stdout.splitlines()):
            if line.strip():
                try:
                    parsed = json.loads(line)
                    if isinstance(parsed, dict) and parsed.get('runner_protocol') == RUNNER_PROTOCOL:
                        return parsed
                except json.JSONDecodeError:
                    pass
        return {'event': 'failed', 'cleanup_confirmed': False, 'error': res.stderr.strip() or 'reconcile_failed'}

    def bootstrap(self, *, receipt_path: str, cancelled=None, on_output=None) -> dict:
        try:
            res = subprocess.run(self._docker_exec_argv('sh', '-c', bootstrap_command(self.node.python, receipt_path)),
                                 capture_output=True, text=True, timeout=30, check=False)
        except subprocess.TimeoutExpired as exc:
            return {'status': 'failed', 'exit_code': None,
                    'stdout': exc.stdout if isinstance(exc.stdout, str) else '',
                    'stderr': exc.stderr if isinstance(exc.stderr, str) else '',
                    'error': 'Container bootstrap timed out before durable receipt confirmation.',
                    'timed_out': True, 'cleanup_confirmed': False, 'submission_stage': 'stream', 'target_submitted': True}
        except (OSError, ValueError) as exc:
            return {'status': 'failed', 'exit_code': None, 'stdout': '', 'stderr': '',
                    'error': f'Container bootstrap transport error: {exc}',
                    'cleanup_confirmed': False, 'submission_stage': 'open_channel', 'target_submitted': False}
        rec = self.read_receipt(receipt_path)
        clean = bool(isinstance(rec, dict) and rec.get('cleanup_confirmed') is True)
        return {'status': 'succeeded' if (res.returncode == 0 and clean) else 'failed', 'exit_code': res.returncode,
                'stdout': res.stdout, 'stderr': res.stderr, 'cleanup_confirmed': clean,
                'submission_stage': 'stream', 'target_submitted': True}

    def material(self, path: str, member: str | None = None, offset: int = 0, *, query: str | None = None,
                 cancelled=None, on_output=None) -> dict:
        from plumb.adapters.lab_material import FULL_ARCHIVE_BYTES, inspect_material
        transport = self

        class _FS:
            def stat(self, rpath: str):
                try:
                    mapped = transport._resolve_mapped_host_path(rpath, reject_symlinks=True)
                except ValueError:
                    mapped = None
                if mapped is not None:
                    if not mapped.exists():
                        raise FileNotFoundError(rpath)
                    st = mapped.lstat()
                    return SimpleNamespace(st_mode=st.st_mode, st_size=st.st_size)
                info = json.loads(transport._exec_fs_op('stat', path=rpath).decode('utf-8'))
                return SimpleNamespace(st_mode=int(info['st_mode']), st_size=int(info['st_size']))

            def open(self, rpath: str, _mode: str = 'rb'):
                try:
                    mapped = transport._resolve_mapped_host_path(rpath, reject_symlinks=True)
                except ValueError:
                    mapped = None
                if mapped is not None:
                    return open_nofollow_regular_file(mapped)[0]
                return io.BytesIO(transport._exec_fs_op('read_cap', path=rpath, max=FULL_ARCHIVE_BYTES + 1024))

        return format_material_result(inspect_material(_FS(), path, member=member, offset=offset,
                                                       query=query, cancelled=cancelled, on_output=on_output))

    def observe(self, descriptor, offset=0, limit=65536, *, receipt_path=None, runtime=None, cancelled=None, on_output=None) -> dict:
        return run_observe(self, self.node.python, descriptor, offset=offset, limit=limit,
                           receipt_path=receipt_path, runtime=runtime, cancelled=cancelled, on_output=on_output)

    def read_receipt(self, path: str) -> dict | None:
        try:
            mapped = self._resolve_mapped_host_path(path)
            if mapped is not None:
                if not mapped.exists():
                    return None
                fh, st = open_nofollow_regular_file(mapped)
                with fh:
                    if st.st_size > MAX_RUNNER_RECEIPT_BYTES:
                        return None
                    parsed = json.loads(fh.read(MAX_RUNNER_RECEIPT_BYTES + 1).decode('utf-8'))
                return parsed if isinstance(parsed, dict) else None
            parsed = json.loads(self._exec_fs_op('read_receipt', path=path, max=MAX_RUNNER_RECEIPT_BYTES).decode('utf-8'))
            return parsed if isinstance(parsed, dict) else None
        except (FileNotFoundError, OSError, UnicodeDecodeError, ValueError):
            return None

    def inspect(self, path: str, *, cancelled=None) -> dict:
        if cancelled and cancelled():
            raise InterruptedError('Inspection cancelled before reading container path.')
        try:
            mapped = self._resolve_mapped_host_path(path, reject_symlinks=True)
        except ValueError:
            mapped = None
        if mapped is not None and not mapped.is_symlink():
            if not mapped.exists():
                raise FileNotFoundError(path)
            st = mapped.lstat()
            entries = [{'name': c.name, 'bytes': cs.st_size, 'mode': cs.st_mode}
                       for c in (sorted(mapped.iterdir(), key=lambda p: p.name) if stat.S_ISDIR(st.st_mode) else ())
                       for cs in (c.lstat(),)]
            body = {'path': path, 'bytes': st.st_size, 'mode': st.st_mode, 'entries': entries}
        else:
            body = json.loads(self._exec_fs_op('inspect', path=path).decode('utf-8'))
        return {'status': 'succeeded', 'exit_code': 0, 'cleanup_confirmed': True,
                'stdout': json.dumps(body, ensure_ascii=False), 'stderr': '', 'inspection': body}

    def _file_page(self, path: str, offset: int, limit: int, cancelled, *, text: bool = False) -> tuple[dict, bytes]:
        if cancelled and cancelled():
            raise InterruptedError('Container file read cancelled.')
        mapped = self._resolve_mapped_host_path(path)
        if mapped is not None:
            if not mapped.exists():
                raise FileNotFoundError(path)
            fh, st = open_nofollow_regular_file(mapped)
            with fh:
                size = st.st_size
                fh.seek(offset)
                data = fh.read(limit)
                if text:
                    data = _text_page_bytes(fh, data, offset, size, cancelled)
        else:
            parsed = json.loads(self._exec_fs_op('read_slice', path=path, offset=offset, limit=limit + 3 if text else limit).decode('utf-8'))
            size, fetched = int(parsed['size']), base64.b64decode(parsed['b64'])
            data = _text_page_bytes(io.BytesIO(fetched[limit:]), fetched[:limit], offset, size, cancelled) if text else fetched[:limit]
        return {'path': path, 'offset': offset, 'bytes': len(data), 'size': size,
                'next_offset': offset + len(data) if offset + len(data) < size else None}, data

    def read(self, path: str, offset: int = 0, limit: int = 65536, *, cancelled=None) -> dict:
        body, data = self._file_page(path, offset, limit, cancelled, text=True)
        body.update(text=data.decode('utf-8', errors='replace'), encoding='utf-8, replacement on invalid bytes')
        return _read_result(body)

    def read_bytes(self, path: str, offset: int = 0, limit: int = 65536, *, cancelled=None) -> dict:
        body, data = self._file_page(path, offset, limit, cancelled, text=False)
        body.update(data_base64=base64.b64encode(data).decode('ascii'), encoding='base64')
        return _read_result(body)

    def upload(self, source: Path, destination: str, *, cancelled=None) -> dict:
        source, dest_posix, files = Path(source), PurePosixPath(destination), []

        def _put(local_file: Path, remote_dest: PurePosixPath) -> None:
            if cancelled and cancelled():
                raise InterruptedError('Upload cancelled.')
            payload = local_file.read_bytes()
            mapped = self._resolve_mapped_host_path(str(remote_dest))
            if mapped is not None:
                mapped.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(mapped), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
                with os.fdopen(fd, 'wb') as out:
                    out.write(payload)
            else:
                self._exec_fs_op('write_file', path=str(remote_dest), stdin_bytes=payload)
            files.append({'path': str(remote_dest), 'bytes': len(payload)})

        if source.is_symlink():
            raise ValueError('Refusing to upload a symbolic link source.')
        if source.is_dir():
            for p in sorted(source.rglob('*')):
                if p.is_symlink() or any(a.is_symlink() for a in p.parents if a != source and source in a.parents):
                    continue
                if p.is_file():
                    _put(p, dest_posix / p.relative_to(source).as_posix())
        else:
            _put(source, dest_posix)
        return {'status': 'succeeded', 'exit_code': 0, 'stdout': '', 'stderr': '',
                'cleanup_confirmed': True, 'remote_path': destination, 'files': files}

    def _receive_one_bytes(self, path: str, expected_bytes: int | None, cancelled, *, max_bytes: int | None = None) -> tuple[str, bytes, int]:
        if cancelled and cancelled():
            raise InterruptedError('Artifact reception cancelled.')
        mapped = self._resolve_mapped_host_path(path)
        if mapped is not None:
            return receive_host_regular_file_bytes(mapped, expected_bytes, max_bytes=max_bytes)
        data = self._exec_fs_op('receive_artifact', path=path, expected=expected_bytes, max=max_bytes)
        return hashlib.sha256(data).hexdigest(), data, len(data)

    def receive_artifact(self, path: str, expected_bytes: int | None, write, *, cancelled=None, max_bytes: int | None = None) -> dict:
        sha, data, size = self._receive_one_bytes(path, expected_bytes, cancelled, max_bytes=max_bytes)
        write(data)
        return {'status': 'succeeded', 'exit_code': 0, 'cleanup_confirmed': True, 'stdout': '', 'stderr': '', 'bytes': size, 'sha256': sha}

    def receive_artifact_batch(self, requests: list[dict], receiver, *, cancelled=None, max_bytes: int | None = None) -> dict:
        files, total = [], 0
        for idx, req in enumerate(requests):
            sha, data, size = self._receive_one_bytes(req['path'], None, cancelled, max_bytes=max_bytes)
            rec = {**req, 'index': idx, 'bytes': size, 'sha256': sha}
            receiver(rec, data)
            files.append({k: rec[k] for k in ('index', 'relative_path', 'path', 'bytes', 'sha256')})
            total += size
        return {'status': 'succeeded', 'exit_code': 0, 'cleanup_confirmed': True, 'stdout': '', 'stderr': '', 'files': files, 'count': len(files), 'bytes': total}
