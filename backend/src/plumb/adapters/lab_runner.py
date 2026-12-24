"""Standalone remote command runner, sent over SSH; no installed Plumb worker is needed."""

import base64
import fcntl
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path, PurePosixPath

_OUTPUT_LOCK = threading.Lock()
_DISCONNECTED = threading.Event()
PROTOCOL = 'lab-runner/v2'
REQUEST_WAIT_SECONDS = 30
DEFAULT_EXECUTION_TIMEOUT_SECONDS = 1800.0
MIN_EXECUTION_TIMEOUT_SECONDS = 0.01
MAX_EXECUTION_TIMEOUT_SECONDS = 3600.0
SOURCE_READ_PATH = '/usr/bin:/bin'
SOURCE_READ_PROGRAMS = frozenset({'sha256sum', 'wc', 'stat', 'grep', 'tar', 'sort', 'printf'})
_SCRIPT_FLAGS = frozenset({'-i', '-n', '-E', '-v', '-Ei', '-iE'})
MAX_SCRIPT_PIPELINES = 64
MAX_SCRIPT_STAGES = 16
MAX_SCRIPT_WORDS = 129
MAX_SCRIPT_WORD_BYTES = 8192
MAX_STREAM_HEAD_BYTES = 64 * 1024
MAX_STREAM_TAIL_BYTES = 192 * 1024
MAX_REMOTE_LOG_BYTES = 32 * 1024 * 1024
FIXED_SOURCE_WORKER_CODE = r"""
import json
import os
import subprocess
import sys

with os.fdopen(int(sys.argv[1]), "rb", closefd=True) as stream:
    script = json.load(stream)

status = 0
for pipeline in script["commands"]:
    stages = []
    statuses = []
    try:
        for position, argv in enumerate(pipeline):
            stage = subprocess.Popen(
                argv, shell=False,
                stdin=(subprocess.DEVNULL if position == 0 else stages[-1].stdout),
                stdout=(subprocess.PIPE if position < len(pipeline) - 1 else None),
                stderr=None)
            stages.append(stage)
            if position:
                stages[-2].stdout.close()
        statuses = [stage.wait() for stage in stages]
    finally:
        for stage in stages:
            if stage.poll() is None:
                stage.kill()
            stage.wait()
            for stream in (stage.stdout, stage.stderr, stage.stdin):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
    if statuses:
        if script.get("pipefail"):
            status = next((code for code in reversed(statuses) if code != 0), 0)
        else:
            status = statuses[-1]
    else:
        status = 1

sys.exit(status)
"""


def emit(body):
    with _OUTPUT_LOCK:
        if _DISCONNECTED.is_set():
            return
        try:
            print(json.dumps(body), flush=True)
        except BrokenPipeError:
            _DISCONNECTED.set()


def receipt(request, body, *, durable=True):
    runtime = request.get('runtime') or {}
    body = {**{key: runtime[key] for key in
              ('task_id', 'work_order_id', 'agent_id', 'session_id', 'operation_id') if key in runtime},
            **({'runner_protocol': PROTOCOL, 'operation_id': request['operation_id']}
               if request.get('runner_protocol') == PROTOCOL else {}), **body}
    path = request.get('receipt_path')
    if path:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        temporary = path + '.tmp'
        with open(temporary, 'w', encoding='utf-8') as output:
            json.dump(body, output)
            output.flush()
            # Always fsync the temp file before os.replace so a power loss can never leave
            # a 0-byte receipt overwriting an earlier durable starting receipt; durable=False
            # skips only the extra directory fsync on intermediate status updates.
            os.fsync(output.fileno())
        os.replace(temporary, path)
        if durable:
            directory = os.open(os.path.dirname(path), os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    emit(body)


def read_initial_request():
    deadline, pending = time.monotonic() + REQUEST_WAIT_SECONDS, b''
    while b'\n' not in pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([sys.stdin], [], [], remaining)[0]:
            raise TimeoutError('Target request was not received before the protocol deadline.')
        chunk = os.read(sys.stdin.fileno(), 65536)
        if not chunk:
            raise EOFError('Input closed before a complete target request was submitted.')
        pending += chunk
    line, remainder = pending.split(b'\n', 1)
    request = json.loads(line)
    if not isinstance(request, dict) or not isinstance(request.get('command'), str):
        raise ValueError('Target request must contain a command object.')
    if request.get('source_read') is not None and not isinstance(request.get('source_read'), dict):
        raise ValueError('A fixed source-read request must be an object.')
    if request.get('cleanup_paths') is not None:
        cleanup_paths = request.get('cleanup_paths')
        if not isinstance(cleanup_paths, list) or not all(isinstance(p, str) for p in cleanup_paths):
            raise ValueError('cleanup_paths must be a list of path strings.')
    return {**request, '_pending_input': remainder}


def stored_receipt(envelope):
    try:
        with open(envelope['receipt_path'], encoding='utf-8') as source:
            body = json.load(source)
    except FileNotFoundError:
        return None
    if body.get('runner_protocol') != PROTOCOL or body.get('operation_id') != envelope['operation_id']:
        raise ValueError('Operation receipt does not match this runner protocol and identity.')
    return body


def seal_unsubmitted(envelope, reason):
    body = {'event': 'finished', 'exit_code': None, 'target_started': False,
            'error': reason, 'cleanup_confirmed': True, 'submission_state': 'not_submitted'}
    receipt(envelope, body)


def _op_tmp_marker(operation_id):
    op_id = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(operation_id or 'op'))[:48]
    return f'plumb-{op_id}-'


def _find_escaped_op_pids(operation_id):
    if not os.path.isdir('/proc'):
        return []
    marker = ('/' + _op_tmp_marker(operation_id)).encode('utf-8', errors='surrogateescape')
    self_pid = os.getpid()
    self_uid = os.getuid() if hasattr(os, 'getuid') else None
    found = []
    try:
        entries = os.listdir('/proc')
    except OSError:
        return []
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid <= 1 or pid == self_pid:
            continue
        proc_dir = f'/proc/{pid}'
        if self_uid is not None:
            try:
                if os.stat(proc_dir).st_uid != self_uid:
                    continue
            except OSError:
                continue
        try:
            with open(f'{proc_dir}/environ', 'rb') as handle:
                raw = handle.read(262144)
        except OSError:
            continue
        for item in raw.split(b'\x00'):
            if item.startswith(b'PLUMB_OP_TMP=') and marker in item:
                found.append(pid)
                break
    return found


def _cleanup_escaped_op_processes(operation_id):
    pids = _find_escaped_op_pids(operation_id)
    if not pids:
        return True, None
    denied = None
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in list(pids):
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
            except PermissionError as error:
                denied = error
        until = time.monotonic() + 2
        while time.monotonic() < until:
            pids = _find_escaped_op_pids(operation_id)
            if not pids:
                return True, None
            time.sleep(0.05)
    pids = _find_escaped_op_pids(operation_id)
    if not pids:
        return True, None
    if denied is not None:
        return False, {'errno': denied.errno, 'error': str(denied), 'escaped_pids': pids}
    return False, {'error': f'Escaped operation processes still alive: {pids}', 'escaped_pids': pids}


def reconcile_locked(envelope, prior):
    # Holding the operation lock proves no old runner can cross its launch boundary.
    # The terminal seal also prevents a delayed SSH exec from launching afterwards.
    if prior is None or prior.get('event') == 'awaiting_request':
        seal_unsubmitted(envelope, 'Explicit recovery sealed an operation without a submitted target.')
        return
    pid = prior.get('pid')
    prior_event = prior.get('event')
    reconcilable_unconfirmed_finish = (
        prior_event == 'finished' and prior.get('cleanup_confirmed') is not True
    )
    if ((prior_event in ('starting', 'started') or reconcilable_unconfirmed_finish)
            and isinstance(pid, int) and not isinstance(pid, bool) and pid > 0):
        if pid in (os.getpid(), os.getpgrp()):
            emit({**prior, 'event': 'failed', 'cleanup_confirmed': False,
                  'error': 'Refusing to signal reconciler own process or process group.'})
            return
        cleanup_error = None
        try:
            cleaned = (not group_exists(pid)) or cleanup_group(pid)
        except OSError as error:
            cleaned = False
            cleanup_error = {'errno': error.errno, 'error': str(error)}
        escaped_clean, escaped_error = _cleanup_escaped_op_processes(envelope.get('operation_id'))
        if not escaped_clean and cleanup_error is None:
            cleanup_error = escaped_error
        remaining_path_errors = []
        prior_path_errors = prior.get('cleanup_paths_errors')
        if isinstance(prior_path_errors, list) and prior_path_errors:
            malformed_errors = [
                row for row in prior_path_errors
                if not (isinstance(row, dict) and isinstance(row.get('path'), str) and row.get('path'))
            ]
            retry_paths = [
                row['path'] for row in prior_path_errors
                if isinstance(row, dict) and isinstance(row.get('path'), str) and row.get('path')
            ]
            if retry_paths:
                _removed, retry_errors = _cleanup_declared_paths(retry_paths)
                remaining_path_errors = [*malformed_errors, *retry_errors]
            else:
                remaining_path_errors = malformed_errors
        if cleaned and not group_exists(pid) and escaped_clean and not remaining_path_errors:
            if reconcilable_unconfirmed_finish:
                reason = (
                    prior.get('error')
                    or 'Remote output stream remained open past process exit; '
                       'explicit recovery confirmed cleanup.'
                )
                receipt(envelope, {
                    'event': 'finished',
                    'pid': pid,
                    'exit_code': prior.get('exit_code'),
                    'error': reason,
                    'cleanup_confirmed': True,
                    'reconciled_after_unconfirmed_finish': True,
                    'cancelled': bool(prior.get('cancelled', False)),
                    'timed_out': bool(prior.get('timed_out', False)),
                })
                return
            receipt(envelope, {
                'event': 'finished',
                'pid': pid,
                'exit_code': None,
                'error': 'Original runner crashed; explicit recovery confirmed process-group cleanup.',
                'cleanup_confirmed': True,
                'reconciled_after_runner_crash': True,
                'cancelled': False,
            })
            return
        err_msg = (
            cleanup_error['error'] if cleanup_error
            else (
                'Declared cleanup paths could not be removed during reconciliation.'
                if remaining_path_errors
                else 'Original process group could not be cleaned during reconciliation.'
            )
        )
        emit({**prior, 'event': 'failed', 'cleanup_confirmed': False,
              'cleanup_error': cleanup_error,
              **({'cleanup_paths_errors': remaining_path_errors} if remaining_path_errors else {}),
              'error': err_msg})
        return
    emit({**prior, 'event': 'failed', 'cleanup_confirmed': False,
          'error': 'Target launch may have started; the original final cleanup receipt is required.'})


def execute_locked(envelope, prior):
    if prior is not None:
        emit({**prior, 'event': 'failed', 'cleanup_confirmed': False,
              'error': 'Existing operation has no final receipt; target execution is never replayed.'})
        return
    receipt(envelope, {'event': 'awaiting_request', 'cleanup_confirmed': False,
                       'submission_state': 'not_submitted', 'target_started': False}, durable=False)
    try:
        request = read_initial_request()
    except (EOFError, OSError, ValueError) as error:
        seal_unsubmitted(envelope, str(error))
        return
    run({**request, **envelope})


def protocol_main(envelope):
    path = envelope['receipt_path']
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    descriptor = os.open(path + '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            emit({'event': 'failed', 'runner_protocol': PROTOCOL, 'operation_id': envelope['operation_id'],
                  'cleanup_confirmed': False, 'error': 'The original operation runner still owns its lock.'})
            return
        prior = stored_receipt(envelope)
        if (prior is not None
                and prior.get('event') == 'finished'
                and (prior.get('cleanup_confirmed') is True or not envelope.get('reconcile'))):
            emit(prior)
        elif envelope.get('reconcile'):
            reconcile_locked(envelope, prior)
        else:
            execute_locked(envelope, prior)
    finally:
        os.close(descriptor)


def pump(stream, kind, runtime, errors, failed):
    path = os.path.join(runtime['workspace'], 'logs', runtime['operation_id'] + '.' + kind) if runtime else None
    output = None
    try:
        if path:
            output = open(path, 'xb')
    except OSError as error:
        errors.append(f'Cannot open {kind} log: {error}')
        failed.set()
    try:
        pump_output(stream, kind, output, errors, failed, log_path=path)
    except OSError as error:
        errors.append(f'Cannot read {kind}: {error}')
        failed.set()
    finally:
        try:
            if output:
                output.close()
        except OSError as error:
            errors.append(f'Cannot close {kind} log: {error}')
            failed.set()


def _emit_bytes(kind, payload):
    for offset in range(0, len(payload), 8192):
        piece = payload[offset:offset + 8192]
        emit({'event': kind, 'data': base64.b64encode(piece).decode('ascii')})


def pump_output(stream, kind, output, errors, failed, *, log_path=None,
                head_limit=MAX_STREAM_HEAD_BYTES, tail_limit=MAX_STREAM_TAIL_BYTES,
                log_limit=MAX_REMOTE_LOG_BYTES):
    head_sent = 0
    tail_buf = bytearray()
    after_head_bytes = 0
    logged_bytes = 0
    log_capped = False
    while chunk := os.read(stream.fileno(), 8192):
        if output:
            try:
                remaining_log = log_limit - logged_bytes
                if remaining_log > 0:
                    piece = chunk if len(chunk) <= remaining_log else chunk[:remaining_log]
                    output.write(piece)
                    output.flush()
                    logged_bytes += len(piece)
                    if len(piece) < len(chunk):
                        log_capped = True
                else:
                    log_capped = True
            except OSError as error:
                errors.append(f'Cannot save {kind} log: {error}')
                failed.set()
                output = None  # Continue draining so a full pipe cannot strand this command.

        if head_sent < head_limit:
            take = min(len(chunk), head_limit - head_sent)
            _emit_bytes(kind, chunk[:take])
            head_sent += take
            overflow = chunk[take:]
        else:
            overflow = chunk

        if overflow:
            after_head_bytes += len(overflow)
            if tail_limit > 0:
                if len(overflow) >= tail_limit:
                    tail_buf = bytearray(overflow[-tail_limit:])
                else:
                    excess = len(tail_buf) + len(overflow) - tail_limit
                    if excess > 0:
                        del tail_buf[:excess]
                    tail_buf.extend(overflow)

    if after_head_bytes > 0:
        omitted = after_head_bytes - len(tail_buf)
        if omitted > 0:
            total = head_sent + after_head_bytes
            log_note = ''
            if log_path:
                suffix = f' (capped at {log_limit} bytes)' if log_capped else ''
                log_note = f'; remote log: {log_path}{suffix}'
            notice = (
                f'\n[... plumb: truncated {omitted} middle bytes of {kind} '
                f'({total} bytes total; kept first {head_sent} + last {len(tail_buf)} bytes'
                f'{log_note}) ...]\n'
            ).encode('utf-8')
            _emit_bytes(kind, notice)
        if tail_buf:
            _emit_bytes(kind, bytes(tail_buf))


def runtime_paths(runtime):
    """Create the private session paths used by both limited and unrestricted runners.

    The remote contract keeps ``out`` as the real host submission root. A session-suffixed
    alias lets an expert obey the public write contract (``out-<session_id>``) while file
    submission continues to use the stable ``out/<file>`` protocol. The alias target is
    host-controlled and fixed; the author can neither choose nor replace it.
    """
    root = runtime['workspace']
    os.makedirs(root, mode=0o700, exist_ok=True)
    paths = {name: os.path.join(root, name) for name in ('work', 'out', 'tmp', 'logs')}
    for name, path in paths.items():
        _ensure_real_directory(name, path)
    session_id = runtime.get('session_id')
    if session_id is not None:
        for name in ('work', 'out'):
            _ensure_session_alias(root, name, session_id)
    return paths


def _ensure_real_directory(name, path):
    """Create or validate a host-owned directory without following a conflicting entry."""
    try:
        os.mkdir(path, mode=0o700)
    except FileExistsError:
        pass
    if not stat.S_ISDIR(os.lstat(path).st_mode):
        raise ValueError(f'session_output_layout_conflict: {name} is not a real directory')


def _ensure_session_alias(root, name, session_id):
    """Bind the public session-suffixed path to the host canonical path, idempotently."""
    if (not isinstance(session_id, str) or not session_id
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', session_id)):
        raise ValueError('session_output_layout_conflict: invalid session id')

    _ensure_real_directory(name, os.path.join(root, name))

    alias = os.path.join(root, f'{name}-{session_id}')
    try:
        os.symlink(name, alias, target_is_directory=True)
    except FileExistsError:
        pass
    # Re-read rather than treating the above exception as success: a different process may
    # have created a conflicting alias, and a stale symlink must fail closed.
    if not os.path.islink(alias) or os.readlink(alias) != name:
        raise ValueError(f'session_output_layout_conflict: {name}-{session_id} is not '
                         f'the host-owned alias of {name}')


def runtime_environment(runtime):
    if not runtime:
        return None
    paths = runtime_paths(runtime)
    return {**os.environ, 'TMPDIR': paths['tmp'], 'PLUMB_SESSION_ID': runtime['session_id'],
            **{f'PLUMB_SESSION_{name.upper()}': path for name, path in paths.items()}}


def group_exists(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Darwin can report EPERM while a just-exited group is still being reaped.
        # A live inaccessible group has the same result, so both remain present.
        return True
    return True


def cleanup_group(target):
    if isinstance(target, int) and not isinstance(target, bool):
        pid, poll = target, None
    else:
        pid, poll = target.pid, target.poll
    if poll is not None:
        poll()
    if not group_exists(pid):
        return True
    denied = None
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return True
        except PermissionError as error:
            denied = error
        until = time.monotonic() + 2
        while time.monotonic() < until:
            if poll is not None:
                poll()
            if not group_exists(pid):
                return True
            time.sleep(0.05)
    if not group_exists(pid):
        return True
    if denied is not None:
        raise denied
    return False


def _create_op_tmp(request, environment=None):
    base = None
    if isinstance(environment, dict) and environment.get('PLUMB_SESSION_TMP'):
        base = environment['PLUMB_SESSION_TMP']
    elif request.get('runtime') and request['runtime'].get('workspace'):
        base = os.path.join(request['runtime']['workspace'], 'tmp')
        os.makedirs(base, mode=0o700, exist_ok=True)
    if not base or not os.path.isdir(base):
        base = tempfile.gettempdir()
    op_id = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(request.get('operation_id') or 'op'))[:48]
    return tempfile.mkdtemp(prefix=f'plumb-{op_id}-', dir=base)


def _cleanup_declared_paths(paths):
    removed = []
    errors = []
    if not paths:
        return removed, errors
    for raw_path in paths:
        if not isinstance(raw_path, str) or not raw_path or '\x00' in raw_path:
            errors.append({'path': str(raw_path), 'error': 'Invalid cleanup path.'})
            continue
        parsed = PurePosixPath(raw_path)
        if not parsed.is_absolute() or parsed == PurePosixPath('/') or '..' in parsed.parts:
            errors.append({'path': raw_path, 'error': 'Refusing to remove unsafe or non-absolute cleanup path.'})
            continue
        try:
            info = os.lstat(raw_path)
        except FileNotFoundError:
            continue
        except OSError as error:
            errors.append({'path': raw_path, 'error': str(error)})
            continue
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            errors.append({'path': raw_path, 'error': 'Refusing to remove non-file path.'})
            continue
        try:
            os.unlink(raw_path)
            removed.append(raw_path)
        except FileNotFoundError:
            continue
        except OSError as error:
            errors.append({'path': raw_path, 'error': str(error)})
    return removed, errors


def cleanup_outcome(process):
    try:
        return cleanup_group(process), None
    except OSError as error:
        return False, {'errno': error.errno, 'error': str(error)}


def watch_input(cancelled, pending=b'', *, allow_stdin_eof=True):
    while True:
        if b'\n' in pending:
            line, pending = pending.split(b'\n', 1)
            if json.loads(line).get('cancel'):
                break
            continue
        chunk = os.read(sys.stdin.fileno(), 65536)
        if not chunk:
            if allow_stdin_eof:
                break
            # In protocol mode stdin never yields EOF: poll briefly instead of treating an
            # immediate empty read (interactive tty quirk) as operator cancellation.
            time.sleep(0.01)
            continue
        pending += chunk
    cancelled.set()


def source_read_environment(runtime):
    environment = {
        'PATH': SOURCE_READ_PATH, 'LANG': 'C', 'LC_ALL': 'C', 'HOME': '/nonexistent',
        'PYTHONDONTWRITEBYTECODE': '1',
    }
    if runtime:
        environment['TMPDIR'] = os.path.join(runtime['workspace'], 'tmp')
    return environment


def _literal_source_path(value):
    if not isinstance(value, str) or not value or '\x00' in value or len(value) >= 4096:
        raise ValueError('Fixed source-read path is outside the allowed grammar.')
    path = PurePosixPath(value)
    if (not path.is_absolute() or '..' in path.parts or value.endswith('/')
            or any(character in value for character in '*?[]')):
        raise ValueError('Fixed source-read path is outside the allowed grammar.')
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('Fixed source reads require regular files.')
    return value


def _source_read_executable(program):
    name = SOURCE_READ_PROGRAMS.intersection((program,))
    if not name:
        raise ValueError('Fixed source-read program is not supported.')
    for root in ('/usr/bin', '/bin'):
        executable = Path(root) / program
        if executable.is_file():
            return str(executable)
    raise ValueError(f'The fixed source-read program {program} is unavailable on the node.')


def _fixed_script_argv(argv):
    if (not isinstance(argv, list) or not argv or not all(isinstance(value, str) for value in argv)
            or len(argv) > MAX_SCRIPT_WORDS or len(argv[0]) > MAX_SCRIPT_WORD_BYTES):
        raise ValueError('Fixed source-read script argument is malformed.')
    program = argv[0]
    if program == 'tar':
        if len(argv) != 3 or argv[1] != '-tzf':
            raise ValueError('Fixed tar listing request is malformed.')
        _literal_source_path(argv[2])
    elif program == 'grep':
        if len(argv) < 2 or len(argv) > MAX_SCRIPT_WORDS:
            raise ValueError('Fixed grep request is malformed.')
        position = 1
        while position < len(argv) and argv[position] in _SCRIPT_FLAGS:
            position += 1
        if position != len(argv) - 1 or any(len(item) > MAX_SCRIPT_WORD_BYTES for item in argv[1:]):
            raise ValueError('Fixed grep request is malformed.')
    elif program == 'sort':
        if argv != ['sort']:
            raise ValueError('Fixed sort request is malformed.')
    elif program == 'printf':
        if len(argv) < 2 or len(argv) > 4 or any(len(item) > MAX_SCRIPT_WORD_BYTES for item in argv):
            raise ValueError('Fixed printf request is malformed.')
    else:
        raise ValueError('Fixed source-read program is not supported.')


def _fixed_script_plan(plan):
    if (not isinstance(plan, dict) or plan.get('version') != 1
            or plan.get('program') != 'fixed_script' or not isinstance(plan.get('pipefail'), bool)
            or not isinstance(plan.get('commands'), list) or not plan['commands']
            or len(plan['commands']) > MAX_SCRIPT_PIPELINES):
        raise ValueError('Fixed source-read request is malformed.')
    commands = plan['commands']
    if sum(len(pipeline) for pipeline in commands) > MAX_SCRIPT_WORDS:
        raise ValueError('Fixed source-read script is too large.')
    for pipeline in commands:
        if not isinstance(pipeline, list) or not pipeline or len(pipeline) > MAX_SCRIPT_STAGES:
            raise ValueError('Fixed source-read pipeline is malformed.')
        for argv in pipeline:
            _fixed_script_argv(argv)
    return commands


def _fd_write(descriptor, payload):
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError('Short write while submitting the fixed source-read plan.')
        view = view[written:]


def _fixed_script_process(plan, cwd, runtime):
    # The runner over SSH is executed by `python -c`, so `__file__` is not
    # available and must never be used to relaunch itself.
    commands = [[_fixed_script_command(argv)
                 for argv in pipeline] for pipeline in _fixed_script_plan(plan)]
    payload = json.dumps({'version': 1, 'program': 'fixed_script', 'commands': commands,
                         'pipefail': plan['pipefail']}, separators=(',', ':')).encode('utf-8')
    readable, writable = os.pipe()
    try:
        environment = source_read_environment(runtime)
        process = subprocess.Popen(
            _fixed_script_argv_command(readable),
            shell=False, cwd=cwd, start_new_session=True, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
            pass_fds=(readable,))
    except BaseException:
        os.close(readable)
        os.close(writable)
        raise
    finally:
        try:
            os.close(readable)
        except OSError:
            pass
    try:
        _fd_write(writable, payload)
    except BaseException:
        # A failed plan write can still have started the worker. Use the
        # ordinary group cleanup path so a partial startup cannot leak stages.
        cleanup_group(process)
        process.wait()
        raise
    finally:
        try:
            os.close(writable)
        except OSError:
            pass
    return process


def _fixed_script_argv_command(descriptor):
    # SSH transmits this runner with `python -c`, so it has no file to execute again.
    return [sys.executable, '-u', '-c', FIXED_SOURCE_WORKER_CODE, str(descriptor)]


def _run_fixed_script(plan):
    commands = _fixed_script_plan(plan)
    final_status = 0
    for pipeline in commands:
        processes = []
        try:
            for position, argv in enumerate(pipeline):
                stage = subprocess.Popen(
                    _fixed_script_command(argv), shell=False, stdin=(subprocess.DEVNULL if position == 0
                                                                  else processes[-1].stdout),
                    stdout=(subprocess.PIPE if position < len(pipeline) - 1 else None),
                    stderr=None, env=source_read_environment(None), close_fds=True)
                processes.append(stage)
                if position > 0:
                    processes[-2].stdout.close()
            statuses = []
            for stage in processes:
                statuses.append(stage.wait())
            if plan['pipefail']:
                pipeline_status = next((code for code in reversed(statuses) if code != 0), 0)
            else:
                pipeline_status = statuses[-1]
        finally:
            for stage in processes:
                if stage.poll() is None:
                    stage.kill()
                stage.wait()
                for stream in (stage.stdout, stage.stderr, stage.stdin):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
        final_status = pipeline_status
    return final_status


def _fixed_script_command(argv):
    executable = _source_read_executable(argv[0])
    # Literal patterns and formats must never become command options.
    if argv[0] == 'grep':
        return [executable, *argv[1:-1], '--', argv[-1]]
    if argv[0] == 'printf':
        return [executable, '--', *argv[1:]]
    return [executable, *argv[1:]]


def fixed_source_read_main(descriptor):
    with os.fdopen(descriptor, 'rb', closefd=True) as source:
        plan = json.load(source)
        if not isinstance(plan, dict):
            raise ValueError('Fixed source-read request is malformed.')
    sys.exit(_run_fixed_script(plan))


def source_read_process(plan, cwd, runtime):
    if not isinstance(plan, dict):
        raise ValueError('Fixed source-read request is malformed.')
    program = plan.get('program')
    if program == 'fixed_script':
        return _fixed_script_process(plan, cwd, runtime)
    executable = _source_read_executable(program)
    if program == 'grep':
        flags = plan.get('flags')
        if (not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags)
                or any(flag not in _SCRIPT_FLAGS for flag in flags)
                or len(flags) > 2
                or not isinstance(plan.get('pattern'), str)
                or not isinstance(plan.get('path'), str)):
            raise ValueError('Fixed grep request is malformed.')
        argv = [executable, *flags, '--', plan['pattern'], _literal_source_path(plan['path'])]
    else:
        paths = plan.get('paths')
        if not isinstance(paths, list) or not paths:
            raise ValueError('Fixed source-read request has no paths.')
        paths = [_literal_source_path(path) for path in paths]
        if program == 'sha256sum':
            argv = [executable, *paths]
        elif program == 'wc':
            argv = [executable, '-c', *paths]
        elif program == 'stat':
            argv = [executable, '-c', '%s', *paths]
        else:
            raise ValueError('Fixed source-read program is not supported.')
    return subprocess.Popen(argv, shell=False, cwd=cwd, start_new_session=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=source_read_environment(runtime))


def run(request):
    execution_timeout = _validated_execution_timeout_seconds(request)
    receipt(request, {'event': 'starting', 'cleanup_confirmed': False,
                       'submission_state': 'submitted'})
    op_tmp = None
    try:
        if request.get('source_read') is not None:
            # The fixed read must not inherit the unrestricted runner environment, but its
            # output threads still need the same private log directory as other commands.
            if request.get('runtime'):
                runtime_paths(request['runtime'])
            process = source_read_process(request['source_read'], request['cwd'],
                                          request.get('runtime'))
        else:
            environment = runtime_environment(request.get('runtime'))
            op_tmp = _create_op_tmp(request, environment)
            child_env = {**(environment if environment is not None else os.environ),
                         'PLUMB_OP_TMP': op_tmp}
            process = subprocess.Popen(request['command'], shell=True, cwd=request['cwd'],
                                       start_new_session=True, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env)
    except (OSError, ValueError) as error:
        if op_tmp:
            shutil.rmtree(op_tmp, ignore_errors=True)
        extra = {}
        if request.get('cleanup_paths') is not None:
            removed, errors = _cleanup_declared_paths(request.get('cleanup_paths'))
            extra = {'cleanup_paths_removed': removed, 'cleanup_paths_errors': errors}
        receipt(request, {'event': 'finished', 'exit_code': None, 'error': str(error),
                          'cancelled': False, 'cleanup_confirmed': True, **extra})
        return
    if op_tmp:
        request = {**request, '_op_tmp': op_tmp}
    outcome = execute(process, request, execution_timeout_s=execution_timeout)
    try:
        receipt(request, outcome)
    except OSError as error:
        emit({**outcome, 'receipt_error': str(error)})


def _validated_execution_timeout_seconds(request):
    timeout = request.get('execution_timeout_s')
    if timeout is None:
        timeout = DEFAULT_EXECUTION_TIMEOUT_SECONDS
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError('execution_timeout_s must be a number of seconds.')
    timeout = float(timeout)
    if not MIN_EXECUTION_TIMEOUT_SECONDS <= timeout <= MAX_EXECUTION_TIMEOUT_SECONDS:
        raise ValueError('execution_timeout_s must be between '
                         f'{MIN_EXECUTION_TIMEOUT_SECONDS:g} and {MAX_EXECUTION_TIMEOUT_SECONDS:g} seconds.')
    return timeout


def execute(process, request, execution_timeout_s=None):
    timeout_s = (_validated_execution_timeout_seconds(request)
                 if execution_timeout_s is None else float(execution_timeout_s))
    deadline = time.monotonic() + timeout_s
    started_at = time.monotonic()
    log_errors = []
    failed = threading.Event()
    timed_out = threading.Event()
    threads = [threading.Thread(target=pump, args=(stream, kind, request.get('runtime'), log_errors, failed), daemon=True)
               for stream, kind in ((process.stdout, 'stdout'), (process.stderr, 'stderr'))]
    cancellation = threading.Event()
    error = None
    cleanup_paths_removed = None
    cleanup_paths_errors = None
    try:
        for thread in threads:
            thread.start()
        threading.Thread(target=watch_input, args=(cancellation, request.get('_pending_input', b'')),
                         kwargs={'allow_stdin_eof': False}, daemon=True).start()
        receipt(request, {'event': 'started', 'pid': process.pid, 'cleanup_confirmed': False}, durable=False)
        poll_wait = 0.01
        while process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out.set()
                break
            if cancellation.wait(min(poll_wait, remaining)) or _DISCONNECTED.is_set() or failed.is_set():
                break
            if poll_wait < 0.1:
                poll_wait = min(0.1, poll_wait * 2.0)
    except OSError as failure:
        error = str(failure)
    finally:
        cleanup_started = time.monotonic()
        clean, cleanup_error = cleanup_outcome(process)
        if clean:
            process.wait()
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=2)
        op_tmp = request.get('_op_tmp')
        if op_tmp:
            shutil.rmtree(op_tmp, ignore_errors=True)
        if request.get('cleanup_paths') is not None:
            cleanup_paths_removed, cleanup_paths_errors = _cleanup_declared_paths(
                request.get('cleanup_paths')
            )
        cleanup_elapsed_s = max(0.0, time.monotonic() - cleanup_started)
    timeout_error = (f'Command execution exceeded its {timeout_s:g} second execution deadline.'
                     if timed_out.is_set() else None)
    pipe_drain_error = (
        'Output stream remained open after command process-group exit; '
        'cleanup unconfirmed until runner lock releases.'
        if clean and any(t.is_alive() for t in threads) else None
    )
    # This confirms the launched process group only, not services intentionally created by it.
    return {'event': 'finished', 'pid': process.pid, 'exit_code': process.poll(),
            'error': (timeout_error or error
                      or (cleanup_error['error'] if cleanup_error else None)
                      or '; '.join(log_errors) or pipe_drain_error or None),
            'cleanup_error': cleanup_error,
            'cancelled': cancellation.is_set() or _DISCONNECTED.is_set(),
            'timed_out': timed_out.is_set(),
            'effective_execution_timeout_s': timeout_s,
            'elapsed_s': max(0.0, time.monotonic() - started_at),
            'cleanup_elapsed_s': cleanup_elapsed_s,
            **({'error_code': 'command_timeout',
                'timeout_source': 'remote_command_timeout'}
               if timed_out.is_set() else {}),
            **({'cleanup_paths_removed': cleanup_paths_removed,
                'cleanup_paths_errors': cleanup_paths_errors}
               if cleanup_paths_removed is not None else {}),
            'cleanup_confirmed': clean and not any(t.is_alive() for t in threads)}


def main():
    try:
        if len(sys.argv) == 3 and sys.argv[1] == '--fixed-source-read':
            fixed_source_read_main(int(sys.argv[2]))
        elif len(sys.argv) > 1:
            protocol_main(json.loads(sys.argv[1]))
        else:
            run(read_initial_request())
    except (OSError, ValueError) as error:
        emit({'event': 'failed', 'error': str(error), 'cleanup_confirmed': False})


if __name__ == '__main__':
    main()
