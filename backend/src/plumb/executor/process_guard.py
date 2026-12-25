"""Launch only after the parent has persisted ownership and sent a complete handshake."""

import json
import os
import select
import signal
import subprocess
import sys
import time

POLL_SECONDS = 0.05
WRITE_CHUNK_BYTES = 64 * 1024


def main():
    _enable_subreaper()
    # EOF before a complete message means the coordinator died before authorizing this launch.
    try:
        message = json.load(sys.stdin)
    except (ValueError, OSError):
        return 125
    descriptor = int(sys.argv[1])
    if os.getppid() != message['parent_pid']:
        return 125
    timeout = message['timeout_s']
    deadline = time.monotonic() + timeout if timeout is not None else None
    stopping = [False]
    signal.signal(signal.SIGTERM, lambda *_: stopping.__setitem__(0, True))
    try:
        process = subprocess.Popen(sys.argv[2:], stdin=subprocess.PIPE, pass_fds=(descriptor,))
    except FileNotFoundError:
        return 127
    pending = message['prompt'].encode()
    terminated = False
    if not _write_stdin(process, pending, deadline, stopping, message['parent_pid']):
        _terminate_owned_group(process)
        terminated = True
    while _poll_and_reap(process) is None:
        if _stopped(deadline, stopping, message['parent_pid']):
            _terminate_owned_group(process)
            terminated = True
            break
        select.select((), (), (), POLL_SECONDS)
    # A group SIGTERM can arrive while we sleep. A child that handles it and exits
    # cleanly can end the poll loop before the stop flag is checked inside it.
    if not terminated and (stopping[0] or os.getppid() != message['parent_pid']):
        _terminate_owned_group(process)
        terminated = True
    _poll_and_reap(process)
    rc = process.returncode if process.returncode is not None else process.wait()
    return _normalize_guard_exit_code(rc, terminated=terminated)


def _write_stdin(process, pending, deadline, stopping, parent_pid):
    fd = process.stdin.fileno()
    os.set_blocking(fd, False)
    view = memoryview(pending)
    while view:
        _poll_and_reap(process)
        if _stopped(deadline, stopping, parent_pid):
            return False
        _, writable, _ = select.select((), (fd,), (), POLL_SECONDS)
        if not writable:
            continue
        try:
            written = os.write(fd, view[:WRITE_CHUNK_BYTES])
        except BlockingIOError:
            continue
        except BrokenPipeError:
            break  # A child may intentionally finish without consuming the full prompt.
        view = view[written:]
    try:
        process.stdin.close()
    except BrokenPipeError:
        pass
    return True


def _stopped(deadline, stopping, parent_pid):
    return (stopping[0] or os.getppid() != parent_pid
            or (deadline is not None and time.monotonic() >= deadline))


def _enable_subreaper() -> None:
    if hasattr(signal, 'SIGCHLD'):
        try:
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
    if not sys.platform.startswith('linux'):
        return
    try:
        import ctypes

        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        # PR_SET_CHILD_SUBREAPER = 36 on Linux
        libc.prctl(36, 1, 0, 0, 0)
    except Exception:
        pass


def _waitstatus_to_returncode(sts: int) -> int | None:
    if hasattr(os, 'WIFSTOPPED') and os.WIFSTOPPED(sts):
        return None
    if hasattr(os, 'WIFCONTINUED') and os.WIFCONTINUED(sts):
        return None
    try:
        return os.waitstatus_to_exitcode(sts)
    except ValueError:
        return None


def _reap_children_nohang(process=None) -> int | None:
    target_pid = getattr(process, 'pid', None)
    while True:
        try:
            pid, sts = os.waitpid(-1, os.WNOHANG)
            if pid <= 0:
                break
        except (ChildProcessError, OSError):
            break
        if target_pid is not None and pid == target_pid and process.returncode is None:
            rc = _waitstatus_to_returncode(sts)
            if rc is not None:
                process.returncode = rc
    return getattr(process, 'returncode', None)


def _poll_and_reap(process=None) -> int | None:
    if process is None:
        _reap_children_nohang()
        return None
    process.poll()
    return _reap_children_nohang(process)


def _normalize_guard_exit_code(rc: int | None, *, terminated: bool) -> int:
    if rc is None:
        return 128 + signal.SIGTERM
    if rc < 0:
        return min(255, 128 + (-rc))
    if terminated and rc == 0:
        return 128 + signal.SIGTERM
    return rc


def _other_pgrp_pids(pgrp: int, self_pid: int) -> list[int] | None:
    proc_dir = '/proc'
    if not os.path.isdir(proc_dir):
        return None
    others: list[int] = []
    try:
        entries = os.listdir(proc_dir)
    except OSError:
        return None
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == self_pid:
            continue
        try:
            with open(f'/proc/{pid}/stat', 'rb') as fh:
                raw = fh.read(512)
        except OSError:
            continue
        rparen = raw.rfind(b')')
        if rparen < 0:
            continue
        fields = raw[rparen + 2:].split()
        if len(fields) < 3:
            continue
        try:
            state = fields[0]
            entry_pgrp = int(fields[2])
        except ValueError:
            continue
        if entry_pgrp == pgrp and state != b'Z':
            others.append(pid)
    return others


def _await_group_drain(process, pgrp: int, self_pid: int, window_s: float) -> bool:
    deadline = time.monotonic() + max(0.02, float(window_s))
    while time.monotonic() < deadline:
        rc = _poll_and_reap(process)
        others = _other_pgrp_pids(pgrp, self_pid)
        proc_done = process is None or rc is not None
        if proc_done and (others == [] or (others is None and process is not None)):
            return True
        time.sleep(0.01)
    return False


def _terminate_owned_group(process=None, *, grace_s: float = 0.12):
    # This process created/owns its session group. Recovery never signals a persisted PID which
    # might have been reused; the original guardian performs the bounded orphan cleanup itself
    # and reaps children before exiting so container PID 1 never retains zombie group members.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    pgrp = os.getpgrp()
    self_pid = os.getpid()
    try:
        os.killpg(pgrp, signal.SIGTERM)
    except ProcessLookupError:
        _poll_and_reap(process)
        return
    if _await_group_drain(process, pgrp, self_pid, grace_s):
        return

    if process is not None and _poll_and_reap(process) is None:
        try:
            process.kill()
        except ProcessLookupError:
            pass
    for pid in _other_pgrp_pids(pgrp, self_pid) or ():
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass

    if _await_group_drain(process, pgrp, self_pid, 0.20):
        return
    rem = _other_pgrp_pids(pgrp, self_pid)
    if rem is None and process is not None and _poll_and_reap(process) is not None:
        return
    if rem != []:
        try:
            os.killpg(pgrp, signal.SIGKILL)
        except ProcessLookupError:
            pass


if __name__ == '__main__':
    raise SystemExit(main())
