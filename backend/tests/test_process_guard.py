"""Regression tests for the guard's bounded stdin handoff."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest

from plumb.executor.bounded_process_io import communicate_bounded
from plumb.executor.process_guard import POLL_SECONDS

GUARD = os.path.join(os.path.dirname(__file__), '..', 'src', 'plumb', 'executor', 'process_guard.py')


class ProcessGuardTest(unittest.TestCase):
    def test_large_input_completes_after_child_delay(self):
        # The child deliberately leaves the OS pipe full during the guard's first poll.
        # Older code then retried communicate(None), abandoned the remaining bytes, and
        # kept the worker blocked waiting for an EOF that could never arrive.
        payload = b'x' * (2 * 1024 * 1024)
        child = (
            'import time\n'
            'time.sleep(0.25)\n'
            'data = __import__("sys").stdin.buffer.read()\n'
            'print(len(data), flush=True)\n'
        )
        stdout, returncode = self._run_guard(payload, child, timeout_s=20)
        self.assertEqual(returncode, 0)
        self.assertEqual(stdout, f'{len(payload)}\n'.encode())

    def test_deadline_terminates_owned_group(self):
        child = 'import time\ntime.sleep(30)\n'
        stdout, returncode = self._run_guard(b'', child, timeout_s=0.2, parent_timeout=5)
        self.assertNotEqual(returncode, 0)
        self.assertEqual(stdout, b'')

    def test_external_group_stop_marks_clean_child_exit_as_terminated(self):
        child = (
            'import signal, sys, time\n'
            'signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n'
            'print("ready", flush=True)\n'
            'time.sleep(3)\n'
        )
        with tempfile.TemporaryFile() as ownership:
            command = [sys.executable, os.path.abspath(GUARD), str(ownership.fileno()),
                       sys.executable, '-c', child]
            with subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, pass_fds=(ownership.fileno(),),
            ) as guard:
                guard.stdin.write(json.dumps(dict(prompt='', parent_pid=os.getpid(), timeout_s=5)).encode())
                guard.stdin.close()
                self.assertEqual(guard.stdout.readline(), b'ready\n')
                self.assertEqual(os.getpgid(guard.pid), guard.pid)
                os.killpg(guard.pid, signal.SIGTERM)
                self.assertEqual(guard.wait(timeout=6), 128 + signal.SIGTERM)
                self.assertEqual(guard.stderr.read(), b'')

    def test_bounded_io_partial_ascii_write_and_output(self):
        payload = b'x' * (2 * 1024 * 1024)
        child = (
            'import time\n'
            'time.sleep(0.25)\n'
            'data = __import__("sys").stdin.buffer.read()\n'
            'print(len(data), flush=True)\n'
        )
        with subprocess.Popen([sys.executable, '-c', child], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as process:
            stdout, stderr, stopped = communicate_bounded(
                process, input_bytes=payload, stopped_reason=lambda: None, poll_s=POLL_SECONDS)
            self.assertIsNone(stopped)
            self.assertEqual(stderr, b'')
            self.assertEqual(stdout, f'{len(payload)}\n'.encode())
            self.assertEqual(process.returncode, 0)

    def test_bounded_io_enforces_output_limit(self):
        child = (
            'import sys, time\n'
            'sys.stdout.write("x" * (1024 * 1024 + 1))\n'
            'sys.stdout.flush()\n'
            'time.sleep(10)\n'
        )
        with subprocess.Popen([sys.executable, '-c', child], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as process:
            stdout, stderr, stopped = communicate_bounded(
                process, input_bytes=b'', stopped_reason=lambda: None, poll_s=POLL_SECONDS,
                output_limit=1024 * 1024)
            self.assertEqual(stopped, 'output_limit')
            self.assertGreater(len(stdout), 1024 * 1024)
            self.assertEqual(stderr, b'')
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)

    def _run_guard(self, payload, child, *, timeout_s, parent_timeout=20):
        with tempfile.TemporaryFile() as ownership:
            command = [sys.executable, os.path.abspath(GUARD), str(ownership.fileno()),
                       sys.executable, '-c', child]
            process = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, pass_fds=(ownership.fileno(),),
            )
            handshake = json.dumps({'prompt': payload.decode('latin-1'),
                                   'parent_pid': os.getpid(), 'timeout_s': timeout_s})
            # The process guard is deliberately launched in its own process group so a timeout
            # cleanup in the child cannot signal this test runner.
            stdout, stderr = process.communicate(handshake.encode(), timeout=parent_timeout)
            self.assertEqual(stderr, b'', stderr)
            return stdout, process.returncode

    def test_report03_a1_nonzero_exit_preserved_across_poll_reap_window_and_signals(self):
        # 1) Non-zero child exit code (7) alongside orphan grandchild exit must never become 0
        child_exit7 = (
            'import subprocess, sys\n'
            'subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(0)"])\n'
            'sys.exit(7)\n'
        )
        _out, rc7 = self._run_guard(b'', child_exit7, timeout_s=10)
        self.assertEqual(rc7, 7)

        # 2) Signal death (SIGKILL = 9) normalizes to 128 + 9 = 137 (never 256 - 9 = 247)
        child_sigkill = 'import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n'
        _out, rc_kill = self._run_guard(b'', child_sigkill, timeout_s=10)
        self.assertEqual(rc_kill, 128 + signal.SIGKILL)

        # 3) Forced deadline termination where child traps SIGTERM and calls sys.exit(0) still returns 143
        child_trap_zero = (
            'import signal, sys, time\n'
            'signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n'
            'time.sleep(30)\n'
        )
        _out, rc_term = self._run_guard(b'', child_trap_zero, timeout_s=0.15, parent_timeout=5)
        self.assertEqual(rc_term, 128 + signal.SIGTERM)


if __name__ == '__main__':
    unittest.main()
