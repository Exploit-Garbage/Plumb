"""Retain process ownership while relaying an unbuffered, bidirectional stdio stream."""

import json
import os
import signal
import subprocess
import sys
import time

from process_guard import (
    _enable_subreaper,
    _normalize_guard_exit_code,
    _poll_and_reap,
    _terminate_owned_group,
)


def _bootstrap():
    # A buffered readline may consume the first RPC as well as this launch receipt.
    payload = bytearray()
    while True:
        char = os.read(0, 1)
        if not char:
            return None
        if char == b'\n':
            return json.loads(payload)
        payload.extend(char)


def main():
    _enable_subreaper()
    message = _bootstrap()
    if message is None or os.getppid() != message['parent_pid']:
        return 125
    descriptor = int(sys.argv[1])
    stopping = [False]
    signal.signal(signal.SIGTERM, lambda *_: stopping.__setitem__(0, True))
    try:
        process = subprocess.Popen(sys.argv[2:], pass_fds=(descriptor,) if descriptor >= 0 else ())
    except FileNotFoundError:
        return 127
    while True:
        if stopping[0] or os.getppid() != message['parent_pid']:
            _terminate_owned_group(process)
            code = _poll_and_reap(process)
            return _normalize_guard_exit_code(code, terminated=True)
        code = _poll_and_reap(process)
        if code is not None:
            return _normalize_guard_exit_code(code, terminated=False)
        time.sleep(0.02)


if __name__ == '__main__':
    raise SystemExit(main())
