"""Unit tests for head+tail output circuit breakers in lab_runner and lab_ssh."""

import base64
import codecs
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

from plumb.adapters import lab_runner, lab_ssh


def _initial_ssh_state():
    return {
        'stdout': [],
        'stderr': [],
        'receipt': {'event': 'finished', 'exit_code': 0, 'cleanup_confirmed': True},
        'buffer': b'',
        'pid': 123,
        'decoders': {
            key: codecs.getincrementaldecoder('utf-8')('replace')
            for key in ('stdout', 'stderr')
        },
    }


def _pump_bytes(payload: bytes, *, log_path=None, head_limit=64 * 1024,
                tail_limit=192 * 1024, log_limit=32 * 1024 * 1024):
    r_fd, w_fd = os.pipe()
    emitted = []
    errors = []
    failed = threading.Event()

    def writer():
        try:
            view = memoryview(payload)
            offset = 0
            while offset < len(view):
                written = os.write(w_fd, view[offset:offset + 32768])
                offset += written
        finally:
            os.close(w_fd)

    t = threading.Thread(target=writer)
    t.start()
    try:
        out_f = open(log_path, 'wb') if log_path else None
        try:
            with os.fdopen(r_fd, 'rb', buffering=0) as reader:
                with patch.object(lab_runner, 'emit', side_effect=emitted.append):
                    lab_runner.pump_output(
                        reader, 'stdout', out_f, errors, failed,
                        log_path=log_path,
                        head_limit=head_limit,
                        tail_limit=tail_limit,
                        log_limit=log_limit,
                    )
        finally:
            if out_f:
                out_f.close()
    finally:
        t.join(timeout=10)

    reconstructed = b''.join(base64.b64decode(frame['data']) for frame in emitted if frame.get('event') == 'stdout')
    return reconstructed, emitted, errors, failed.is_set()


class LabOutputBoundsTest(unittest.TestCase):
    def test_runner_lossless_below_and_at_256k_limit(self):
        for size in (128, 64 * 1024, 150 * 1024, 256 * 1024):
            payload = (b'HEAD_' + b'A' * (size - 10) + b'_TAIL')
            self.assertEqual(len(payload), size)
            reconstructed, _frames, errors, failed = _pump_bytes(payload)
            self.assertFalse(failed)
            self.assertEqual(errors, [])
            self.assertEqual(reconstructed, payload)

    def test_runner_truncates_middle_preserves_head_and_tail_and_caps_remote_log(self):
        head_marker = b'FIRST_FATAL_ERROR_MARKER\n'
        tail_marker = b'\nFINAL_EXIT_SUMMARY_MARKER'
        middle = b'DO YOU ACCEPT THE TERMS OF THIS LICENSE AGREEMENT? (Y/N):\n' * 40000
        payload = head_marker + middle + tail_marker

        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, 'op-1.stdout')
            reconstructed, _frames, errors, failed = _pump_bytes(
                payload,
                log_path=log_path,
                head_limit=4096,
                tail_limit=8192,
                log_limit=65536,
            )
            self.assertFalse(failed)
            self.assertEqual(errors, [])
            self.assertTrue(reconstructed.startswith(head_marker))
            self.assertTrue(reconstructed.endswith(tail_marker))
            self.assertIn(b'plumb: truncated ', reconstructed)
            self.assertIn(log_path.encode('utf-8'), reconstructed)
            self.assertLess(len(reconstructed), 4096 + 8192 + 512)
            self.assertEqual(os.path.getsize(log_path), 65536)

    def test_ssh_local_receiver_lossless_up_to_limit_and_caps_flood(self):
        state_small = _initial_ssh_state()
        small_text = 'BEGIN_' + ('x' * (100 * 1024)) + '_END'
        lab_ssh._frame({'event': 'stdout', 'data': base64.b64encode(small_text.encode()).decode()}, state_small, None)
        res_small = lab_ssh._result(state_small)
        self.assertEqual(res_small['stdout'], small_text)

        state_big = _initial_ssh_state()
        head = 'START_MARKER\n'
        tail = '\nEND_MARKER'
        flood = head + ('SPAM_LINE_0123456789\n' * 40000) + tail
        chunk_size = 32768
        for idx in range(0, len(flood), chunk_size):
            piece = flood[idx:idx + chunk_size]
            lab_ssh._frame(
                {'event': 'stdout', 'data': base64.b64encode(piece.encode()).decode()},
                state_big,
                None,
            )
        res_big = lab_ssh._result(state_big)
        self.assertTrue(res_big['stdout'].startswith(head))
        self.assertTrue(res_big['stdout'].endswith(tail))
        self.assertIn('plumb: truncated ', res_big['stdout'])
        self.assertLess(
            len(res_big['stdout']),
            lab_ssh.MAX_CAPTURED_HEAD_CHARS + lab_ssh.MAX_CAPTURED_TAIL_CHARS + 512,
        )

    def test_documentation_ssl_context_loads_fallback_ca_bundle_when_default_store_empty(self):
        from plumb.adapters import documentation

        class _FakeEmptyContext:
            def __init__(self):
                self._certs = []
                self.loaded_paths = []

            def get_ca_certs(self):
                return list(self._certs)

            def load_verify_locations(self, cafile=None):
                self.loaded_paths.append(cafile)
                self._certs.append({'subject': cafile})

        fake_ctx = _FakeEmptyContext()
        with patch.object(documentation.ssl, 'create_default_context', return_value=fake_ctx):
            ctx = documentation._ssl_context()
        self.assertIs(ctx, fake_ctx)
        self.assertGreaterEqual(len(ctx.get_ca_certs()), 1)
        self.assertGreaterEqual(len(fake_ctx.loaded_paths), 1)


if __name__ == '__main__':
    unittest.main()
