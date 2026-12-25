"""Pure transport-agnostic helpers shared by SSH and Docker lab adapters."""

from __future__ import annotations

import codecs
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import stat

RUNNER_PROTOCOL = 'lab-runner/v2'
MAX_RUNNER_RECEIPT_BYTES = 64 * 1024
_OBSERVATION_SCRIPT_PATH = Path(__file__).with_name('lab_observation.py')


def _runner_envelope(path: str, runtime: dict | None = None) -> dict:
    operation_id = (
        (runtime.get('operation_id') if isinstance(runtime, dict) else None)
        or PurePosixPath(path).stem
    )
    return {
        'runner_protocol': RUNNER_PROTOCOL,
        'operation_id': operation_id,
        'receipt_path': path,
        'runtime': runtime,
    }


def _text_page_bytes(source, data: bytes, offset: int, size: int, cancelled=None) -> bytes:
    """Trim trailing incomplete multi-byte UTF-8 sequences at page boundaries."""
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


def _read_result(body: dict) -> dict:
    return {
        'status': 'succeeded',
        'exit_code': 0,
        'cleanup_confirmed': True,
        'stdout': json.dumps(body, ensure_ascii=False),
        'stderr': '',
        'document': body,
    }


def open_nofollow_regular_file(host_path: Path):
    """Open a regular host file with ``O_NOFOLLOW`` and return ``(file_obj, stat_result)``."""
    fd = os.open(str(host_path), os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f'Target must be a regular file: {host_path}')
        return os.fdopen(fd, 'rb'), st
    except Exception:
        os.close(fd)
        raise


def resolve_volume_host_path(
    host_volume_root: Path | None,
    remote_root: PurePosixPath,
    remote_posix: str,
    *,
    reject_symlinks: bool = True,
) -> Path | None:
    """Resolve a container path inside an optional host volume bind-mount without traversing symlinks."""
    if host_volume_root is None:
        return None
    rpath = PurePosixPath(remote_posix)
    if not rpath.is_absolute():
        return None
    try:
        rel = rpath.relative_to(remote_root)
    except ValueError:
        return None
    cur = host_volume_root
    for part in rel.parts:
        if part in ('', '.', '..'):
            raise ValueError('Invalid relative segment in container volume path.')
        cur = cur / part
        if reject_symlinks and cur.is_symlink():
            raise ValueError(f'Symlink traversal rejected in container volume: {remote_posix}')
    return cur


def receive_host_regular_file_bytes(
    host_path: Path,
    expected_bytes: int | None = None,
    *,
    max_bytes: int | None = None,
) -> tuple[str, bytes, int]:
    """Read a regular host file atomically under ``O_NOFOLLOW`` and verify unchanged size/mtime."""
    fh, st1 = open_nofollow_regular_file(host_path)
    with fh:
        if expected_bytes is not None and st1.st_size != expected_bytes:
            raise ValueError('Source must be a regular file of the expected byte size.')
        if max_bytes is not None and st1.st_size > max_bytes:
            raise ValueError(f'Artifact source exceeds its {max_bytes}-byte size limit.')
        data, st2 = fh.read(st1.st_size + 1), os.fstat(fh.fileno())
    if len(data) != st1.st_size or st2.st_size != st1.st_size or st2.st_mtime != st1.st_mtime:
        raise ValueError('Source changed during artifact reception.')
    return hashlib.sha256(data).hexdigest(), data, len(data)


def format_material_result(body: dict) -> dict:
    error = body.get('selection_error')
    return {
        'status': 'failed' if error else 'succeeded',
        'exit_code': None if error else 0,
        'cleanup_confirmed': True,
        'stdout': json.dumps(body, ensure_ascii=False),
        'stderr': '',
        'material': body,
        **({'error': error['message'], 'code': error['code'], 'deterministic': True,
            'validation': error} if error else {}),
    }


def observe_commands(python_executable: str, descriptor: dict, offset: int = 0, limit: int = 65536) -> str:
    script = _OBSERVATION_SCRIPT_PATH.read_text(encoding='utf-8')
    request = {'descriptor': descriptor, 'offset': offset, 'limit': limit}
    return shlex.join([python_executable, '-c', script, json.dumps(request)])


def run_observe(
    transport,
    python_executable: str,
    descriptor: dict,
    offset: int = 0,
    limit: int = 65536,
    *,
    receipt_path: str | None = None,
    runtime: dict | None = None,
    cancelled=None,
    on_output=None,
) -> dict:
    command = observe_commands(python_executable, descriptor, offset=offset, limit=limit)
    result = transport.run(
        command, '/', receipt_path=receipt_path, runtime=runtime,
        cancelled=cancelled, on_output=on_output,
    )
    if result['status'] != 'succeeded' or not result.get('output_complete'):
        return result
    try:
        body = json.loads(result['stdout'])
        if body['status'] == 'succeeded' and isinstance(body['observation'], dict):
            return {**result, 'observation': body['observation']}
        if (
            body['status'] == 'blocked'
            and isinstance(body.get('blocker_code'), str)
            and isinstance(body.get('error'), str)
        ):
            return {
                **result,
                'status': 'blocked',
                'blocker_code': body['blocker_code'],
                'error': body['error'],
            }
    except (ValueError, KeyError, TypeError):
        pass
    return {
        **result,
        'status': 'blocked',
        'blocker_code': 'observation_result_invalid',
        'error': 'The fixed reader did not return a complete observation.',
    }
