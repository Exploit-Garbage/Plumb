"""Atomic receipt snapshots and short, process-safe profile updates."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import tempfile

from plumb.executor.output_schema import DEFAULT_OUTPUT_SCHEMA_MODE


@dataclass(frozen=True)
class ReceiptSnapshot:
    path: Path
    body: dict | None
    state: str | None = None


def read_snapshot(path):
    path = Path(path).expanduser().resolve()
    try:
        body = json.loads(path.read_text())
    except FileNotFoundError:
        return ReceiptSnapshot(path, None, 'missing')
    except (OSError, ValueError):
        return ReceiptSnapshot(path, None, 'unreadable')
    if (not isinstance(body, dict) or not isinstance(body.get('profiles'), list)
            or any(not isinstance(row, dict) for row in body['profiles'])):
        return ReceiptSnapshot(path, None, 'unreadable')
    return ReceiptSnapshot(path, body)


def identity_value(receipt, key):
    if key == 'output_schema_mode':
        return receipt.get(key) or DEFAULT_OUTPUT_SCHEMA_MODE
    return receipt.get(key, False if key in ('network_access', 'lab_observation_mode') else None)


@contextmanager
def _receipt_lock(output):
    output.parent.mkdir(parents=True, exist_ok=True)
    # A stable sidecar survives replace; locking the JSON inode would split writers.
    path = output.with_name('.' + output.name + '.lock')
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def save_receipt(output, result):
    output = Path(output).expanduser().resolve()
    with _receipt_lock(output):
        result = {**result, 'recorded_at': datetime.now(timezone.utc).isoformat()}
        previous = json.loads(output.read_text()) if output.is_file() else {'profiles': []}
        rows = [row for row in previous['profiles'] if not _same_contract(row, result)]
        _replace_receipt(output, {'profiles': [*rows, result]})
    return result


def _same_contract(row, result):
    keys = ('profile', 'transport', 'documentation_search', 'provider_id', 'provider_base_url',
            'model', 'provider_catalog', 'declared_tool_shapes', 'network_access',
            'lab_observation_mode', 'output_schema_mode')
    native = lambda value: value.get('native_subagents', 'subagents' in value.get('features', ()))
    return (all(identity_value(row, key) == identity_value(result, key) for key in keys)
            and native(row) == native(result))


def _replace_receipt(output, body):
    with tempfile.NamedTemporaryFile(mode='w', dir=output.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(body, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.close()
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
