"""Explicit transfer of a complete recorded tool snapshot, never its screen preview."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from uuid import uuid4


def record_text(record, task_id):
    return json.dumps({'task_id': task_id, 'content_role': 'recorded_tool_snapshot',
                       'source_note': 'All acquired fields; any source truncation remains as recorded.',
                       **record}, ensure_ascii=False, indent=2) + '\n'


def copy_record(text):
    from plumb.cli.i18n import tr

    # OSC52 has no portable success receipt. Use a local clipboard provider whose
    # completed process acknowledges the write; remote terminals use explicit export.
    if os.environ.get('SSH_CONNECTION') or os.environ.get('SSH_TTY'):
        raise ValueError(tr(
            '远程终端无法确认本机剪贴板；按 x 显式导出完整记录。',
            'Cannot confirm local clipboard over SSH; press x to export the full record.',
        ))
    command = _clipboard_command()
    if command is None:
        raise ValueError(tr(
            '当前环境没有可确认的剪贴板接口；按 x 显式导出完整记录。',
            'No verifiable clipboard backend found; press x to export the full record.',
        ))
    try:
        result = subprocess.run(command, input=text.encode('utf-8'), stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError(tr(
            '剪贴板未确认写入；按 x 显式导出完整记录。',
            'Clipboard write unconfirmed; press x to export the full record.',
        )) from error
    if result.returncode:
        raise ValueError(tr(
            '剪贴板写入失败；按 x 显式导出完整记录。',
            'Clipboard write failed; press x to export the full record.',
        ))


def _clipboard_command():
    if sys.platform == 'darwin' and (program := shutil.which('pbcopy')):
        return [program]
    if os.environ.get('WAYLAND_DISPLAY') and (program := shutil.which('wl-copy')):
        return [program, '--type', 'text/plain;charset=utf-8']
    if os.environ.get('DISPLAY') and (program := shutil.which('xclip')):
        return [program, '-selection', 'clipboard', '-in']
    return None


def _safe_export_name(suggested_name):
    if not isinstance(suggested_name, str) or not suggested_name.strip():
        return 'tool-record-' + uuid4().hex + '.txt'
    import re
    base = Path(suggested_name.strip().replace('\\', '/')).name
    stem = re.sub(r'[^A-Za-z0-9._-]+', '_', Path(base).stem).strip('._-') or 'record'
    suffix = re.sub(r'[^A-Za-z0-9.]+', '', Path(base).suffix)
    if not suffix or len(suffix) > 12 or not suffix.startswith('.'):
        suffix = '.txt'
    return f'{stem[:64]}-{uuid4().hex[:8]}{suffix}'


def export_record(text, workspace, *, suggested_name=None):
    directory = Path(workspace).resolve(strict=True) / 'terminal-exports'
    directory.mkdir(mode=0o700, exist_ok=True)
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = _safe_export_name(suggested_name)
    try:
        return _write_private(descriptor, directory, name, text)
    finally:
        os.close(descriptor)


def _write_private(directory_fd, directory, name, text):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    descriptor = os.open(name, flags, 0o600, dir_fd=directory_fd)
    try:
        with os.fdopen(descriptor, 'wb') as output:
            output.write(text.encode('utf-8'))
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        os.unlink(name, dir_fd=directory_fd)
        raise
    return directory / name
