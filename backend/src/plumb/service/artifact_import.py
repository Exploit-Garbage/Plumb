"""Bind an authorized product version to immutable bytes before any research dispatch."""

import base64
import json
import os
import stat
from pathlib import Path

from plumb.contracts.scope import read_targets
from plumb.kernel.execution import execution_block_reason

MAX_FILES = 4096
MAX_BYTES = 64 * 1024 * 1024


def import_artifacts(service, task_id, artifacts):
    store, evidence, ids = service._store, service._evidence, service._ids
    task = service._require_task(task_id).record
    if reason := execution_block_reason(store, task_id):
        raise ValueError(reason)
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError('Supply at least one local artifact with an explicit version.')
    if store.list_work_orders(task_id):
        raise ValueError('Artifacts must be bound before work is dispatched.')
    if store.list_events(task_id, kinds=('artifact_import',)):
        raise ValueError('This task already binds immutable artifacts; create a new version task.')
    snapshots = _capture(artifacts, task.read_roots)
    entries = []
    for snapshot in snapshots:
        artifact_id = ids.mint('artifact')
        payload = {**snapshot, 'artifact_id': artifact_id, 'source_id': artifact_id,
                   'simulation': True}
        evidence.put(task_id, artifact_id, json.dumps(payload, ensure_ascii=False).encode(),
                     kind='artifact_snapshot')
        entries.append({key: payload[key] for key in
                        ('artifact_id', 'path', 'artifact_type', 'version', 'encoding', 'relative_path')}
                       | {'evidence_id': artifact_id})
    manifest = {'artifacts': entries, 'inputs': [row['evidence_id'] for row in entries],
                'simulation': True}
    with store.transaction() as transaction:
        if reason := execution_block_reason(transaction, task_id):
            raise ValueError(reason)
        if transaction.list_work_orders(task_id) or transaction.list_events(
                task_id, kinds=('artifact_import',)):
            raise ValueError('A concurrent operation already bound or started this task.')
        transaction.append_event(ids.mint('evt'), {
            'task_id': task_id, 'kind': 'artifact_import', **manifest,
        })
    return manifest


def _capture(artifacts, roots):
    snapshots, total, seen = [], 0, set()
    for selection, item in enumerate(artifacts, 1):
        if not isinstance(item, dict) or set(item) != {'path', 'artifact_type', 'version'}:
            raise ValueError('Artifacts require exactly path, artifact_type and version.')
        if item['artifact_type'] not in ('source', 'jar', 'elf'):
            raise ValueError('Artifact type must be source, jar or elf.')
        if not isinstance(item['version'], str) or not item['version'].strip():
            raise ValueError('Artifact version must be explicit nonempty text.')
        path = Path(read_targets((item['path'],), roots)[0])
        directory_input = path.is_dir()
        for filename, content in _files(path):
            if filename in seen:
                raise ValueError(f'Artifact appears more than once: {filename}')
            seen.add(filename)
            total += len(content)
            if total > MAX_BYTES or len(seen) > MAX_FILES:
                raise ValueError('Artifact import exceeds 4096 files or 64 MiB.')
            encoding, text = _encode(content)
            relative = str(Path(filename).relative_to(path)) if directory_input else path.name
            snapshots.append({**item, 'path': filename, 'encoding': encoding, 'content': text,
                              'relative_path': f'{selection}/{relative}'})
    if not snapshots:
        raise ValueError('Artifact selection contains no regular files.')
    return snapshots


def _files(path, *, max_bytes=MAX_BYTES, directories=True):
    # Pin every directory descriptor: a path rename/symlink race cannot expand host read authority.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        yield from _entry(directory, path.name, str(path), max_bytes, directories)
    finally:
        os.close(directory)


def _entry(parent, name, path, max_bytes=MAX_BYTES, directories=True):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(descriptor)
        if stat.S_ISDIR(info.st_mode):
            if not directories:
                raise ValueError('Source permit selects one regular file, not a directory.')
            for child in sorted(os.listdir(descriptor)):
                yield from _entry(descriptor, child, str(Path(path) / child), max_bytes, directories)
            return
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f'Artifact must contain only regular unlinked files: {path}')
        with os.fdopen(os.dup(descriptor), 'rb') as stream:
            content = stream.read(max_bytes + 1)
        if len(content) > max_bytes:
            raise ValueError(f'Artifact file exceeds the permitted byte limit: {path}')
        yield path, content
    finally:
        os.close(descriptor)


def _encode(content):
    try:
        return 'utf-8', content.decode('utf-8')
    except UnicodeDecodeError:
        return 'base64', base64.b64encode(content).decode('ascii')
