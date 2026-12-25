"""Read-only diagnostics and consistent offline backup/restore of the rewrite store."""

from contextlib import closing
import json
import shutil
import sqlite3
import time
from pathlib import Path

from plumb.kernel import statuses
from plumb.adapters.decompilers import configuration
from plumb.executor.codex_environment import inspect_codex_home_mode
from plumb.persistence.agent_runtime_gc import measure_workspace_storage, prune_workspace_runtime
from plumb.persistence.dialogue_state import turn_owns_execution
from plumb.persistence.provider_cooldown import (
    COLLECTION as COOLDOWN_COLLECTION,
    quota_circuit_status,
)
from plumb.persistence.repository import sqlite_health_status
from plumb.persistence.repository_schema import assert_writable_schema_supported
from plumb.service.operations_restore import restored_dialogue_row


def doctor(service):
    store = service._store
    with store._repo._connect(read_only=True) as db:
        integrity = db.execute('PRAGMA quick_check').fetchone()[0]
        schema = db.execute('PRAGMA user_version').fetchone()[0]
    inflight = [session.record.as_dict() for session in store.list_inflight_sessions()]
    scheduling = getattr(getattr(service, '_kernel', None), 'scheduling', None)
    max_limit = int(getattr(scheduling, 'max_inflight', 4) or 4)
    sqlite_status = sqlite_health_status()
    tools = {name: _tool(executable) for name, executable in {
        'codex': getattr(service._kernel._executor, 'executable', 'codex'),
        'docker': 'docker', 'javap': 'javap', 'ssh': 'ssh'}.items()}
    static = {kind: {'configuration': config, 'blocked_reason': reason}
              for kind in ('jar_decompile', 'elf_decompile') for config, reason in [configuration(kind)]}
    storage = measure_workspace_storage(store, service._evidence)
    codex_home = inspect_codex_home_mode(provider=getattr(service._kernel._executor, 'provider', None))
    clock = getattr(getattr(service, '_kernel', None), '_clock', None)
    now = clock.now() if clock is not None else time.time()
    quota_circuits = []
    for pid, _body, _rev in store._repo.list_collection(COOLDOWN_COLLECTION):
        if circuit := quota_circuit_status(store, pid, now):
            quota_circuits.append(circuit)
    limitations = [
        'No model, daemon, remote-node or executable probe was run.',
        'ELF decompilation requires the externally provisioned licensed tool.',
    ]
    if sqlite_status['wal_reset_advisory']:
        limitations.append(sqlite_status['wal_reset_advisory'])
    return {'database': str(store._repo.path), 'schema_version': schema, 'integrity': integrity,
            'sqlite': sqlite_status,
            'inflight': inflight, 'capacity': {'used': len(inflight), 'limit': max_limit}, 'tools': tools,
            'static_tools': static, 'storage': storage, 'codex_home': codex_home,
            'provider_quota_circuits': quota_circuits,
            'resources': [body for _id, body, _rev in store._repo.list_collection('application_resources')
                          if not body['cleanup_confirmed']],
            'audit': [body for _id, body, _rev in store._repo.list_collection('operations_audit')],
            'limitations': limitations,
            'simulation': True}


def prune_runtime(service, *, apply=False, state_only=False, include_blocked=False,
                  include_session_scratch=False):
    result = prune_workspace_runtime(
        service._store,
        service._evidence,
        apply=apply,
        state_only=state_only,
        include_blocked=include_blocked,
        include_session_scratch=include_session_scratch,
    )
    payload = {**result, 'simulation': True}
    if apply:
        audit_summary = {
            'applied': True,
            'state_only': bool(state_only),
            'include_blocked': bool(include_blocked),
            'include_session_scratch': bool(include_session_scratch),
            'pruned_agents': payload['pruned_agents'],
            'reclaimed_runtime_bytes': payload['reclaimed_runtime_bytes'],
            'session_scratch_pruned_dirs': payload['session_scratch_pruned_dirs'],
            'session_scratch_reclaimed_bytes': payload['session_scratch_reclaimed_bytes'],
            'total_reclaimed_bytes': payload['total_reclaimed_bytes'],
            'skipped_count': payload['skipped_count'],
        }
        with service._store.transaction() as transaction:
            _audit(transaction, service._ids, 'prune_runtime', audit_summary)
    return payload


def _tool(executable):
    selected = shutil.which(executable)
    if selected is None:
        return {'selected': executable, 'installed': False, 'probe_executed': False}
    path = Path(selected).resolve()
    info = path.stat()
    with path.open('rb') as stream:
        header = stream.read(4)
    kind = 'script_launcher' if header.startswith(b'#!') else 'binary'
    return {'selected': executable, 'path': str(path), 'installed': True, 'format': kind,
            'native_binary': 'unresolved_behind_launcher' if kind == 'script_launcher' else str(path),
            'identity': {'device': info.st_dev, 'inode': info.st_ino, 'size': info.st_size},
            'probe_executed': False}


def backup(service):
    store, ids = service._store, service._ids
    identifier = ids.mint('backup')
    root = store._repo.path.with_suffix('.backups') / identifier
    with store.transaction() as transaction:
        _quiescent(transaction)
        root.mkdir(parents=True, exist_ok=False)
        manifest = {'format': 'plumb-backup/v1', 'backup_id': identifier,
                    'database': store._repo.path.name, 'simulation': True}
        _database_copy(store._repo.path, root / manifest['database'])
        if ids.path is not None:
            _database_copy(ids.path, root / 'ids.sqlite')
        _copy_tree(service._evidence.root, root / 'evidence')
        _copy_tree(store._repo.path.with_suffix('.sources'), root / 'sources')
        (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        result = {**manifest, 'path': str(root.resolve()), 'status': 'saved_offline'}
        transaction._repo.save('backups', identifier, result, 0)
        _audit(transaction, ids, 'backup', result)
    return result


def _quiescent(store):
    if store.list_inflight_sessions():
        raise ValueError('Backup requires confirmed session cleanup; active slots remain.')
    _quiescent_dialogue(store)
    for _key, body, _revision in store._repo.list_collection('application_resources'):
        if not body['cleanup_confirmed']:
            raise ValueError('Backup requires confirmed application cleanup.')
    for collection, states in (('dispatch_requests', {'running', 'cancelling'}),
                               ('source_receipts', {'acquiring'})):
        if any(body['status'] in states for _key, body, _rev in store._repo.list_collection(collection)):
            raise ValueError('Backup requires acquisition and dispatch to settle first.')


def _quiescent_dialogue(store):
    turns = store._repo.list_collection('conversation_turns')
    if any(turn_owns_execution(body) for _key, body, _revision in turns):
        raise ValueError('Backup requires dialogue turns and their cleanup to settle first.')
    runtimes = store._repo.list_collection('dialogue_runtimes')
    if any(body['status'] != 'restored' and (body['status'] in ('running', 'cleanup_pending')
           or body.get('cleanup_confirmed') is False) for _key, body, _revision in runtimes):
        raise ValueError('Backup requires confirmed dialogue runtime cleanup.')
    if any(body['status'] == 'applying' for _key, body, _revision in
           store._repo.list_collection('conversation_actions')):
        raise ValueError('Backup requires conversation actions to settle first.')


def restore(service, backup_id, destination):
    row = service._store._repo.load('backups', backup_id)
    if row is None:
        raise ValueError('Unknown registered backup.')
    source = Path(row[0]['path'])
    destination = Path(destination).expanduser()
    if not destination.is_absolute() or destination.exists():
        raise ValueError('Restore requires an absolute, nonexistent destination directory.')
    manifest = json.loads((source / 'manifest.json').read_text(encoding='utf-8'))
    if manifest['format'] != 'plumb-backup/v1':
        raise ValueError('Unsupported backup format; legacy databases are not migrated implicitly.')
    name = manifest['database']
    if not name or name == '..' or Path(name).name != name:
        raise ValueError('Backup database must be a single file name.')
    database = destination / name
    _database_copy(source / name, database, restore_workspace=True)
    if (source / 'ids.sqlite').exists():
        _database_copy(source / 'ids.sqlite', database.with_suffix('.ids.sqlite'))
    _copy_tree(source / 'evidence', destination / 'evidence')
    _copy_tree(source / 'sources', database.with_suffix('.sources'))
    _freeze_restored(database)
    result = {'status': 'restored_offline', 'backup_id': backup_id, 'database': str(database),
              'evidence_root': str(destination / 'evidence'), 'simulation': True,
              'reason': 'Restored history is readable; copied invocations confer no new execution authority.'}
    with service._store.transaction() as transaction:
        _audit(transaction, service._ids, 'restore', result)
    return result


def _database_copy(source, destination, *, restore_workspace=False):
    with closing(sqlite3.connect(f'{Path(source).resolve().as_uri()}?mode=ro', uri=True)) as original:
        if restore_workspace:
            # Pin the checked snapshot through backup(). Refusing a newer backup must
            # leave the requested destination available for a compatible restore.
            original.execute('BEGIN')
            assert_writable_schema_supported(original)
            destination.parent.mkdir(parents=True, exist_ok=False)
        with closing(sqlite3.connect(destination)) as copied:
            with copied:
                original.backup(copied)


def _copy_tree(source, destination):
    if not source.exists():
        return
    destination.mkdir(parents=True, exist_ok=False)
    for path in source.rglob('*'):
        if path.is_symlink():
            raise ValueError('Backup trees cannot contain symbolic links.')
        relative = path.relative_to(source)
        if path.is_dir():
            (destination / relative).mkdir(exist_ok=True)
        elif not path.name.startswith('.'):
            shutil.copyfile(path, destination / relative)


def _freeze_restored(database):
    # The snapshot is historical state, never a new invocation. Preserve completed results while
    # freezing unfinished contracts; a copied queue cannot run merely by opening the new workspace.
    with closing(sqlite3.connect(database)) as db:
        with db:
            db.execute('BEGIN IMMEDIATE')
            assert_writable_schema_supported(db)
            rows = [(collection, key, json.loads(encoded)) for collection, key, encoded in
                    db.execute('SELECT collection,id,body FROM records').fetchall()]
            products = {key: body['product_id'] for collection, key, body in rows
                        if collection in ('tasks', 'conversations')}
            for collection, key, body in rows:
                updated = _restored_row(database, collection, body)
                updated = restored_dialogue_row(database, collection, updated, products)
                if updated != body:
                    db.execute('UPDATE records SET body=?,revision=revision+1 WHERE collection=? AND id=?',
                               (json.dumps(updated), collection, key))
                if collection == 'tasks' and body['status'] != statuses.COMPLETED:
                    decision = {'by': 'operator', 'task_id': key, 'disposition': 'stopped',
                                'reason': 'Offline restore does not renew execution authority.'}
                    db.execute('INSERT OR IGNORE INTO records (collection, id, revision, body) VALUES (?,?,1,?)',
                               ('decisions', f'restore-{key}', json.dumps(decision)))


def _restored_row(database, collection, body):
    if collection == 'tasks' and body['status'] not in statuses.TERMINAL:
        return {**body, 'status': statuses.CANCELLED}
    if collection == 'work_orders' and body['status'] in (statuses.PENDING, statuses.WAITING):
        return {**body, 'status': statuses.CANCELLED}
    if collection == 'dispatch_requests' and body['status'] in ('queued', 'running', 'cancelling'):
        return {**body, 'status': 'interrupted', 'error': 'Offline restore requires a new authorized task.'}
    if collection == 'source_receipts' and body['status'] == 'imported':
        path = database.with_suffix('.sources') / body['product_id'] / body['request_id'] / Path(body['path']).name
        return {**body, 'path': str(path)}
    return body


def _audit(store, ids, action, detail):
    store._repo.save('operations_audit', ids.mint('ops-audit'), {
        'by': 'operator', 'action': action, 'detail': detail, 'simulation': True}, 0)
