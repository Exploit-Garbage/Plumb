"""Cross-version workspace reads, writer admission and offline restore."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from plumb.kernel.ids import IdSequencer
from plumb.kernel.records import Task
from plumb.kernel.store import KernelStore, store_read_scope
from plumb.persistence.repository import Repository
from plumb.service.facade import PlumbService


class _Workspace(PlumbService):
    """Use the public digest and restore paths without starting a scheduler."""

    def __init__(self, repo):
        self._store = KernelStore(repo)
        self._ids = IdSequencer()
        self._kernel = SimpleNamespace(_product_id='demo')

    def status(self, task_id):
        return {'deliveries': self._store.latest_deliveries_for_task(task_id)}


class RepositoryRepairTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / 'workspace.db'
        self.repo = Repository(self.path)
        self.addCleanup(self.repo.close)
        self.service = _Workspace(self.repo)

    def _insert_missed_delivery(self):
        # Model the old trigger's effect for a delivery with only a work order ID.
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DROP TRIGGER trg_records_dirty_ins')
            db.execute('CREATE TRIGGER trg_records_dirty_ins AFTER INSERT ON records BEGIN '
                       'UPDATE _repo_seq SET dirty_seq = dirty_seq + 1 WHERE id = 1; END')
            db.execute('INSERT INTO records (collection,id,revision,body) VALUES (?,?,1,?)',
                       ('deliveries', 'del-1', json.dumps({'work_order_id': 'wo'})))
            db.commit()

    def test_repair_expires_existing_digest_and_open_read_scope_once(self):
        store = self.service._store
        store.create_task(Task('t', 'demo', 'test', 'local', 'simulation', status='paused'))
        self.repo.save('work_orders', 'wo', {'task_id': 't', 'work_order_id': 'wo'}, 0)
        version = self.repo.task_version('t')
        with store_read_scope(store, 't'):
            self.assertEqual(store.latest_deliveries_for_task('t'), {})
            self._insert_missed_delivery()
            self.assertEqual(self.repo.task_version('t'), version)
            dirty = self.repo.task_version()
            with closing(Repository(self.path)) as repaired:
                self.assertEqual(repaired.task_version(), dirty + 1)
                self.assertEqual(repaired.task_version('t'), version + 1)
            digest = self.service.status_digest('t', since_version=version)
            self.assertIn('wo', digest['deliveries'])
        with closing(Repository(self.path)) as reopened:
            self.assertEqual(reopened.task_version(), dirty + 1)
            self.assertEqual(reopened.task_version('t'), version + 1)

    def test_index_only_repair_does_not_expire_cursors(self):
        self.repo.save('events', 'evt-1', {'task_id': 't'}, 0)
        versions = self.repo.task_version(), self.repo.task_version('t')
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DROP INDEX records_event_epoch')
        with closing(Repository(self.path)) as reopened:
            self.assertEqual((reopened.task_version(), reopened.task_version('t')), versions)

    def test_existing_writer_rechecks_both_versions_before_yield_and_releases_lock(self):
        self.repo.save('notes', 'n', {'text': 'original'}, 0)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('UPDATE _repo_seq SET schema_rev=3 WHERE id=1')
            db.commit()
            with self.assertRaisesRegex(ValueError, 'schema_rev'):
                self.repo.save('notes', 'n', {'text': 'changed'}, 1)
            with Repository.read_snapshot(self.path) as view:
                self.assertEqual(view.load('notes', 'n'), ({'text': 'original'}, 1))
            self.assertEqual(db.execute('SELECT schema_rev FROM _repo_seq').fetchone(), (3,))
            db.execute('UPDATE _repo_seq SET schema_rev=2 WHERE id=1')
            db.execute('PRAGMA user_version=2')
            db.commit()
            with self.assertRaisesRegex(ValueError, 'user_version'), self.repo.transaction():
                self.fail('writer entered a newer workspace')
            db.execute('PRAGMA user_version=1')
        self.assertEqual(self.repo.save('notes', 'n', {'text': 'allowed'}, 1), 2)

    def test_nested_writes_check_one_locked_revision_without_catalog_scan(self):
        statements = []
        with self.repo._connect() as db:
            db.set_trace_callback(statements.append)
        with self.repo.transaction():
            self.repo.save('notes', 'one', {}, 0)
            self.repo.save('notes', 'two', {}, 0)
        sql = '\n'.join(statements).upper()
        self.assertNotIn('SQLITE_MASTER', sql)
        self.assertNotIn('SQLITE_SCHEMA', sql)
        self.assertEqual(sql.count('SELECT SCHEMA_REV'), 1)
        self.assertLess(sql.index('BEGIN IMMEDIATE'), sql.index('SELECT SCHEMA_REV'))
        self.assertLess(sql.index('SELECT SCHEMA_REV'), sql.index('INSERT INTO RECORDS'))

    def test_unsupported_restore_leaves_destination_available_for_retry(self):
        source = self.root / 'backup'
        source.mkdir()
        snapshot = source / 'snapshot.db'
        with closing(Repository(snapshot)) as repo:
            repo.save('dispatch_requests', 'r', {'status': 'queued'}, 0)
        manifest = {'format': 'plumb-backup/v1', 'database': snapshot.name}
        (source / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        self.repo.save('backups', 'b', {'path': str(source)}, 0)
        destination = self.root / 'other' / 'restored'
        with closing(sqlite3.connect(snapshot)) as db:
            db.execute('UPDATE _repo_seq SET schema_rev=3 WHERE id=1')
            db.commit()
            with self.assertRaisesRegex(ValueError, 'schema_rev'):
                self.service.restore('b', destination)
            self.assertFalse(destination.exists())
            self.assertEqual(self.repo.count_collection('operations_audit'), 0)
            self.assertEqual(db.execute('SELECT schema_rev FROM _repo_seq').fetchone(), (3,))
            db.execute('UPDATE _repo_seq SET schema_rev=2 WHERE id=1')
            db.commit()
        result = self.service.restore('b', destination)
        self.assertEqual(result['database'], str(destination / snapshot.name))
        self.assertEqual(self.repo.count_collection('operations_audit'), 1)
        with self.assertRaisesRegex(ValueError, 'nonexistent'):
            self.service.restore('b', destination)
        with Repository.read_snapshot(destination / snapshot.name) as restored:
            self.assertEqual(restored.load('dispatch_requests', 'r')[0]['status'], 'interrupted')
        with Repository.read_snapshot(snapshot) as original:
            self.assertEqual(original.load('dispatch_requests', 'r')[0]['status'], 'queued')
