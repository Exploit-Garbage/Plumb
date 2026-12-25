"""SQLite repository with optimistic revision CAS (docs/01 §3; docs/06 §4 P0).

The persistence seam the kernel builds on: resumable records guarded by optimistic
concurrency. Every record carries a ``revision``; ``save`` is a compare-and-swap against the
revision the caller last read. A stale expected-revision means someone else advanced the
record first — we raise ``RevisionConflict`` so the caller reloads and retries, instead of
clobbering their write. This is the "revision CAS" behavior the old code encoded; P0 needs
only a generic ``(collection, id)`` store, not the kernel's eight tables (those are P1).

``BEGIN IMMEDIATE`` takes the write lock up front so the read-check-write is one
serialized step; WAL lets readers proceed meanwhile.
"""

import json
import os
import sqlite3
import time
import weakref
from contextlib import contextmanager
from threading import Lock, local
from pathlib import Path

from plumb.persistence.repository_schema import (
    _CAUSAL_COLLECTIONS,
    _CROSS_TASK_COLLECTIONS_SQL,
    _CURRENT_SCHEMA_REV,
    _PK_TASK_COLLECTIONS_SQL,
    _REQUIRED_TRIGGERS,
    _SCHEMA,
    _sql_tid_expr,
    apply_schema_migration,
    assert_writable_schema_supported,
    assert_write_version_current,
    build_collection_query,
    is_schema_current as _is_schema_current,
)
from plumb.persistence.write_gate import WRITE_WAIT_SECONDS, POLL_SECONDS, check_wait, writer_turn

READ_WAIT_SECONDS = 5.0
DEFAULT_BUSY_TIMEOUT_MS = 5000
MIN_SQLITE_VERSION = (3, 35, 0)
RECOMMENDED_SQLITE_VERSION = (3, 51, 3)
_NON_DIRTY_COLLECTIONS = frozenset({'session_leases', 'static_checker_blobs'})
_ACTIVE_TRANSACTIONS = local()


def sqlite_health_status(version_info: tuple[int, int, int] | None = None) -> dict:
    """Return structured SQLite version and WAL-reset safety diagnostics (Option 1 policy)."""
    v_info = tuple((version_info or sqlite3.sqlite_version_info)[:3])
    v_str = '.'.join(str(x) for x in v_info)
    meets_min = v_info >= MIN_SQLITE_VERSION
    meets_rec = v_info >= RECOMMENDED_SQLITE_VERSION
    advisory = (
        None if meets_rec else (
            f'SQLite {v_str} is below recommended {".".join(map(str, RECOMMENDED_SQLITE_VERSION))} '
            '(WAL-reset hazard under long multi-agent runs; official Docker ships SQLite 3.55+).'
        )
    )
    return {
        'version': v_str,
        'version_info': list(v_info),
        'min_supported': '.'.join(map(str, MIN_SQLITE_VERSION)),
        'recommended': '.'.join(map(str, RECOMMENDED_SQLITE_VERSION)),
        'meets_minimum': meets_min,
        'meets_recommended': meets_rec,
        'wal_reset_advisory': advisory,
    }

_LISTENERS_LOCK = Lock()
_CHANGE_LISTENERS: dict[str, dict[int, object]] = {}
_LISTENER_SEQ = 0


def _record_sequence_key(record_id: str) -> tuple[str, int]:
    prefix, _, suffix = record_id.rpartition('-')
    return (prefix, int(suffix)) if suffix.isdigit() else (record_id, 0)


def _sort_causal_rows(rows: list[tuple]) -> None:
    """Sort ``(id, body, revision, created_seq, rowid)`` rows in strict commit causal order."""
    if not rows:
        return
    if all(row[3] is not None for row in rows):
        rows.sort(key=lambda row: (row[3], row[4], _record_sequence_key(row[0])))
        return
    prev_cseq = None
    monotonic_with_rowid = True
    for row in sorted(rows, key=lambda r: r[4]):
        if row[3] is not None:
            if prev_cseq is not None and row[3] < prev_cseq:
                monotonic_with_rowid = False
                break
            prev_cseq = row[3]
    if monotonic_with_rowid:
        rows.sort(key=lambda row: (row[4], _record_sequence_key(row[0])))
    else:
        rows.sort(key=lambda row: (
            row[3] if row[3] is not None else row[4],
            row[4],
            _record_sequence_key(row[0]),
        ))


class RevisionConflict(Exception):
    """The stored revision no longer matches ``expected_revision``; reload before retry."""


def _path_identity(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _safe_close_connection(conn: sqlite3.Connection) -> None:
    try:
        if conn.in_transaction:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
        conn.close()
    except sqlite3.Error:
        pass


def _open_sqlite_connection(resolved_path: Path, *, read_only: bool, timeout_s: float) -> sqlite3.Connection:
    if read_only:
        conn = sqlite3.connect(
            resolved_path.as_uri() + '?mode=ro',
            uri=True,
            isolation_level=None,
            timeout=max(timeout_s, READ_WAIT_SECONDS),
            check_same_thread=False,
        )
        try:
            conn.execute('PRAGMA query_only=ON')
            conn.execute(f'PRAGMA busy_timeout={DEFAULT_BUSY_TIMEOUT_MS}')
            conn.execute('PRAGMA temp_store=MEMORY')
            conn.execute('PRAGMA cache_size=-65536')
        except BaseException:
            _safe_close_connection(conn)
            raise
        return conn

    conn = sqlite3.connect(
        resolved_path,
        isolation_level=None,
        timeout=max(timeout_s, READ_WAIT_SECONDS),
        check_same_thread=False,
    )
    try:
        conn.execute(f'PRAGMA busy_timeout={DEFAULT_BUSY_TIMEOUT_MS}')
        conn.execute('PRAGMA temp_store=MEMORY')
        conn.execute('PRAGMA cache_size=-65536')
        conn.execute('PRAGMA synchronous=NORMAL')
        conn.execute('PRAGMA wal_autocheckpoint=1000')
    except BaseException:
        _safe_close_connection(conn)
        raise
    return conn


class _PoolEntry:
    __slots__ = (
        'conn', 'inode', 'read_only', 'busy_timeout_ms',
        'in_use', 'closed', 'close_after_use',
        '_lock', '_finalizer', '__weakref__',
    )

    def __init__(
        self,
        conn: sqlite3.Connection,
        inode: tuple[int, int] | None,
        *,
        read_only: bool,
    ):
        self.conn = conn
        self.inode = inode
        self.read_only = read_only
        self.busy_timeout_ms = DEFAULT_BUSY_TIMEOUT_MS
        self.in_use = False
        self.closed = False
        self.close_after_use = False
        self._lock = Lock()
        self._finalizer = weakref.finalize(self, _safe_close_connection, conn)

    def close(self) -> None:
        with self._lock:
            if self.closed:
                return
            if self.in_use:
                self.close_after_use = True
                return
            self.closed = True
        self._finalizer()


class _ConnectionPool:
    """Thread-local persistent connection pool keyed by ``(resolved_path, read_only)``."""

    def __init__(self, resolved_path: Path):
        self._resolved_path = resolved_path
        self._resolved_key = str(resolved_path)
        self._local = local()
        self._entries_lock = Lock()
        self._entries: weakref.WeakSet[_PoolEntry] = weakref.WeakSet()
        self._closed = False

    def _thread_map(self) -> dict[tuple[str, bool], _PoolEntry]:
        mapping = getattr(self._local, 'conns', None)
        if mapping is None:
            mapping = {}
            self._local.conns = mapping
        return mapping

    def acquire(self, *, read_only: bool, timeout_s: float) -> tuple[_PoolEntry | None, sqlite3.Connection]:
        key = (self._resolved_key, bool(read_only))
        mapping = self._thread_map()
        current_inode = _path_identity(self._resolved_path)

        entry = mapping.get(key)
        if entry is not None:
            with entry._lock:
                stale = (
                    entry.closed
                    or entry.close_after_use
                    or (current_inode is not None and entry.inode is not None and entry.inode != current_inode)
                )
                if stale:
                    mapping.pop(key, None)
                    need_close = not entry.closed and not entry.in_use
                    if need_close:
                        entry.closed = True
                    else:
                        entry.close_after_use = True
                    old_entry = entry
                    entry = None
                elif entry.in_use:
                    # Same-thread re-entrant checkout falls back to an unpooled connection.
                    return None, self._open_unpooled(read_only=read_only, timeout_s=timeout_s)
                else:
                    entry.in_use = True
                    if entry.inode is None and current_inode is not None:
                        entry.inode = current_inode
                    old_entry = None
            if old_entry is not None and need_close:
                old_entry._finalizer()

        if entry is None:
            conn = _open_sqlite_connection(self._resolved_path, read_only=read_only, timeout_s=timeout_s)
            inode = _path_identity(self._resolved_path)
            if self._closed:
                try:
                    self._apply_busy_timeout(conn, None, timeout_s)
                except BaseException:
                    _safe_close_connection(conn)
                    raise
                return None, conn
            entry = _PoolEntry(conn, inode, read_only=read_only)
            entry.in_use = True
            with self._entries_lock:
                if self._closed:
                    entry.in_use = False
                    entry.close()
                    return None, self._open_unpooled(read_only=read_only, timeout_s=timeout_s)
                self._entries.add(entry)
            mapping[key] = entry

        try:
            self._apply_busy_timeout(entry.conn, entry, timeout_s)
        except BaseException:
            self.release(entry, broken=True)
            raise
        return entry, entry.conn

    def _open_unpooled(self, *, read_only: bool, timeout_s: float) -> sqlite3.Connection:
        conn = _open_sqlite_connection(self._resolved_path, read_only=read_only, timeout_s=timeout_s)
        try:
            self._apply_busy_timeout(conn, None, timeout_s)
        except BaseException:
            _safe_close_connection(conn)
            raise
        return conn

    @staticmethod
    def _apply_busy_timeout(conn: sqlite3.Connection, entry: _PoolEntry | None, timeout_s: float) -> None:
        target_ms = 0 if timeout_s <= 0 else int(round(timeout_s * 1000))
        if entry is None:
            if target_ms != DEFAULT_BUSY_TIMEOUT_MS:
                conn.execute(f'PRAGMA busy_timeout={target_ms}')
            return
        if entry.busy_timeout_ms != target_ms:
            conn.execute(f'PRAGMA busy_timeout={target_ms}')
            entry.busy_timeout_ms = target_ms

    def release(self, entry: _PoolEntry | None, *, broken: bool = False) -> None:
        if entry is None:
            return
        conn = entry.conn
        if not broken and conn.in_transaction:
            try:
                conn.rollback()
            except sqlite3.Error:
                broken = True
        need_close = False
        with entry._lock:
            entry.in_use = False
            if broken or entry.close_after_use or entry.closed or self._closed:
                if not entry.closed:
                    entry.closed = True
                    need_close = True
        if need_close:
            mapping = self._thread_map()
            key = (self._resolved_key, entry.read_only)
            if mapping.get(key) is entry:
                mapping.pop(key, None)
            entry._finalizer()

    def close_all(self) -> None:
        self._closed = True
        with self._entries_lock:
            entries = list(self._entries)
        for entry in entries:
            entry.close()


def register_change_listener(resolved_key: str, callback):
    """Register an in-process post-commit notification callback for a repository path."""
    global _LISTENER_SEQ
    key = str(Path(resolved_key).resolve())
    with _LISTENERS_LOCK:
        _LISTENER_SEQ += 1
        token = _LISTENER_SEQ
        _CHANGE_LISTENERS.setdefault(key, {})[token] = callback

    def unregister() -> None:
        with _LISTENERS_LOCK:
            bucket = _CHANGE_LISTENERS.get(key)
            if bucket is not None:
                bucket.pop(token, None)
                if not bucket:
                    _CHANGE_LISTENERS.pop(key, None)

    return unregister


def _bump_inproc_version(resolved_key: str, dirty_tasks: set[str]) -> None:
    """Dispatch post-commit in-process change notifications (durable versions live in SQLite)."""
    with _LISTENERS_LOCK:
        callbacks = tuple((_CHANGE_LISTENERS.get(resolved_key) or {}).values())
    if callbacks:
        frozen_tasks = frozenset(dirty_tasks)
        for callback in callbacks:
            try:
                callback(frozen_tasks)
            except Exception:
                # Listener errors must never disrupt committed repository durability.
                pass


class Repository:
    def __init__(self, path: Path):
        _require_supported_sqlite()
        self.path = Path(path)
        self._resolved_path = self.path.resolve()
        self._resolved_key = str(self._resolved_path)
        self._pool = _ConnectionPool(self._resolved_path)
        self._finalizer = weakref.finalize(self, self._pool.close_all)
        try:
            if self._resolved_path.is_file() and self._resolved_path.stat().st_size > 0:
                with self._connect(read_only=False) as db:
                    if _is_schema_current(db):
                        return
            deadline = time.monotonic() + WRITE_WAIT_SECONDS
            with writer_turn(self.path, deadline, None), self._connect(read_only=False, timeout_s=0) as db:
                assert_writable_schema_supported(db)
                _lock_statement(db, 'PRAGMA journal_mode=WAL', deadline, None)
                _lock_statement(db, 'BEGIN IMMEDIATE', deadline, None)
                if _is_schema_current(db):
                    if db.in_transaction:
                        db.rollback()
                    return
                _migrate(db, deadline)
        except BaseException:
            self._pool.close_all()
            raise

    def close(self) -> None:
        """Close all pooled SQLite connections associated with this repository."""
        pool = getattr(self, '_pool', None)
        if pool is not None:
            pool.close_all()

    @classmethod
    @contextmanager
    def read_snapshot(cls, path: Path):
        """Read an existing workspace without migrations, writer admission or recovery."""
        _require_supported_sqlite()
        path = Path(path).resolve()
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True,
                             isolation_level=None, timeout=READ_WAIT_SECONDS)
        try:
            db.execute('PRAGMA query_only=ON')
            db.execute(f'PRAGMA busy_timeout={DEFAULT_BUSY_TIMEOUT_MS}')
            db.execute('BEGIN')
            if db.execute('PRAGMA user_version').fetchone()[0] > 1:
                raise ValueError('Database schema is newer or belongs to the legacy implementation.')
            has_created_seq = any(
                row[1] == 'created_seq' for row in db.execute('PRAGMA table_info(records)').fetchall()
            )
            # A single WAL snapshot keeps sessions and their accounting in one committed view.
            yield _TransactionRepository(path, db, has_created_seq=has_created_seq)
        finally:
            try:
                if db.in_transaction:
                    db.rollback()
            finally:
                db.close()

    @contextmanager
    def _connect(self, *, read_only: bool = False, timeout_s=READ_WAIT_SECONDS):
        # isolation_level=None → explicit transaction control (BEGIN IMMEDIATE below).
        # WAL readers can briefly contend during recovery/connection teardown. Keep SQLite's
        # bounded reader wait; only writer admission uses zero timeout and our cancel polling.
        entry, db = self._pool.acquire(read_only=read_only, timeout_s=timeout_s)
        broken = False
        try:
            yield db
        except sqlite3.DatabaseError:
            broken = True
            raise
        finally:
            if entry is None:
                _safe_close_connection(db)
            else:
                self._pool.release(entry, broken=broken)

    def _active_transaction(self):
        """Return this thread's transaction for the same database, if one exists.

        Domain helpers historically could be reached with either the transaction view or a
        shared repository. When both point at the same SQLite file, re-entering
        ``transaction`` must join that in-progress commit boundary rather than open a
        second writer connection and deadlock against it.
        """
        transactions = getattr(_ACTIVE_TRANSACTIONS, 'stack', None)
        if not transactions:
            return None
        identity = getattr(self, '_resolved_key', None) or str(Path(self.path).resolve())
        for transaction in reversed(transactions):
            tx_identity = getattr(transaction, '_resolved_key', None) or str(Path(transaction.path).resolve())
            if tx_identity == identity:
                return transaction
        return None

    @contextmanager
    def transaction(self, *, cancelled=None, timeout_s=WRITE_WAIT_SECONDS):
        """Yield a connection-bound view; readers on this repository remain independent.

        Taking the write lock before reading lets stop and settlement agree on one
        ordering. Saves through the yielded view join this transaction without committing it.
        """
        active = self._active_transaction()
        if active is not None:
            yield active
            return
        deadline = time.monotonic() + timeout_s
        with writer_turn(self.path, deadline, cancelled), self._connect(read_only=False, timeout_s=0) as db:
            _lock_statement(db, 'BEGIN IMMEDIATE', deadline, cancelled)
            transaction = _TransactionRepository(self.path, db)
            stack = getattr(_ACTIVE_TRANSACTIONS, 'stack', None)
            if stack is None:
                stack = []
                _ACTIVE_TRANSACTIONS.stack = stack
            stack.append(transaction)
            committed = False
            try:
                assert_write_version_current(db)
                yield transaction
                _commit_statement(db, deadline, cancelled)
                committed = True
            except BaseException:
                if db.in_transaction:
                    db.rollback()
                raise
            finally:
                stack.remove(transaction)
            if committed and transaction._dirty_any:
                _bump_inproc_version(self._resolved_key, transaction._dirty_tasks)

    def task_version(self, task_id: str | None = None) -> int:
        """Return a durable SQLite-backed monotonic version counter across threads and processes.

        Maintained atomically inside SQLite by ``trg_records_dirty_*`` triggers on ``_repo_seq``
        and ``_task_seq`` so cross-process commits, reader-thread switches, and multiple writes
        within one uncommitted transaction are always observed without per-connection
        ``PRAGMA data_version`` drift.
        """
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.task_version(task_id)
        with self._connect(read_only=True) as db:
            return _query_durable_task_version(db, task_id)

    def load(self, collection: str, record_id: str) -> tuple[dict, int] | None:
        """Return ``(body, revision)`` or ``None`` if the record does not exist."""
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.load(collection, record_id)
        with self._connect(read_only=True) as db:
            row = db.execute(
                'SELECT body, revision FROM records WHERE collection=? AND id=?',
                (collection, record_id),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row[0]), row[1]

    def list_collection(self, collection: str, *, task_id=None, status=None,
                        work_order_id=None, work_order_task_id=None, kinds=None,
                        author=None, cleanup_confirmed: bool | None = None,
                        conversation_id=None, tool=None,
                        has_epoch: bool = False,
                        has_attempt: bool = False) -> list[tuple[str, dict, int]]:
        """Return every ``(id, body, revision)`` in ``collection`` matching predicates."""
        kinds_tuple = tuple(dict.fromkeys(kinds)) if kinds is not None else None
        if kinds_tuple is not None and not kinds_tuple:
            return []
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.list_collection(
                collection,
                task_id=task_id,
                work_order_task_id=work_order_task_id,
                status=status,
                work_order_id=work_order_id,
                author=author,
                kinds=kinds_tuple,
                tool=tool,
                cleanup_confirmed=cleanup_confirmed,
                conversation_id=conversation_id,
                has_epoch=has_epoch,
                has_attempt=has_attempt,
            )
        sql, values = build_collection_query(
            collection,
            has_created_seq=bool(getattr(self, '_has_created_seq', True)),
            task_id=task_id,
            work_order_task_id=work_order_task_id,
            status=status,
            work_order_id=work_order_id,
            author=author,
            kinds_tuple=kinds_tuple,
            tool=tool,
            cleanup_confirmed=cleanup_confirmed,
            conversation_id=conversation_id,
            has_epoch=has_epoch,
            has_attempt=has_attempt,
        )
        with self._connect(read_only=True) as db:
            rows = db.execute(sql, values).fetchall()
        if collection in _CAUSAL_COLLECTIONS:
            _sort_causal_rows(rows)
        return [(row[0], json.loads(row[1]), row[2]) for row in rows]

    def count_collection(self, collection: str, *, task_id=None, status=None, kinds=None) -> int:
        """Return exact row count via SQLite ``COUNT(*)`` without decoding JSON bodies."""
        kinds_tuple = tuple(dict.fromkeys(kinds)) if kinds is not None else None
        if kinds_tuple is not None and not kinds_tuple:
            return 0
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.count_collection(collection, task_id=task_id, status=status, kinds=kinds_tuple)
        predicates, values = ['collection=?'], [collection]
        for field, value in (('task_id', task_id), ('status', status)):
            if value is not None:
                predicates.append(f"json_extract(body, '$.{field}')=?")
                values.append(value)
        if kinds_tuple is not None:
            predicates.append("json_extract(body, '$.kind') IN (" + ','.join('?' for _ in kinds_tuple) + ')')
            values.extend(kinds_tuple)
        with self._connect(read_only=True) as db:
            row = db.execute(
                'SELECT COUNT(*) FROM records WHERE ' + ' AND '.join(predicates),
                values,
            ).fetchone()
        return int(row[0]) if row else 0

    def list_ids(self, collection: str) -> list[str]:
        """Return only record IDs; startup id-seeding must not decode every body.

        Persistent stores may contain large historical event payloads. ID seeding needs only
        the primary-key namespace, so a dedicated projection avoids materializing multi-GB
        bodies when a CLI process is constructed.
        """
        if not isinstance(collection, str) or not collection:
            raise ValueError('collection must be a nonempty string')
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.list_ids(collection)
        with self._connect(read_only=True) as db:
            rows = db.execute(
                'SELECT id FROM records WHERE collection=? ORDER BY id', (collection,)
            ).fetchall()
        return [row[0] for row in rows]

    def all_record_ids(self) -> list[str]:
        """Return every record ID across all collections in a single id-only scan."""
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.all_record_ids()
        with self._connect(read_only=True) as db:
            rows = db.execute('SELECT id FROM records ORDER BY id').fetchall()
        return [row[0] for row in rows]

    def save(
        self, collection: str, record_id: str, body: dict, expected_revision: int
    ) -> int:
        """Compare-and-swap write; returns the new revision.

        ``expected_revision == 0`` creates the record at revision 1. Otherwise it must equal
        the stored revision, which is then bumped by one. A mismatch (missing row for an
        update, or a concurrent advance) raises ``RevisionConflict``.
        """
        with self.transaction() as transaction:
            return transaction._write(collection, record_id, body, expected_revision)

    def _write(self, collection, record_id, body, expected_revision) -> int:
        new_revision = expected_revision + 1
        payload = json.dumps(body)
        with self._connect(read_only=False) as db:
            if expected_revision == 0:
                try:
                    db.execute(
                        'INSERT INTO records (collection, id, revision, body) VALUES (?, ?, ?, ?)',
                        (collection, record_id, new_revision, payload),
                    )
                except sqlite3.IntegrityError:
                    raise RevisionConflict(f'{collection}/{record_id} already exists') from None
            else:
                cursor = db.execute(
                    'UPDATE records SET revision=?, body=? '
                    'WHERE collection=? AND id=? AND revision=?',
                    (new_revision, payload, collection, record_id, expected_revision),
                )
                if cursor.rowcount != 1:
                    raise RevisionConflict(
                        f'{collection}/{record_id} revision is not {expected_revision}'
                    )
        return new_revision


class _TransactionRepository(Repository):
    """An explicit transaction view, never installed on the shared repository."""

    def __init__(self, path: Path, connection: sqlite3.Connection, *, has_created_seq: bool = True):
        self.path = Path(path)
        self._resolved_path = self.path.resolve()
        self._resolved_key = str(self._resolved_path)
        self._connection = connection
        self._has_created_seq = bool(has_created_seq)
        self._dirty_any = False
        self._dirty_tasks: set[str] = set()

    @contextmanager
    def _connect(self, *, read_only: bool = False, timeout_s=READ_WAIT_SECONDS):
        yield self._connection

    @contextmanager
    def transaction(self, *, cancelled=None, timeout_s=WRITE_WAIT_SECONDS):
        # Nested domain helpers deliberately join the explicit transaction view.
        yield self

    def _write(self, collection, record_id, body, expected_revision) -> int:
        revision = super()._write(collection, record_id, body, expected_revision)
        if collection not in _NON_DIRTY_COLLECTIONS:
            self._dirty_any = True
            if isinstance(body, dict):
                tid = body.get('task_id')
                if isinstance(tid, str) and tid:
                    self._dirty_tasks.add(tid)
            if collection == 'tasks' and isinstance(record_id, str) and record_id:
                self._dirty_tasks.add(record_id)
        return revision

    def task_version(self, task_id: str | None = None) -> int:
        return _query_durable_task_version(self._connection, task_id)


def _query_durable_task_version(db: sqlite3.Connection, task_id: str | None) -> int:
    try:
        if task_id is None:
            row = db.execute('SELECT dirty_seq FROM _repo_seq WHERE id = 1').fetchone()
            return int(row[0]) if row else 0
        row = db.execute(
            'SELECT r.unscoped_seq + COALESCE((SELECT t.seq FROM _task_seq t WHERE t.task_id = ?), 0) '
            'FROM _repo_seq r WHERE r.id = 1',
            (task_id,),
        ).fetchone()
        return int(row[0]) if row else 0
    except sqlite3.OperationalError:
        row = db.execute('PRAGMA data_version').fetchone()
        return int(row[0]) if row else 0


def _require_supported_sqlite():
    # WAL is part of the repository contract; reject unsupported engines before opening
    # any file rather than silently changing journaling or attempting database repair.
    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
        required = '.'.join(map(str, MIN_SQLITE_VERSION))
        actual = '.'.join(map(str, sqlite3.sqlite_version_info))
        raise RuntimeError(
            f'Plumb requires SQLite {required} or newer; this Python runtime uses SQLite {actual}. '
            'Upgrade the Python runtime linked to SQLite before opening a Plumb repository. '
            'The database has not been opened or modified.'
        )


def _is_sqlite_busy(error: sqlite3.OperationalError) -> bool:
    code = getattr(error, 'sqlite_errorcode', None)
    busy = code is not None and code & 0xff == sqlite3.SQLITE_BUSY
    msg = str(error).lower()
    return busy or 'database is locked' in msg or 'database table is locked' in msg


def _commit_statement(db: sqlite3.Connection, deadline: float, cancelled) -> None:
    """Retry ``db.commit()`` on transient cross-process WAL reader ``SQLITE_BUSY`` within deadline.

    Re-checks ``cancelled`` and ``deadline`` before every attempt (including after backoff sleep)
    and clamps sleep duration to the remaining budget with no 5ms overshoot floor.
    """
    while True:
        check_wait(deadline, cancelled)
        try:
            db.commit()
            return
        except sqlite3.OperationalError as error:
            if not _is_sqlite_busy(error):
                raise
        check_wait(deadline, cancelled)
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(POLL_SECONDS, remaining))


def _lock_statement(db, statement, deadline, cancelled):
    while True:
        check_wait(deadline, cancelled)
        try:
            db.execute(statement)
            return
        except sqlite3.OperationalError as error:
            if not _is_sqlite_busy(error):
                raise
        check_wait(deadline, cancelled)
        # Retry only admission, before any read/write or external side effect is performed.
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(POLL_SECONDS, remaining))


def _migrate(db, deadline=None):
    """Stamp or heal the rewrite schema once; never downgrade newer schemas or legacy Plume DBs."""
    try:
        apply_schema_migration(db)
        _commit_statement(db, time.monotonic() + WRITE_WAIT_SECONDS if deadline is None else deadline, None)
    except BaseException:
        db.rollback()
        raise
