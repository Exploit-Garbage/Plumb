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

from plumb.persistence.write_gate import WRITE_WAIT_SECONDS, POLL_SECONDS, check_wait, writer_turn

READ_WAIT_SECONDS = 5.0
DEFAULT_BUSY_TIMEOUT_MS = 5000
MIN_SQLITE_VERSION = (3, 35, 0)
_ACTIVE_TRANSACTIONS = local()

_VERSION_LOCK = Lock()
_INPROC_VERSIONS: dict[str, dict[str, int]] = {}
_EXTERNAL_VERSIONS: dict[str, int] = {}
_LISTENERS_LOCK = Lock()
_CHANGE_LISTENERS: dict[str, dict[int, object]] = {}
_LISTENER_SEQ = 0

_SCHEMA = """CREATE TABLE IF NOT EXISTS records (
    collection TEXT NOT NULL,
    id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (collection, id))"""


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
        try:
            mode_row = conn.execute('PRAGMA journal_mode').fetchone()
            if not mode_row or str(mode_row[0]).lower() != 'wal':
                conn.execute('PRAGMA journal_mode=WAL')
        except sqlite3.OperationalError as error:
            if not _is_sqlite_busy(error):
                raise
    except BaseException:
        _safe_close_connection(conn)
        raise
    return conn


class _PoolEntry:
    __slots__ = (
        'conn', 'inode', 'read_only', 'busy_timeout_ms',
        'last_data_version', 'in_use', 'closed', 'close_after_use',
        '_lock', '_finalizer', '__weakref__',
    )

    def __init__(self, conn: sqlite3.Connection, inode: tuple[int, int] | None, *, read_only: bool):
        self.conn = conn
        self.inode = inode
        self.read_only = read_only
        self.busy_timeout_ms = DEFAULT_BUSY_TIMEOUT_MS
        try:
            self.last_data_version = int(conn.execute('PRAGMA data_version').fetchone()[0])
        except sqlite3.Error:
            self.last_data_version = 0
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
    with _VERSION_LOCK:
        bucket = _INPROC_VERSIONS.setdefault(resolved_key, {'*': 0})
        bucket['*'] += 1
        for tid in dirty_tasks:
            bucket[tid] = bucket.get(tid, 0) + 1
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
        deadline = time.monotonic() + WRITE_WAIT_SECONDS
        with writer_turn(self.path, deadline, None), self._connect(read_only=False, timeout_s=0) as db:
            _lock_statement(db, 'PRAGMA journal_mode=WAL', deadline, None)
            _lock_statement(db, 'BEGIN IMMEDIATE', deadline, None)
            _migrate(db)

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
            # A single WAL snapshot keeps sessions and their accounting in one committed view.
            yield _TransactionRepository(path, db)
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
                yield transaction
                db.commit()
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
        """Return a monotonic version counter advancing on both in-process and cross-process writes."""
        resolved_key = getattr(self, '_resolved_key', None) or str(Path(self.path).resolve())
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.task_version(task_id)

        dv = 0
        pool = getattr(self, '_pool', None)
        if pool is not None:
            mapping = pool._thread_map()
            entry_before = mapping.get((resolved_key, True))
        else:
            entry_before = None

        with self._connect(read_only=True) as db:
            row = db.execute('PRAGMA data_version').fetchone()
            dv = int(row[0]) if row else 0
            entry_after = pool._thread_map().get((resolved_key, True)) if pool is not None else None
            with _VERSION_LOCK:
                if entry_after is not None and entry_after is entry_before:
                    delta = dv - entry_after.last_data_version
                    if delta > 0:
                        _EXTERNAL_VERSIONS[resolved_key] = _EXTERNAL_VERSIONS.get(resolved_key, 0) + delta
                        entry_after.last_data_version = dv
                elif entry_after is not None:
                    # Any newly created read connection (including after release(broken=True) or
                    # close_all() where entry_before is None) may observe cross-process writes that
                    # predate its initial PRAGMA data_version; always advance external version.
                    _EXTERNAL_VERSIONS[resolved_key] = _EXTERNAL_VERSIONS.get(resolved_key, 0) + 1
                    entry_after.last_data_version = dv
                bucket = _INPROC_VERSIONS.get(resolved_key)
                inproc = (bucket.get(task_id, 0) if task_id is not None else bucket.get('*', 0)) if bucket else 0
                external = _EXTERNAL_VERSIONS.get(resolved_key, 0)
                if entry_after is None:
                    external += dv
                return inproc + external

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
        """Return every ``(id, body, revision)`` in ``collection``, ordered by id.

        The kernel scans collections to drive scheduling — pending tasks to dispatch, inflight
        sessions to count against ``max_inflight`` (docs/06 §4 P1). SQL stays confined to this
        repository (DRY); the ``ORDER BY id`` gives a stable, replayable iteration order.
        """
        active = self._active_transaction()
        if active is not None and active is not self:
            return active.list_collection(
                collection, task_id=task_id, status=status,
                work_order_id=work_order_id, work_order_task_id=work_order_task_id,
                kinds=kinds, author=author, cleanup_confirmed=cleanup_confirmed,
                conversation_id=conversation_id, tool=tool,
                has_epoch=has_epoch, has_attempt=has_attempt,
            )
        if collection == 'lab_operations' and cleanup_confirmed is False:
            # Literal predicates let SQLite match the partial index records_lab_uncleaned.
            predicates, values = ["collection='lab_operations'", "json_extract(body, '$.cleanup_confirmed')=0"], []
        elif collection == 'events' and has_epoch:
            predicates, values = ["collection='events'", "json_type(body, '$.epoch') IS NOT NULL"], []
            if has_attempt:
                predicates.append("json_type(body, '$.attempt') IS NOT NULL")
            if cleanup_confirmed is not None:
                predicates.append(f"json_extract(body, '$.cleanup_confirmed')={1 if cleanup_confirmed else 0}")
        elif collection == 'events' and has_attempt:
            predicates, values = ["collection='events'", "json_type(body, '$.attempt') IS NOT NULL"], []
            if cleanup_confirmed is not None:
                predicates.append(f"json_extract(body, '$.cleanup_confirmed')={1 if cleanup_confirmed else 0}")
        elif collection == 'events' and tool is not None and kinds is not None and 'host_tool' in tuple(kinds):
            other_kinds = tuple(k for k in kinds if k != 'host_tool')
            if other_kinds and task_id is not None and status is None and work_order_id is None and author is None and cleanup_confirmed is None and conversation_id is None:
                in_clause = ','.join('?' for _ in other_kinds)
                sql = (
                    "SELECT id, body, revision FROM ("
                    f"SELECT id, body, revision FROM records WHERE collection='events' AND json_extract(body, '$.task_id')=? AND json_extract(body, '$.kind') IN ({in_clause}) "
                    "UNION ALL "
                    "SELECT id, body, revision FROM records WHERE collection='events' AND json_extract(body, '$.kind')='host_tool' AND json_extract(body, '$.tool')=? AND json_extract(body, '$.task_id')=?"
                    ") ORDER BY id"
                )
                params = [task_id, *other_kinds, tool, task_id]
                with self._connect(read_only=True) as db:
                    rows = db.execute(sql, params).fetchall()
                return [(row[0], json.loads(row[1]), row[2]) for row in rows]
            if not other_kinds:
                predicates = ["collection='events'", "json_extract(body, '$.kind')='host_tool'",
                              "json_extract(body, '$.tool')=?"]
                values = [tool]
                kinds = None
                tool = None
                if cleanup_confirmed is not None:
                    predicates.append(f"json_extract(body, '$.cleanup_confirmed')={1 if cleanup_confirmed else 0}")
            else:
                predicates = ["collection='events'",
                              "(json_extract(body, '$.kind')!='host_tool' OR json_extract(body, '$.tool')=?)"]
                values = [tool]
                tool = None
                if cleanup_confirmed is not None:
                    predicates.append(f"json_extract(body, '$.cleanup_confirmed')={1 if cleanup_confirmed else 0}")
        else:
            predicates, values = ['collection=?'], [collection]
            if cleanup_confirmed is not None:
                predicates.append(f"json_extract(body, '$.cleanup_confirmed')={1 if cleanup_confirmed else 0}")
            if has_epoch:
                predicates.append("json_type(body, '$.epoch') IS NOT NULL")
            if has_attempt:
                predicates.append("json_type(body, '$.attempt') IS NOT NULL")
        for field, value in (('task_id', task_id), ('status', status),
                             ('work_order_id', work_order_id), ('by', author),
                             ('conversation_id', conversation_id), ('tool', tool)):
            if value is not None:
                predicates.append(f"json_extract(body, '$.{field}')=?")
                values.append(value)
        if kinds is not None:
            if not kinds:
                return []
            predicates.append("json_extract(body, '$.kind') IN ("
                              + ','.join('?' for _ in kinds) + ')')
            values.extend(kinds)
        if work_order_task_id is not None:
            # Deliveries own a work-order ID, not a task ID. Filter before decoding their
            # potentially large event archives; a live view must not load other tasks' history.
            predicates.append("json_extract(body, '$.work_order_id') IN (SELECT id FROM records "
                              "WHERE collection='work_orders' AND json_extract(body, '$.task_id')=?)")
            values.append(work_order_task_id)
        with self._connect(read_only=True) as db:
            # SQLite can choose the primary key instead of records_work_order_id when this
            # join uses IN (<subquery>). That turns a task lookup into a full delivery scan;
            # forced index use keeps the existing contract and avoids re-parsing huge bodies.
            index = ' INDEXED BY records_work_order_id' \
                if collection == 'deliveries' and work_order_task_id is not None else ''
            rows = db.execute('SELECT id, body, revision FROM records' + index
                              + ' WHERE ' + ' AND '.join(predicates) + ' ORDER BY id', values).fetchall()
        return [(row[0], json.loads(row[1]), row[2]) for row in rows]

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

    def __init__(self, path: Path, connection: sqlite3.Connection):
        self.path = Path(path)
        self._resolved_path = self.path.resolve()
        self._resolved_key = str(self._resolved_path)
        self._connection = connection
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
        self._dirty_any = True
        if isinstance(body, dict):
            tid = body.get('task_id')
            if isinstance(tid, str) and tid:
                self._dirty_tasks.add(tid)
        if collection == 'tasks' and isinstance(record_id, str) and record_id:
            self._dirty_tasks.add(record_id)
        return revision

    def task_version(self, task_id: str | None = None) -> int:
        with _VERSION_LOCK:
            bucket = _INPROC_VERSIONS.get(self._resolved_key)
            inproc = (bucket.get(task_id, 0) if task_id is not None else bucket.get('*', 0)) if bucket else 0
            external = _EXTERNAL_VERSIONS.get(self._resolved_key, 0)
        uncommitted = 1 if (self._dirty_any and (task_id is None or task_id in self._dirty_tasks)) else 0
        return inproc + external + uncommitted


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
    return busy or (code is None and str(error) == 'database is locked')


def _lock_statement(db, statement, deadline, cancelled):
    while True:
        check_wait(deadline, cancelled)
        try:
            db.execute(statement)
            return
        except sqlite3.OperationalError as error:
            if not _is_sqlite_busy(error):
                raise
        # Retry only admission, before any read/write or external side effect is performed.
        time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))


def _migrate(db):
    """Stamp the existing rewrite schema once; never interpret old Plume tables as this model."""
    try:
        version = db.execute('PRAGMA user_version').fetchone()[0]
        if version > 1:
            raise ValueError('Database schema is newer or belongs to the legacy implementation.')
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if version == 0 and tables and 'records' not in tables:
            raise ValueError('Legacy database requires explicit migration; it is not a rewrite workspace.')
        db.execute(_SCHEMA)
        for field in ('task_id', 'status', 'work_order_id', 'kind', 'by', 'conversation_id'):
            db.execute(f"CREATE INDEX IF NOT EXISTS records_{field} ON records "
                       f"(collection, json_extract(body, '$.{field}'), id)")
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_coll_conv_status ON records "
            "(collection, json_extract(body, '$.conversation_id'), json_extract(body, '$.status'), id)"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_coll_task_kind ON records "
            "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.kind'), id)"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_coll_task_status ON records "
            "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.status'), id)"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_coll_task_wo ON records "
            "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.work_order_id'), id)"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_coll_task_by ON records "
            "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.by'), id)"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_lab_uncleaned ON records "
            "(collection, json_extract(body, '$.cleanup_confirmed'), id) "
            "WHERE collection='lab_operations' AND json_extract(body, '$.cleanup_confirmed')=0"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_event_epoch ON records "
            "(collection, json_extract(body, '$.task_id'), id) "
            "WHERE collection='events' AND json_type(body, '$.epoch') IS NOT NULL"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_event_attempt ON records "
            "(collection, json_extract(body, '$.task_id'), id) "
            "WHERE collection='events' AND json_type(body, '$.attempt') IS NOT NULL"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS records_event_host_tool ON records "
            "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.tool'), id) "
            "WHERE collection='events' AND json_extract(body, '$.kind')='host_tool'"
        )
        db.execute('PRAGMA user_version=1')
        db.commit()
    except BaseException:
        db.rollback()
        raise
