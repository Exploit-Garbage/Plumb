"""Deterministic id minting (docs/06 §4 P1: "确定性可重放").

A replayable kernel cannot sprinkle ``uuid4()`` / randomness through its records — two runs of
the same scenario must produce byte-identical ids so an integration test can assert on them and a
resume can match them. So ids are monotonic counters scoped by prefix, seeded from whatever is
already persisted.

``sqlite3`` is imported lazily inside the persistent ``_IdPool`` path so pure in-memory
``IdSequencer()`` usage and offline verifiers work without ``_sqlite3``.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from pathlib import Path
from threading import Lock, local
import weakref

_DEFAULT_BUSY_TIMEOUT_MS = 30000


def _sqlite3():
    import sqlite3

    return sqlite3


def _path_identity(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _is_sqlite_busy(error) -> bool:
    sqlite3 = _sqlite3()
    code = getattr(error, 'sqlite_errorcode', None)
    busy = code is not None and code & 0xff == sqlite3.SQLITE_BUSY
    msg = str(error).lower()
    return busy or 'locked' in msg or 'busy' in msg


def _safe_close(conn) -> None:
    try:
        if conn.in_transaction:
            try:
                conn.rollback()
            except Exception:
                pass
        conn.close()
    except Exception:
        pass


class _IdPoolEntry:
    __slots__ = (
        'conn', 'inode', 'busy_timeout_ms', 'in_use', 'closed', 'close_after_use',
        '_lock', '_finalizer', '__weakref__',
    )

    def __init__(self, conn, inode: tuple[int, int] | None):
        self.conn = conn
        self.inode = inode
        self.busy_timeout_ms = _DEFAULT_BUSY_TIMEOUT_MS
        self.in_use = False
        self.closed = False
        self.close_after_use = False
        self._lock = Lock()
        self._finalizer = weakref.finalize(self, _safe_close, conn)

    def close(self) -> None:
        with self._lock:
            if self.closed:
                return
            if self.in_use:
                self.close_after_use = True
                return
            self.closed = True
        self._finalizer()


class _IdPool:
    def __init__(self, path: Path):
        self._path = Path(path).resolve()
        self._local = local()
        self._entries_lock = Lock()
        self._entries: weakref.WeakSet[_IdPoolEntry] = weakref.WeakSet()
        self._closed = False

    def _open(self, *, timeout_s: float | None = None):
        sqlite3 = _sqlite3()
        connect_timeout = max(0.001, float(timeout_s)) if timeout_s is not None else 30.0
        busy_ms = max(1, int(connect_timeout * 1000)) if timeout_s is not None else _DEFAULT_BUSY_TIMEOUT_MS
        conn = sqlite3.connect(
            self._path, timeout=connect_timeout, isolation_level=None, check_same_thread=False,
        )
        try:
            conn.execute(f'PRAGMA busy_timeout={busy_ms}')
            conn.execute('PRAGMA synchronous=NORMAL')
            try:
                mode_row = conn.execute('PRAGMA journal_mode').fetchone()
                if not mode_row or str(mode_row[0]).lower() != 'wal':
                    conn.execute('PRAGMA journal_mode=WAL')
            except sqlite3.OperationalError as error:
                if not _is_sqlite_busy(error):
                    raise
        except BaseException:
            _safe_close(conn)
            raise
        return conn, busy_ms

    def acquire(self, *, timeout_s: float | None = None) -> tuple[_IdPoolEntry | None, object]:
        current_inode = _path_identity(self._path)
        entry = getattr(self._local, 'entry', None)
        if entry is not None:
            need_close = False
            with entry._lock:
                stale = (
                    entry.closed
                    or entry.close_after_use
                    or (current_inode is not None and entry.inode is not None and entry.inode != current_inode)
                )
                if stale:
                    self._local.entry = None
                    if not entry.closed and not entry.in_use:
                        entry.closed = True
                        need_close = True
                    else:
                        entry.close_after_use = True
                    old_entry = entry
                    entry = None
                elif entry.in_use:
                    conn, _busy_ms = self._open(timeout_s=timeout_s)
                    return None, conn
                else:
                    entry.in_use = True
                    if entry.inode is None and current_inode is not None:
                        entry.inode = current_inode
                    old_entry = None
            if old_entry is not None and need_close:
                old_entry._finalizer()

        if entry is None:
            conn, busy_ms = self._open(timeout_s=timeout_s)
            inode = _path_identity(self._path)
            if self._closed:
                return None, conn
            entry = _IdPoolEntry(conn, inode)
            entry.busy_timeout_ms = busy_ms
            entry.in_use = True
            with self._entries_lock:
                if self._closed:
                    entry.in_use = False
                    entry.close()
                    fresh_conn, _ = self._open(timeout_s=timeout_s)
                    return None, fresh_conn
                self._entries.add(entry)
            self._local.entry = entry
        return entry, entry.conn

    def release(self, entry: _IdPoolEntry | None, *, broken: bool = False) -> None:
        if entry is None:
            return
        if not broken and entry.conn.in_transaction:
            try:
                entry.conn.rollback()
            except Exception:
                broken = True
        need_close = False
        with entry._lock:
            entry.in_use = False
            if broken or entry.close_after_use or entry.closed or self._closed:
                if not entry.closed:
                    entry.closed = True
                    need_close = True
        if need_close:
            if getattr(self._local, 'entry', None) is entry:
                self._local.entry = None
            entry._finalizer()

    def close_all(self) -> None:
        self._closed = True
        with self._entries_lock:
            entries = list(self._entries)
        for entry in entries:
            entry.close()


@dataclass(slots=True, weakref_slot=True)
class IdSequencer:
    """Per-prefix monotonic counter. ``mint('wo')`` -> ``wo-1``, ``wo-2``, ...

    ``seed`` lets a kernel booting on an existing store continue past the highest id it already
    wrote, so ids stay unique across restarts without reading a global clock.
    Defaults to ``batch_size=1`` so cross-process ids stay globally monotonic and causal.
    """

    _counters: dict[str, int] = field(default_factory=dict)
    path: Path | None = None
    batch_size: int = 1
    prefix_batch_sizes: Mapping[str, int] = field(default_factory=dict)
    _hi_lo: dict[str, tuple[int, int]] = field(default_factory=dict, init=False, repr=False, compare=False)
    _lock: object = field(default_factory=Lock, repr=False, compare=False)
    _pool: object = field(default=None, init=False, repr=False, compare=False)
    _finalizer: object = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self):
        if isinstance(self._counters, (str, Path)) and self.path is None:
            self.path = Path(self._counters)
            self._counters = {}
        if type(self.batch_size) is not int or self.batch_size < 1:
            raise ValueError('IdSequencer batch_size must be a positive integer.')
        norm_prefix_batches = dict(self.prefix_batch_sizes or {})
        for pfx, bsz in norm_prefix_batches.items():
            if not isinstance(pfx, str) or not pfx or type(bsz) is not int or bsz < 1:
                raise ValueError('IdSequencer prefix_batch_sizes must map non-empty prefixes to positive integers.')
        self.prefix_batch_sizes = norm_prefix_batches
        if self.path is not None:
            self.path = Path(self.path)
            pool = _IdPool(self.path)
            self._pool = pool
            self._finalizer = weakref.finalize(self, pool.close_all)
            with self._database() as db:
                db.execute('CREATE TABLE IF NOT EXISTS counters (prefix TEXT PRIMARY KEY, value INTEGER)')

    def close(self) -> None:
        """Close all pooled SQLite connections held by this sequencer."""
        if self._pool is not None:
            self._pool.close_all()

    @contextmanager
    def _database(self, *, timeout_s: float | None = None):
        sqlite3 = _sqlite3()
        entry, db = self._pool.acquire(timeout_s=timeout_s)
        broken = False
        target_ms = (
            max(1, int(float(timeout_s) * 1000))
            if timeout_s is not None
            else _DEFAULT_BUSY_TIMEOUT_MS
        )
        prev_ms = entry.busy_timeout_ms if entry is not None else target_ms
        try:
            if target_ms != prev_ms:
                db.execute(f'PRAGMA busy_timeout={target_ms}')
                if entry is not None:
                    entry.busy_timeout_ms = target_ms
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db
                db.execute('COMMIT')
            except BaseException:
                if db.in_transaction:
                    db.execute('ROLLBACK')
                raise
        except sqlite3.DatabaseError:
            broken = True
            raise
        finally:
            if not broken and entry is not None and entry.busy_timeout_ms != _DEFAULT_BUSY_TIMEOUT_MS:
                try:
                    db.execute(f'PRAGMA busy_timeout={_DEFAULT_BUSY_TIMEOUT_MS}')
                    entry.busy_timeout_ms = _DEFAULT_BUSY_TIMEOUT_MS
                except sqlite3.Error:
                    broken = True
            if entry is None:
                _safe_close(db)
            else:
                self._pool.release(entry, broken=broken)

    def seed(self, prefix: str, highest: int) -> None:
        with self._lock:
            if self.path is not None:
                with self._database() as db:
                    db.execute('INSERT INTO counters VALUES (?, ?) ON CONFLICT(prefix) DO UPDATE '
                               'SET value=MAX(value, excluded.value)', (prefix, highest))
                cur_range = self._hi_lo.get(prefix)
                if cur_range is not None and cur_range[0] <= highest:
                    if highest < cur_range[1]:
                        self._hi_lo[prefix] = (highest + 1, cur_range[1])
                    else:
                        self._hi_lo.pop(prefix, None)
                return
            self._counters[prefix] = max(self._counters.get(prefix, 0), highest)

    def seed_many(self, max_by_prefix: Mapping[str, int]) -> None:
        """Seed multiple prefix high-water marks in one single transaction."""
        items = [(prefix, int(highest)) for prefix, highest in max_by_prefix.items()
                 if isinstance(prefix, str) and prefix and int(highest) > 0]
        if not items:
            return
        with self._lock:
            if self.path is not None:
                with self._database() as db:
                    db.executemany(
                        'INSERT INTO counters VALUES (?, ?) ON CONFLICT(prefix) DO UPDATE '
                        'SET value=MAX(value, excluded.value)',
                        items,
                    )
                for prefix, highest in items:
                    cur_range = self._hi_lo.get(prefix)
                    if cur_range is not None and cur_range[0] <= highest:
                        if highest < cur_range[1]:
                            self._hi_lo[prefix] = (highest + 1, cur_range[1])
                        else:
                            self._hi_lo.pop(prefix, None)
                return
            for prefix, highest in items:
                self._counters[prefix] = max(self._counters.get(prefix, 0), highest)

    def mint(self, prefix: str, *, timeout_s: float | None = None) -> str:
        import time

        deadline = (time.monotonic() + float(timeout_s)) if timeout_s is not None else None
        if timeout_s is not None:
            if not self._lock.acquire(timeout=max(0.0, float(timeout_s))):
                raise TimeoutError('IdSequencer lock timed out.')
        else:
            self._lock.acquire()
        try:
            if self.path is not None:
                cur_range = self._hi_lo.get(prefix)
                if cur_range is not None and cur_range[0] <= cur_range[1]:
                    nxt, hi = cur_range
                    if nxt < hi:
                        self._hi_lo[prefix] = (nxt + 1, hi)
                    else:
                        self._hi_lo.pop(prefix, None)
                    return f'{prefix}-{nxt}'
                rem_timeout = None
                if deadline is not None:
                    rem_timeout = deadline - time.monotonic()
                    if rem_timeout <= 0:
                        raise TimeoutError('IdSequencer timeout budget exhausted.')
                step = self.prefix_batch_sizes.get(prefix, self.batch_size)
                with self._database(timeout_s=rem_timeout) as db:
                    row = db.execute('SELECT value FROM counters WHERE prefix=?', (prefix,)).fetchone()
                    base = row[0] if row else 0
                    nxt = base + 1
                    hi = base + step
                    db.execute('INSERT INTO counters VALUES (?, ?) ON CONFLICT(prefix) DO UPDATE '
                               'SET value=excluded.value', (prefix, hi))
                if nxt < hi:
                    self._hi_lo[prefix] = (nxt + 1, hi)
                return f'{prefix}-{nxt}'
            nxt = self._counters.get(prefix, 0) + 1
            self._counters[prefix] = nxt
            return f'{prefix}-{nxt}'
        finally:
            self._lock.release()
