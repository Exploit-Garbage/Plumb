"""Kernel store — typed CRUD for the eight collections over the P0 Repository (docs/02 §6).

The kernel's eight tables are eight collections on the one ``Repository`` (docs/06 §4 P1): the
old code only ever had ``tasks`` + ``deliveries`` as ``(id, revision, body)`` stores, which *is*
the Repository's ``(collection, id, revision, body)`` shape — so we reuse it rather than
hand-rolling eight SQL schemas. Revision CAS comes for free from ``Repository.save``.

Two record kinds:

- **state machines** (tasks / work_orders / sessions) are loaded as a ``Stored`` pair — the record
  plus the revision it was read at — because advancing one is a read-modify-CAS-write. The caller
  mutates immutably (``record.with_status(...)``) and writes back at the carried revision; a
  concurrent advance raises ``RevisionConflict`` and the caller reloads.
- **append payloads** (deliveries / budgets / goal_criteria / events / decisions) are written once
  at revision 0 (create). They are facts, not state machines, so they are never CAS-updated here.
"""

from collections import OrderedDict
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import threading
from typing import Generic, TypeVar

from plumb.kernel import collections, statuses
from plumb.kernel.effective_tags import with_effective_tags
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.persistence.repository import Repository, RevisionConflict
from plumb.persistence.write_gate import WRITE_WAIT_SECONDS

T = TypeVar('T')
SESSION_LEASES_COLLECTION = 'session_leases'
STATIC_CHECKER_BLOBS_COLLECTION = 'static_checker_blobs'
_CHECKER_MEM_CACHE_MAX = 128
_CHECKER_MEM_CACHE: OrderedDict[str, str] = OrderedDict()
_CHECKER_MEM_LOCK = threading.Lock()
_STORE_READ_SCOPE = threading.local()


def _checker_cache_get(blob_id: str) -> str | None:
    with _CHECKER_MEM_LOCK:
        src = _CHECKER_MEM_CACHE.get(blob_id)
        if src is not None:
            _CHECKER_MEM_CACHE.move_to_end(blob_id)
        return src


def _checker_cache_put(blob_id: str, src: str) -> None:
    with _CHECKER_MEM_LOCK:
        _CHECKER_MEM_CACHE[blob_id] = src
        _CHECKER_MEM_CACHE.move_to_end(blob_id)
        while len(_CHECKER_MEM_CACHE) > _CHECKER_MEM_CACHE_MAX:
            _CHECKER_MEM_CACHE.popitem(last=False)


@contextmanager
def store_read_scope(store: "KernelStore", task_id: str):
    """Single-request read-pass cache for ``status()`` / ``status_digest()``.

    Strictly bypassed (and masks any outer thread-local scope) whenever ``_active_transaction()``
    is active or ``task_version`` advances.
    """
    repo = getattr(store, '_repo', None)
    active_tx = getattr(repo, '_active_transaction', None)
    prev = getattr(_STORE_READ_SCOPE, 'ctx', None)
    if repo is None or (callable(active_tx) and active_tx() is not None):
        _STORE_READ_SCOPE.ctx = None
        try:
            yield
        finally:
            _STORE_READ_SCOPE.ctx = prev
        return
    task_ver_fn = getattr(repo, 'task_version', None)
    pinned_ver = task_ver_fn(task_id) if callable(task_ver_fn) else None
    if (
        prev is not None
        and prev.get('repo') is repo
        and prev.get('task_id') == task_id
        and prev.get('version') == pinned_ver
    ):
        yield
        return
    _STORE_READ_SCOPE.ctx = {
        'repo': repo,
        'task_id': task_id,
        'version': pinned_ver,
        'work_orders': None,
        'sessions': None,
        'latest_deliveries': None,
        'decisions': {},
        'events': {},
    }
    try:
        yield
    finally:
        _STORE_READ_SCOPE.ctx = prev


def _active_read_cache(repo, task_id: str) -> dict | None:
    active_tx = getattr(repo, '_active_transaction', None)
    if callable(active_tx) and active_tx() is not None:
        return None
    ctx = getattr(_STORE_READ_SCOPE, 'ctx', None)
    if ctx is None or ctx.get('repo') is not repo or ctx.get('task_id') != task_id:
        return None
    task_ver_fn = getattr(repo, 'task_version', None)
    if callable(task_ver_fn) and task_ver_fn(task_id) != ctx.get('version'):
        return None
    return ctx


def _slim_work_order_dict(repo, body: dict) -> dict:
    """Externalize >=1KB ``local_checker_source`` strings into content-addressed ``static_checker_blobs``."""
    ac = body.get('artifact_contract')
    if not isinstance(ac, dict):
        return body
    changed_ac = None
    for section_key in ('static_audit', 'dynamic_verification'):
        sec = ac.get(section_key)
        if not isinstance(sec, dict):
            continue
        src = sec.get('local_checker_source')
        if not isinstance(src, str) or len(src) < 1024:
            continue
        sha = hashlib.sha256(src.encode('utf-8')).hexdigest()
        blob_id = f'checker-sha256-{sha}'
        # Always verify blob existence in ``repo`` (which joins any active transaction via PK B-tree)
        # rather than relying on process-global RAM cache, so multi-DB writes and rollbacks are 100% durable.
        if repo.load(STATIC_CHECKER_BLOBS_COLLECTION, blob_id) is None:
            try:
                repo.save(STATIC_CHECKER_BLOBS_COLLECTION, blob_id, {'sha256': sha, 'source': src}, 0)
            except RevisionConflict:
                pass
        _checker_cache_put(blob_id, src)
        slim_sec = {k: v for k, v in sec.items() if k != 'local_checker_source'}
        slim_sec['local_checker_blob_id'] = blob_id
        if changed_ac is None:
            changed_ac = dict(ac)
        changed_ac[section_key] = slim_sec
    if changed_ac is None:
        return body
    return {**body, 'artifact_contract': changed_ac}


def _rehydrate_work_order_dict(repo, body: dict) -> dict:
    ac = body.get('artifact_contract')
    if not isinstance(ac, dict):
        return body
    changed_ac = None
    for section_key in ('static_audit', 'dynamic_verification'):
        sec = ac.get(section_key)
        if not isinstance(sec, dict):
            continue
        if 'local_checker_source' in sec or 'local_checker_blob_id' not in sec:
            continue
        blob_id = sec['local_checker_blob_id']
        src = _checker_cache_get(blob_id)
        if src is None:
            loaded = repo.load(STATIC_CHECKER_BLOBS_COLLECTION, blob_id)
            if loaded and isinstance(loaded[0], dict) and isinstance(loaded[0].get('source'), str):
                src = loaded[0]['source']
                _checker_cache_put(blob_id, src)
        if src is not None:
            full_sec = {k: v for k, v in sec.items() if k != 'local_checker_blob_id'}
            full_sec['local_checker_source'] = src
            if changed_ac is None:
                changed_ac = dict(ac)
            changed_ac[section_key] = full_sec
    if changed_ac is None:
        return body
    return {**body, 'artifact_contract': changed_ac}


def _restore_delivery_body(body: dict) -> dict:
    if isinstance(body, dict) and body.get('raw_output_elided') and 'raw_output' not in body:
        restored = {k: v for k, v in body.items() if k != 'raw_output_elided'}
        restored['raw_output'] = body.get('output')
        return restored
    return body


def work_creation_key(stored):
    identifier = stored.record.work_order_id
    suffix = re.search(r'(\d+)$', identifier)
    return (0, int(suffix.group()), identifier) if suffix else (1, 0, identifier)


def work_dispatch_key(stored):
    work = stored.record
    return (work.priority, work_creation_key(stored))


@dataclass(frozen=True, slots=True)
class Stored(Generic[T]):
    """A loaded state-machine record plus the revision it was read at (for CAS write-back)."""

    record: T
    revision: int


class KernelStore:
    """Typed persistence for the kernel. One ``Repository`` underneath, eight collections on top."""

    def __init__(self, repository: Repository):
        self._repo = repository

    @property
    def sessions_root(self) -> Path:
        return self._repo.path.with_suffix('.sessions')

    @contextmanager
    def transaction(self, *, cancelled=None, timeout_s=WRITE_WAIT_SECONDS):
        """Keep task state, gate outcomes and append records within one commit boundary."""
        with self._repo.transaction(cancelled=cancelled, timeout_s=timeout_s) as repository:
            yield KernelStore(repository)

    # ---- tasks -------------------------------------------------------------
    def create_task(self, task: Task) -> None:
        self._repo.save(collections.TASKS, task.task_id, task.as_dict(), 0)

    def load_task(self, task_id: str) -> Stored[Task] | None:
        row = self._repo.load(collections.TASKS, task_id)
        if row is None:
            return None
        body, revision = row
        return Stored(Task.from_dict(body), revision)

    def list_tasks(self) -> list[Stored[Task]]:
        """List product tasks; product-scoped rebuilds must not rely on private repository access."""
        from plumb.kernel.records import Task as TaskRecord

        return [Stored(TaskRecord.from_dict(body), revision)
                for _id, body, revision in self._repo.list_collection(collections.TASKS)]

    def save_task(self, stored: Stored[Task]) -> Stored[Task]:
        new_revision = self._repo.save(
            collections.TASKS, stored.record.task_id, stored.record.as_dict(), stored.revision
        )
        return Stored(stored.record, new_revision)

    # ---- work orders -------------------------------------------------------
    def _in_repo_tx(self) -> bool:
        active_tx = getattr(self._repo, '_active_transaction', None)
        return callable(active_tx) and active_tx() is not None

    def create_work_order(self, work_order: WorkOrder) -> None:
        effective_work = with_effective_tags(work_order)
        raw_dict = effective_work.as_dict()
        if not self._in_repo_tx() and hasattr(self._repo, 'transaction'):
            with self._repo.transaction() as tx_repo:
                tx_repo.save(
                    collections.WORK_ORDERS,
                    effective_work.work_order_id,
                    _slim_work_order_dict(tx_repo, raw_dict),
                    0,
                )
            return
        self._repo.save(
            collections.WORK_ORDERS,
            effective_work.work_order_id,
            _slim_work_order_dict(self._repo, raw_dict),
            0,
        )

    def load_work_order(self, work_order_id: str) -> Stored[WorkOrder] | None:
        row = self._repo.load(collections.WORK_ORDERS, work_order_id)
        if row is None:
            return None
        body, revision = row
        return Stored(WorkOrder.from_dict(_rehydrate_work_order_dict(self._repo, body)), revision)

    def save_work_order(self, stored: Stored[WorkOrder]) -> Stored[WorkOrder]:
        effective_work = with_effective_tags(stored.record)
        raw_dict = effective_work.as_dict()
        if not self._in_repo_tx() and hasattr(self._repo, 'transaction'):
            with self._repo.transaction() as tx_repo:
                new_revision = tx_repo.save(
                    collections.WORK_ORDERS,
                    effective_work.work_order_id,
                    _slim_work_order_dict(tx_repo, raw_dict),
                    stored.revision,
                )
            return Stored(effective_work, new_revision)
        new_revision = self._repo.save(
            collections.WORK_ORDERS,
            effective_work.work_order_id,
            _slim_work_order_dict(self._repo, raw_dict),
            stored.revision,
        )
        return Stored(effective_work, new_revision)

    def list_pending_work_orders(self, task_id: str) -> list[Stored[WorkOrder]]:
        """Order the durable queue by available prerequisites and fair research progress."""
        from plumb.kernel.scheduling import order_pending

        out = []
        for _id, body, revision in self._repo.list_collection(
                collections.WORK_ORDERS, task_id=task_id, status=statuses.PENDING):
            out.append(Stored(WorkOrder.from_dict(_rehydrate_work_order_dict(self._repo, body)), revision))
        return order_pending(self, task_id, out)

    def last_dispatched_work(self, task_id):
        rows = [body for _, body, _ in self._repo.list_collection(collections.SESSIONS, task_id=task_id)
                if body['role'] != 'lead']
        if not rows:
            return None
        latest = max(rows, key=lambda row: _sequence_key(row['session_id']))
        return self.load_work_order(latest['work_order_id']).record

    def list_work_orders(self, task_id: str) -> list[Stored[WorkOrder]]:
        """Every work order for a task, in id order — the full set, not just pending.

        The conductor report reads completed + blocked + pending together to build the coverage
        matrix (docs/02 §4); ``list_pending_work_orders`` is for dispatch, this is for reporting.
        """
        cache = _active_read_cache(self._repo, task_id)
        if cache is not None and cache['work_orders'] is not None:
            return list(cache['work_orders'])
        out = []
        for _id, body, revision in self._repo.list_collection(collections.WORK_ORDERS, task_id=task_id):
            out.append(Stored(WorkOrder.from_dict(_rehydrate_work_order_dict(self._repo, body)), revision))
        ordered = sorted(out, key=work_creation_key)
        if cache is not None:
            cache['work_orders'] = ordered
        return list(ordered)

    # ---- sessions ----------------------------------------------------------
    def record_session_heartbeat(self, session: Session) -> None:
        """Persist high-frequency lease heartbeat into ``session_leases`` without bumping ``sessions`` CAS."""
        lease_doc = {
            'session_id': session.session_id,
            'lease_owner': session.lease_owner,
            'lease_expires_at': session.lease_expires_at,
            'heartbeat_at': session.heartbeat_at,
        }
        for _ in range(3):
            existing = self._repo.load(SESSION_LEASES_COLLECTION, session.session_id)
            rev = existing[1] if existing is not None else 0
            try:
                self._repo.save(SESSION_LEASES_COLLECTION, session.session_id, lease_doc, rev)
                return
            except RevisionConflict:
                continue

    def _overlay_session_lease(self, session: Session, lease_row: dict | None = None) -> Session:
        if session.status != statuses.SESSION_RUNNING or not session.lease_owner:
            return session
        if lease_row is None:
            loaded = self._repo.load(SESSION_LEASES_COLLECTION, session.session_id)
            lease_row = loaded[0] if loaded is not None else None
        if not isinstance(lease_row, dict) or lease_row.get('lease_owner') != session.lease_owner:
            return session
        hb = lease_row.get('heartbeat_at')
        exp = lease_row.get('lease_expires_at')
        cur_hb = session.heartbeat_at or 0.0
        if isinstance(hb, (int, float)) and hb >= cur_hb and isinstance(exp, (int, float)):
            return session.with_lease(session.lease_owner, exp, hb)
        return session

    def create_session(self, session: Session) -> None:
        self._repo.save(collections.SESSIONS, session.session_id, session.as_dict(), 0)

    def load_session(self, session_id: str) -> Stored[Session] | None:
        row = self._repo.load(collections.SESSIONS, session_id)
        if row is None:
            return None
        body, revision = row
        rec = self._overlay_session_lease(Session.from_dict(body))
        return Stored(rec, revision)

    def save_session(self, stored: Stored[Session]) -> Stored[Session]:
        new_revision = self._repo.save(
            collections.SESSIONS,
            stored.record.session_id,
            stored.record.as_dict(),
            stored.revision,
        )
        if stored.record.status != statuses.SESSION_RUNNING or stored.record.lease_owner is None:
            existing_lease = self._repo.load(SESSION_LEASES_COLLECTION, stored.record.session_id)
            if existing_lease is not None and existing_lease[0].get('lease_owner') is not None:
                try:
                    self._repo.save(
                        SESSION_LEASES_COLLECTION,
                        stored.record.session_id,
                        {'session_id': stored.record.session_id, 'lease_owner': None},
                        existing_lease[1],
                    )
                except RevisionConflict:
                    pass
        return Stored(stored.record, new_revision)

    def list_sessions_for_task(self, task_id: str) -> list[dict]:
        """Return task session dicts with active ``session_leases`` overlaid."""
        cache = _active_read_cache(self._repo, task_id)
        if cache is not None and cache['sessions'] is not None:
            return deepcopy(cache['sessions'])
        out: list[dict] = []
        for sid, body, _rev in self._repo.list_collection(collections.SESSIONS, task_id=task_id):
            row = dict(body)
            if row.get('status') == statuses.SESSION_RUNNING and row.get('lease_owner'):
                loaded = self._repo.load(SESSION_LEASES_COLLECTION, sid)
                lease_row = loaded[0] if loaded is not None else None
                if (
                    isinstance(lease_row, dict)
                    and lease_row.get('lease_owner') == row.get('lease_owner')
                ):
                    hb = lease_row.get('heartbeat_at')
                    exp = lease_row.get('lease_expires_at')
                    cur_hb = row.get('heartbeat_at') or 0.0
                    if isinstance(hb, (int, float)) and hb >= cur_hb and isinstance(exp, (int, float)):
                        row['heartbeat_at'] = hb
                        row['lease_expires_at'] = exp
            out.append(row)
        if cache is not None:
            cache['sessions'] = deepcopy(out)
        return out

    def list_inflight_sessions(self) -> list[Stored[Session]]:
        """Running sessions across all tasks — counted against ``max_inflight`` (docs/02 §7)."""
        raw_sessions = self._repo.list_collection(collections.SESSIONS, status=statuses.SESSION_RUNNING)
        if not raw_sessions:
            return []
        out = []
        for sid, body, revision in raw_sessions:
            sess = Session.from_dict(body)
            loaded_lease = self._repo.load(SESSION_LEASES_COLLECTION, sid)
            lease_row = loaded_lease[0] if loaded_lease is not None else None
            out.append(Stored(self._overlay_session_lease(sess, lease_row), revision))
        return out

    # ---- append-only payloads (facts, not state machines) ------------------
    def append_delivery(self, delivery_id: str, body: dict) -> None:
        self._repo.save(collections.DELIVERIES, delivery_id, body, 0)

    def list_deliveries_for_work_order(self, work_order_id: str) -> list[dict]:
        """Delivery bodies ordered by attempt, then numeric delivery id (oldest first).

        A delivery body carries ``work_order_id`` (and ``task_id`` on new rows);
        the report joins through the work order index.
        """
        deliveries = [
            ((body.get('attempt', 0), int(delivery_id.removeprefix('del-'))), _restore_delivery_body(body))
            for delivery_id, body, _rev in self._repo.list_collection(
                collections.DELIVERIES, work_order_id=work_order_id)
        ]
        # A late result from an older attempt must not displace the current attempt's outcome.
        return [body for _sequence, body in sorted(deliveries, key=lambda row: row[0])]

    def list_deliveries_for_task(self, task_id: str) -> list[tuple[str, dict]]:
        """Return ``(delivery_id, body)`` pairs for a task with elided ``raw_output`` restored."""
        return [
            (delivery_id, _restore_delivery_body(body))
            for delivery_id, body, _rev in self._repo.list_collection(
                collections.DELIVERIES, work_order_task_id=task_id,
            )
        ]

    def latest_deliveries_for_task(self, task_id: str) -> dict[str, dict]:
        """Read this task's history; preserve the same stale-attempt ordering as above."""
        cache = _active_read_cache(self._repo, task_id)
        if cache is not None and cache['latest_deliveries'] is not None:
            return {work_id: deepcopy(body) for work_id, body in cache['latest_deliveries'].items()}
        latest = {}
        for delivery_id, body, _revision in self._repo.list_collection(
                collections.DELIVERIES, work_order_task_id=task_id):
            work_id = body['work_order_id']
            sequence = (body.get('attempt', 0), int(delivery_id.removeprefix('del-')))
            if work_id not in latest or sequence > latest[work_id][0]:
                latest[work_id] = (sequence, _restore_delivery_body(body))
        resolved = {work_id: body for work_id, (_sequence, body) in latest.items()}
        if cache is not None:
            cache['latest_deliveries'] = deepcopy(resolved)
        return resolved

    def append_decision(self, decision_id: str, body: dict) -> None:
        # decisions(by=kernel|operator) — the audit trail of every gate verdict (docs/02 §4).
        self._repo.save(collections.DECISIONS, decision_id, body, 0)

    def list_decisions(self, task_id: str, *, author=None) -> list[dict]:
        """Decision bodies for a task, in durable causal commit order."""
        cache = _active_read_cache(self._repo, task_id)
        if cache is not None and author in cache['decisions']:
            return deepcopy(cache['decisions'][author])
        rows = [
            (record_id, body)
            for record_id, body, _rev in self._repo.list_collection(
                collections.DECISIONS, task_id=task_id, author=author)
        ]
        if not isinstance(self._repo, Repository):
            rows.sort(key=lambda row: _sequence_key(row[0]))
        resolved = [body for _record_id, body in rows]
        if cache is not None:
            cache['decisions'][author] = deepcopy(resolved)
        return resolved

    def append_event(self, event_id: str, body: dict) -> None:
        self._repo.save(collections.EVENTS, event_id, body, 0)

    def event_sequence(self) -> int:
        if hasattr(self._repo, 'list_ids'):
            ids = self._repo.list_ids(collections.EVENTS)
        else:
            ids = (record_id for record_id, _, _ in self._repo.list_collection(collections.EVENTS))
        return max((int(record_id[4:]) for record_id in ids
                    if record_id.startswith('evt-') and record_id[4:].isdigit()), default=0)

    def list_events(
        self,
        task_id: str,
        *,
        kinds=None,
        tool: str | None = None,
        has_epoch: bool = False,
        has_attempt: bool = False,
    ) -> list[dict]:
        """Event bodies in durable causal commit order (SQLite ``created_seq``)."""
        cache = _active_read_cache(self._repo, task_id)
        kinds_tuple = tuple(kinds) if kinds is not None else None
        cache_key = (
            kinds_tuple,
            tool,
            bool(has_epoch),
            bool(has_attempt),
        )
        if cache is not None and cache_key in cache['events']:
            return deepcopy(cache['events'][cache_key])
        extra = {}
        if tool is not None:
            extra['tool'] = tool
        if has_epoch:
            extra['has_epoch'] = True
        if has_attempt:
            extra['has_attempt'] = True
        raw_rows = self._repo.list_collection(
            collections.EVENTS, task_id=task_id, kinds=kinds_tuple, **extra,
        )
        if isinstance(self._repo, Repository):
            resolved = [body for _id, body, _rev in raw_rows]
        else:
            resolved = [
                body
                for _id, body, _rev in sorted(raw_rows, key=lambda row: _sequence_key(row[0]))
            ]
        if cache is not None:
            cache['events'][cache_key] = deepcopy(resolved)
        return resolved

    # ---- budgets (one ledger row per task, CAS-updated as it draws down) ----
    def save_budget(self, task_id: str, ledger_dict: dict, expected_revision: int) -> int:
        return self._repo.save(collections.BUDGETS, task_id, ledger_dict, expected_revision)

    def load_budget(self, task_id: str) -> tuple[dict, int] | None:
        return self._repo.load(collections.BUDGETS, task_id)


def list_task_events(
    store,
    task_id: str,
    *,
    kinds=None,
    tool: str | None = None,
    has_epoch: bool = False,
    has_attempt: bool = False,
) -> list[dict]:
    """Query indexed task events without unfiltered ``list_events(task_id)`` fallbacks."""
    if store is None or not hasattr(store, 'list_events'):
        return []
    kwargs: dict = {}
    if kinds is not None:
        kwargs['kinds'] = kinds
    if tool is not None:
        kwargs['tool'] = tool
    if has_epoch:
        kwargs['has_epoch'] = True
    if has_attempt:
        kwargs['has_attempt'] = True
    return store.list_events(task_id, **kwargs)


def _sequence_key(record_id: str) -> tuple[str, int]:
    prefix, _, suffix = record_id.rpartition('-')
    return (prefix, int(suffix)) if suffix.isdigit() else (record_id, 0)
