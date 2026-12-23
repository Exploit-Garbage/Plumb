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

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Generic, TypeVar

from plumb.kernel import collections, statuses
from plumb.kernel.effective_tags import with_effective_tags
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.persistence.repository import Repository
from plumb.persistence.write_gate import WRITE_WAIT_SECONDS

T = TypeVar('T')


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
    def create_work_order(self, work_order: WorkOrder) -> None:
        effective_work = with_effective_tags(work_order)
        self._repo.save(
            collections.WORK_ORDERS,
            effective_work.work_order_id,
            effective_work.as_dict(),
            0,
        )

    def load_work_order(self, work_order_id: str) -> Stored[WorkOrder] | None:
        row = self._repo.load(collections.WORK_ORDERS, work_order_id)
        if row is None:
            return None
        body, revision = row
        return Stored(WorkOrder.from_dict(body), revision)

    def save_work_order(self, stored: Stored[WorkOrder]) -> Stored[WorkOrder]:
        effective_work = with_effective_tags(stored.record)
        new_revision = self._repo.save(
            collections.WORK_ORDERS,
            effective_work.work_order_id,
            effective_work.as_dict(),
            stored.revision,
        )
        return Stored(effective_work, new_revision)

    def list_pending_work_orders(self, task_id: str) -> list[Stored[WorkOrder]]:
        """Order the durable queue by available prerequisites and fair research progress."""
        from plumb.kernel.scheduling import order_pending

        out = []
        for _id, body, revision in self._repo.list_collection(
                collections.WORK_ORDERS, task_id=task_id, status=statuses.PENDING):
            out.append(Stored(WorkOrder.from_dict(body), revision))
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
        out = []
        for _id, body, revision in self._repo.list_collection(collections.WORK_ORDERS, task_id=task_id):
            out.append(Stored(WorkOrder.from_dict(body), revision))
        return sorted(out, key=work_creation_key)

    # ---- sessions ----------------------------------------------------------
    def create_session(self, session: Session) -> None:
        self._repo.save(collections.SESSIONS, session.session_id, session.as_dict(), 0)

    def load_session(self, session_id: str) -> Stored[Session] | None:
        row = self._repo.load(collections.SESSIONS, session_id)
        if row is None:
            return None
        body, revision = row
        return Stored(Session.from_dict(body), revision)

    def save_session(self, stored: Stored[Session]) -> Stored[Session]:
        new_revision = self._repo.save(
            collections.SESSIONS,
            stored.record.session_id,
            stored.record.as_dict(),
            stored.revision,
        )
        return Stored(stored.record, new_revision)

    def list_inflight_sessions(self) -> list[Stored[Session]]:
        """Running sessions across all tasks — counted against ``max_inflight`` (docs/02 §7)."""
        out = []
        for _id, body, revision in self._repo.list_collection(
                collections.SESSIONS, status=statuses.SESSION_RUNNING):
            out.append(Stored(Session.from_dict(body), revision))
        return out

    # ---- append-only payloads (facts, not state machines) ------------------
    def append_delivery(self, delivery_id: str, body: dict) -> None:
        self._repo.save(collections.DELIVERIES, delivery_id, body, 0)

    def list_deliveries_for_work_order(self, work_order_id: str) -> list[dict]:
        """Delivery bodies ordered by attempt, then numeric delivery id (oldest first).

        A delivery body carries ``work_order_id`` but no task id (docs/02 §6 cross-links are id
        fields), so the report joins through the work order, not through the task.
        """
        deliveries = [
            ((body.get('attempt', 0), int(delivery_id.removeprefix('del-'))), body)
            for delivery_id, body, _rev in self._repo.list_collection(
                collections.DELIVERIES, work_order_id=work_order_id)
        ]
        # A late result from an older attempt must not displace the current attempt's outcome.
        return [body for _sequence, body in sorted(deliveries, key=lambda row: row[0])]

    def latest_deliveries_for_task(self, task_id: str) -> dict[str, dict]:
        """Read this task's history; preserve the same stale-attempt ordering as above."""
        latest = {}
        for delivery_id, body, _revision in self._repo.list_collection(
                collections.DELIVERIES, work_order_task_id=task_id):
            work_id = body['work_order_id']
            sequence = (body.get('attempt', 0), int(delivery_id.removeprefix('del-')))
            if work_id not in latest or sequence > latest[work_id][0]:
                latest[work_id] = (sequence, body)
        return {work_id: body for work_id, (_sequence, body) in latest.items()}

    def append_decision(self, decision_id: str, body: dict) -> None:
        # decisions(by=kernel|operator) — the audit trail of every gate verdict (docs/02 §4).
        self._repo.save(collections.DECISIONS, decision_id, body, 0)

    def list_decisions(self, task_id: str, *, author=None) -> list[dict]:
        """Decision bodies for a task, in id order. ``by`` is ``kernel`` or ``operator`` (docs/02 §4)."""
        rows = [
            (record_id, body)
            for record_id, body, _rev in self._repo.list_collection(
                collections.DECISIONS, task_id=task_id, author=author)
        ]
        # Each author has a monotonic prefix (op-N / dec-N). Never let op-9 override op-10.
        rows.sort(key=lambda row: _sequence_key(row[0]))
        return [body for _record_id, body in rows]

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
        """Event bodies in persistent sequence order, including after evt-9."""
        extra = {}
        if tool is not None:
            extra['tool'] = tool
        if has_epoch:
            extra['has_epoch'] = True
        if has_attempt:
            extra['has_attempt'] = True
        if extra:
            try:
                raw_rows = self._repo.list_collection(
                    collections.EVENTS, task_id=task_id, kinds=kinds, **extra,
                )
            except TypeError:
                raw_rows = self._repo.list_collection(collections.EVENTS, task_id=task_id, kinds=kinds)
                if tool is not None:
                    raw_rows = [
                        row for row in raw_rows
                        if row[1].get('kind') != 'host_tool' or row[1].get('tool') == tool
                    ]
                if has_epoch:
                    raw_rows = [row for row in raw_rows if 'epoch' in row[1]]
                if has_attempt:
                    raw_rows = [row for row in raw_rows if 'attempt' in row[1]]
        else:
            raw_rows = self._repo.list_collection(collections.EVENTS, task_id=task_id, kinds=kinds)
        return [
            body
            for _id, body, _rev in sorted(raw_rows, key=lambda row: _sequence_key(row[0]))
        ]

    # ---- budgets (one ledger row per task, CAS-updated as it draws down) ----
    def save_budget(self, task_id: str, ledger_dict: dict, expected_revision: int) -> int:
        return self._repo.save(collections.BUDGETS, task_id, ledger_dict, expected_revision)

    def load_budget(self, task_id: str) -> tuple[dict, int] | None:
        return self._repo.load(collections.BUDGETS, task_id)


def _sequence_key(record_id: str) -> tuple[str, int]:
    prefix, _, suffix = record_id.rpartition('-')
    return (prefix, int(suffix)) if suffix.isdigit() else (record_id, 0)
