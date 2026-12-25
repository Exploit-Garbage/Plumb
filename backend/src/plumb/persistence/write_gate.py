"""Bounded, cancellable writer admission shared by repository instances in this process."""

from collections import deque
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Lock, get_ident
import time

WRITE_WAIT_SECONDS = 30.0
POLL_SECONDS = 0.05
_REGISTRY_LOCK = Lock()
_GATES = {}


class RepositoryBusy(TimeoutError):
    """No transaction was started before the writer-admission deadline."""


class _Waiter:
    __slots__ = ('event', 'tid', 'enqueued_at', 'granted', 'cancelled')

    def __init__(self, tid: int, enqueued_at: float):
        self.event = Event()
        self.tid = tid
        self.enqueued_at = enqueued_at
        self.granted = False
        self.cancelled = False


class _Gate:
    def __init__(self):
        self.lock = Lock()
        self.queue = deque()
        self.owner = None
        self.owner_acquired_at = None
        self.last_wait_ms = 0.0
        self.last_hold_ms = 0.0
        self.max_wait_ms = 0.0
        self.max_hold_ms = 0.0
        self.total_acquisitions = 0


def _gate_for(path):
    key = str(Path(path).resolve())
    with _REGISTRY_LOCK:
        return _GATES.setdefault(key, _Gate())


def gate_diagnostics(path) -> dict[str, float | int]:
    """Return lightweight in-process lock wait/hold diagnostics without touching disk."""
    gate = _gate_for(path)
    with gate.lock:
        return {
            'last_wait_ms': gate.last_wait_ms,
            'last_hold_ms': gate.last_hold_ms,
            'max_wait_ms': gate.max_wait_ms,
            'max_hold_ms': gate.max_hold_ms,
            'total_acquisitions': gate.total_acquisitions,
            'queue_depth': len(gate.queue),
        }


def check_wait(deadline, cancelled):
    if cancelled is not None and cancelled():
        raise InterruptedError('Repository write wait cancelled before transaction start.')
    if time.monotonic() >= deadline:
        raise RepositoryBusy('Repository write lock remained busy; no transaction was started.')


def _handoff_locked(gate: _Gate, now: float) -> None:
    while gate.queue:
        nxt = gate.queue.popleft()
        if nxt.cancelled:
            continue
        nxt.granted = True
        gate.owner = nxt.tid
        gate.owner_acquired_at = now
        wait_ms = max(0.0, (now - nxt.enqueued_at) * 1000.0)
        gate.last_wait_ms = wait_ms
        if wait_ms > gate.max_wait_ms:
            gate.max_wait_ms = wait_ms
        gate.total_acquisitions += 1
        nxt.event.set()
        return


@contextmanager
def writer_turn(path, deadline, cancelled):
    # Cancellation callbacks may read the repository; never run them under the gate lock.
    check_wait(deadline, cancelled)
    gate = _gate_for(path)
    tid = get_ident()
    now = time.monotonic()
    waiter = None
    with gate.lock:
        if gate.owner == tid:
            raise RuntimeError('Nested writes must use the yielded transaction repository.')
        if gate.owner is None and not gate.queue:
            gate.owner = tid
            gate.owner_acquired_at = now
            gate.last_wait_ms = 0.0
            gate.total_acquisitions += 1
        else:
            waiter = _Waiter(tid, now)
            gate.queue.append(waiter)
    try:
        if waiter is not None:
            _acquire(waiter, deadline, cancelled)
        yield
    finally:
        with gate.lock:
            if waiter is not None and not waiter.granted:
                waiter.cancelled = True
                try:
                    gate.queue.remove(waiter)
                except ValueError:
                    pass
            if gate.owner == tid:
                end = time.monotonic()
                if gate.owner_acquired_at is not None:
                    hold_ms = max(0.0, (end - gate.owner_acquired_at) * 1000.0)
                    gate.last_hold_ms = hold_ms
                    if hold_ms > gate.max_hold_ms:
                        gate.max_hold_ms = hold_ms
                gate.owner = None
                gate.owner_acquired_at = None
                _handoff_locked(gate, end)


def _acquire(waiter: _Waiter, deadline, cancelled):
    while True:
        if waiter.granted:
            check_wait(deadline, cancelled)
            return
        check_wait(deadline, cancelled)
        remaining = max(0.0, deadline - time.monotonic())
        timeout = min(POLL_SECONDS, remaining) if cancelled is not None else remaining
        waiter.event.wait(timeout)
