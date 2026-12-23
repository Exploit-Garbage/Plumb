"""Execute claimed sessions independently and wake their task on each completion."""

from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from threading import Condition


@dataclass(frozen=True, slots=True)
class Completion:
    work_order_id: str
    disposition: str | None = None
    error: Exception | None = None
    session_id: str | None = None


class ParallelSessions:
    def __init__(self, capacity):
        self._workers = ThreadPoolExecutor(max_workers=capacity, thread_name_prefix='plumb-expert')
        self._condition = Condition()
        self._running = {}
        self._completed = defaultdict(deque)

    def submit(self, task_id, session_id, work_order_id, execute):
        with self._condition:
            future = self._workers.submit(execute)
            self._running[session_id] = (task_id, future)
        future.add_done_callback(lambda done: self._finish(
            task_id, session_id, work_order_id, done))

    def _finish(self, task_id, session_id, work_order_id, future):
        try:
            completion = Completion(work_order_id, disposition=future.result(), session_id=session_id)
        except Exception as error:
            completion = Completion(work_order_id, error=error, session_id=session_id)
        with self._condition:
            self._running.pop(session_id)
            self._completed[task_id].append(completion)
            self._condition.notify_all()

    def take_completed(self, task_id):
        with self._condition:
            completed = tuple(self._completed.pop(task_id, ()))
        return completed

    def has_owned(self, task_id):
        with self._condition:
            return any(owner == task_id for owner, _ in self._running.values())

    def has_completed(self, task_id):
        with self._condition:
            return bool(self._completed.get(task_id))

    def task_ids(self):
        with self._condition:
            return tuple(sorted({owner for owner, _ in self._running.values()} | set(self._completed)))

    def wait(self, task_id, timeout=0.1):
        with self._condition:
            if not self._completed.get(task_id):
                self._condition.wait(timeout)

    def drain(self, task_id):
        # A paused task still owns its processes until their cancellation callbacks finish.
        while self.has_owned(task_id):
            with self._condition:
                self._condition.wait(0.1)

    def shutdown(self, *, wait: bool = True):
        self._workers.shutdown(wait=wait)
