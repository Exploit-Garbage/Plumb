"""Persistent operator invocations, consumed by a worker or an API-owned background thread."""

from threading import Event, Lock, Thread

from plumb.kernel import statuses
from plumb.kernel.execution import execution_block_reason
from plumb.persistence.task_owner import task_owner
from plumb.persistence.source_runtime import RuntimeBusy
from plumb.contracts.scheduling import SchedulingPolicy
from plumb.persistence.conversation_actions import action_for_dispatch, acknowledge_dispatch

REQUESTS = 'dispatch_requests'
ACTIVE = frozenset({'queued', 'running', 'cancelling', 'pausing'})


def task_dispatch_lock(store, task_id):
    return task_owner(store, task_id)


class PersistentScheduler:
    def __init__(self, *, store, ids, dispatch, product_id, scheduling=None):
        self.store, self.ids, self.dispatch = store, ids, dispatch
        self.product_id = product_id
        self._stop = Event()
        self._threads = []
        self.scheduling = scheduling or SchedulingPolicy()
        self._coordinators = {}
        self._owned_tasks = {}
        self._coordinator_lock = Lock()

    def enqueue(self, task_id, mode='adaptive', options=None, *, action_id=None):
        task = self.store.load_task(task_id)
        if task is None or task.record.product_id != self.product_id:
            raise ValueError('Task does not belong to this product.')
        with self.store.transaction() as store:
            if action_id:
                action = action_for_dispatch(store, action_id, task_id)
                if action.get('dispatch_id'):
                    return store._repo.load(REQUESTS, action['dispatch_id'])[0]
            if reason := execution_block_reason(store, task_id):
                raise ValueError(reason)
            active = self._requests(store, task_id, ACTIVE)
            if active:
                if action_id:
                    acknowledge_dispatch(store, action_id, dispatch_id=active[-1][0])
                return active[-1][1]
            identifier = self.ids.mint('dispatch')
            body = {'invocation_id': identifier, 'task_id': task_id, 'product_id': self.product_id,
                    'mode': mode, 'options': options or {}, 'status': 'queued', 'simulation': True}
            store._repo.save(REQUESTS, identifier, body, 0)
            if action_id:
                acknowledge_dispatch(store, action_id, dispatch_id=identifier)
            store.append_decision(self.ids.mint('op'), {
                'by': 'operator', 'task_id': task_id, 'disposition': 'approved',
                'invocation_id': identifier, 'reason': 'Explicit persistent execution request.',
            })
        return body

    def status(self, task_id):
        return {'requests': [body for _id, body, _rev in self._requests(self.store, task_id)]}

    def cancel(self, task_id):
        with self.store.transaction() as store:
            for identifier, body, revision in self._requests(store, task_id, ACTIVE):
                state = 'cancelled' if body['status'] == 'queued' else 'cancelling'
                store._repo.save(REQUESTS, identifier, {**body, 'status': state}, revision)
        return self.status(task_id)

    def pause(self, task_id):
        with self.store.transaction() as store:
            for identifier, body, revision in self._requests(store, task_id, {'queued', 'running', 'pausing'}):
                state = 'paused' if body['status'] == 'queued' else 'pausing'
                store._repo.save(REQUESTS, identifier, {**body, 'status': state}, revision)
        return self.status(task_id)

    def run_once(self):
        queued = sorted(
            self.store._repo.list_collection(REQUESTS, status='queued'),
            key=lambda row: int(row[0].removeprefix('dispatch-')),
        )
        for identifier, request, _revision in queued:
            if request['product_id'] != self.product_id or request['status'] != 'queued':
                continue
            try:
                with task_dispatch_lock(self.store, request['task_id']):
                    result = self._consume(identifier)
            except RuntimeBusy:
                continue
            if result is not None:
                return result
        return None

    def run_invocation(self, identifier):
        request = self.store._repo.load(REQUESTS, identifier)[0]
        if request['product_id'] != self.product_id:
            raise ValueError('Dispatch request belongs to another product.')
        try:
            with task_dispatch_lock(self.store, request['task_id']):
                return self._consume(identifier) or self.store._repo.load(REQUESTS, identifier)[0]
        except RuntimeBusy:
            return self.store._repo.load(REQUESTS, identifier)[0]

    def _consume(self, identifier):
        # Ownership publication and shutdown's snapshot share this lock. A queued thread that
        # loses the cross-process task lock never gives this process permission to pause it.
        with self._coordinator_lock:
            if self._stop.is_set():
                return None
            claimed = self._claim(identifier)
            if claimed is None:
                return None
            self._owned_tasks[identifier] = claimed['task_id']
        try:
            return self._execute(identifier, claimed)
        finally:
            with self._coordinator_lock:
                self._owned_tasks.pop(identifier)

    def _claim(self, identifier):
        with self.store.transaction() as store:
            body, revision = store._repo.load(REQUESTS, identifier)
            if body['status'] != 'queued':
                return None
            if reason := execution_block_reason(store, body['task_id']):
                store._repo.save(REQUESTS, identifier, {**body, 'status': 'blocked', 'error': reason}, revision)
                return None
            # A coordinator may wait while sessions occupy capacity. Session claims, not
            # coordinator threads, own the global/task/provider limits.
            store._repo.save(REQUESTS, identifier, {**body, 'status': 'running'}, revision)
        return body

    def _execute(self, identifier, body):
        try:
            result = self.dispatch(body['task_id'], body['mode'], body['options'])
            state, error = 'completed', None
        except Exception as failure:  # The worker boundary records errors; other tasks can proceed.
            result, state, error = None, 'failed', str(failure)
        with self.store.transaction() as store:
            current, revision = store._repo.load(REQUESTS, identifier)
            task = store.load_task(body['task_id']).record
            if current['status'] == 'cancelling' or task.status == statuses.CANCELLED:
                state = 'cancelled' if task.status == statuses.CANCELLED else 'blocked'
            if task.status in (statuses.BLOCKED, statuses.BUDGET_EXHAUSTED, statuses.CANCELLING):
                state = 'blocked'
            if task.status in (statuses.PAUSING, statuses.PAUSED):
                state = task.status
            work = store.list_work_orders(body['task_id'])
            active = any(row.record.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING)
                         for row in work)
            waiting = task.status == statuses.RUNNING and error is None and active
            if waiting:
                state = 'queued'
            slim_result = result
            if isinstance(result, dict) and (
                len(result) > 12
                or any(isinstance(v, (list, dict)) and len(v) > 16 for v in result.values())
                or any(isinstance(v, str) and len(v) > 2048 for v in result.values())
            ):
                slim_result = {
                    'task_id': body['task_id'],
                    'status': result.get('status'),
                    'converged': result.get('converged'),
                    'summary_only': True,
                }
            updated = {**current, 'status': state, 'result': slim_result, 'error': error, 'waiting': waiting}
            store._repo.save(REQUESTS, identifier, updated, revision)
        return updated

    def reconcile(self, task_id):
        """After confirmed takeover, close old invocations; resumption needs a new enqueue."""
        with task_dispatch_lock(self.store, task_id):
            with self.store.transaction() as store:
                if any(s.record.task_id == task_id for s in store.list_inflight_sessions()):
                    raise RuntimeBusy('Cleanup is still unconfirmed.')
                for identifier, body, revision in self._requests(store, task_id, ACTIVE):
                    store._repo.save(REQUESTS, identifier, {**body, 'status': 'interrupted'}, revision)
        return self.status(task_id)

    def serve(self, stop_event=None, poll_seconds=0.5):
        stop = stop_event or self._stop
        while not stop.is_set():
            self._launch_queued()
            stop.wait(poll_seconds)

    def _launch_queued(self):
        queued = self.store._repo.list_collection(REQUESTS, status='queued')
        for identifier, request, _revision in queued:
            if self._stop.is_set():
                break
            if request['product_id'] != self.product_id or request['status'] != 'queued':
                continue
            with self._coordinator_lock:
                if identifier in self._coordinators:
                    continue
                thread = Thread(target=self._coordinate, args=(identifier, request['task_id']),
                                name=f'plumb-task-{request["task_id"]}', daemon=True)
                self._coordinators[identifier] = thread
                thread.start()

    def _coordinate(self, identifier, task_id):
        try:
            with task_dispatch_lock(self.store, task_id):
                self._consume(identifier)
        except RuntimeBusy:
            pass  # Another process owns this task; the persisted request remains queued.
        finally:
            with self._coordinator_lock:
                self._coordinators.pop(identifier)

    def start(self, workers=None):
        if any(thread.is_alive() for thread in self._threads):
            return
        self._stop.clear()
        # One coordinator per requested task lets a saturated task yield to other tasks.
        # The historical workers argument does not impose a second expert concurrency cap.
        self._threads = [Thread(target=self.serve, name='plumb-scheduler', daemon=True)]
        for thread in self._threads:
            thread.start()

    def shutdown(self, *, wait: bool = True):
        # Do not falsely cancel an active invocation when the poller stops. Its execution retains
        # ownership until it settles, or explicit recovery confirms the process/resource exit.
        self._stop.set()
        if wait:
            for thread in self._threads:
                thread.join()

    def active_task_ids(self):
        with self._coordinator_lock:
            return set(self._owned_tasks.values())

    def join(self):
        with self._coordinator_lock:
            threads = tuple(self._coordinators.values())
        for thread in threads:
            thread.join()

    @staticmethod
    def _requests(store, task_id, states=None):
        rows = [(identifier, body, revision)
                for identifier, body, revision in store._repo.list_collection(REQUESTS, task_id=task_id)
                if body.get('task_id') == task_id and (states is None or body.get('status') in states)]
        return sorted(rows, key=lambda row: int(row[0].removeprefix('dispatch-')))
