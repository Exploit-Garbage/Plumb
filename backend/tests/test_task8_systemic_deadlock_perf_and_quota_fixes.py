"""Comprehensive regression and stress suite for task-8 systemic deadlock, perf, and quota fixes."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import types
from types import SimpleNamespace
import unittest
from unittest import mock

from plumb.adapters import lab_runner
from plumb.adapters.lab_ssh import RUNNER_PROTOCOL
from plumb.cli.research_summary import summary_lines
from plumb.cli.scrollback import ScrollbackTranscript
from plumb.cli.terminal_render import ChatEntry, Transcript
from plumb.contracts.app_server import AppServerPolicy
from plumb.contracts.authorization import Authorization, SIMULATION_ONLY
from plumb.contracts.budget import Budget
from plumb.contracts.executor import (
    CapabilityRequest,
    FeatureSet,
    SessionRequest,
    SessionResult,
    UsageRecord,
)
from plumb.contracts.io_registry import PortType
from plumb.contracts.lab import LabAuthorization
from plumb.contracts.provider_error import (
    ERROR_KIND_QUOTA_EXHAUSTED,
    QUOTA_MIN_PROBE_WINDOW_S,
    is_quota_exhausted,
    parse_quota_reset_timestamp,
    quota_exhausted_failure,
    rate_limit_failure,
)
from plumb.contracts.scheduling import SchedulingPolicy
from plumb.executor.base import ExecutorError
from plumb.executor.events import EventPublisher
from plumb.executor.host_calls import answer_tool
from plumb.executor.native_goal_runtime import (
    NativeGoalRuntime,
    SLICE_BUDGET_FINAL_NOTE,
    STAGNATION_FINAL_NOTE,
)
from plumb.kernel import IdSequencer, KernelLoop, KernelStore, LeaseManager, ManualClock, statuses
from plumb.kernel.agents import AGENTS, prepare_agent
from plumb.kernel.lab_blockers import cleanup_dependency_blockers
from plumb.kernel.port_bus import CAP_HTTP_REACHABLE, PACKET_ACCEPTED, publish_packet
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.retry_receipts import mutation_receipts
from plumb.kernel.runtime_failures import (
    execution_failures,
    record_failure,
    root_failure_reason,
    settle_failed_session,
)
from plumb.kernel.runtime_recovery import DEDUP_AUTO_VERIFY_REASON, recover_startup_failures
from plumb.kernel.scheduling import order_pending
from plumb.kernel.session_requests import build_request, expert_execution_budgets
from plumb.kernel.store import Stored
from plumb.kernel.target_lanes import (
    LANE_EXCLUSIVE_RESET,
    LANE_MUTATING_PROBE,
    LANE_NONE,
    expert_target_lane_mode,
    target_lane_reason,
)
from plumb.kernel.vuln_ledger import STATE_STATIC_CANDIDATE, VulnLedgerReducer
from plumb.metering import MeteringStore
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.provider_cooldown import (
    clear_quota_circuit,
    quota_circuit_status,
    record_quota_exhaustion,
)
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import SessionRuntime, stream_frames
from plumb.persistence.write_gate import RepositoryBusy, gate_diagnostics, writer_turn
from plumb.service.facade import build_service
from plumb.service.lab import LabService, _read_recovery_receipt
from plumb.service.lab_effects import (
    PARALLEL_READ_SIDE_CLASSIFICATIONS,
    PRIVATE_PROCESSING,
    RUNTIME_OBSERVATION,
    SHARED_OR_UNKNOWN,
    SOURCE_READ,
    operation_effect,
)
from plumb.service.lab_resources import LabCallContext
from plumb.service.progress import task_progress
from plumb.service.public_summary import research_summary
from plumb.service.research_members import research_members
from plumb.service.tool_completion import _raw_result_sha256, finish_call
from plumb.service.tool_runtime import HostTools
from plumb.workflow.conductor.convergence import is_converged, is_loop_halted
from plumb.workflow.conductor.loop import ConductorLoop, PlanRoundResult
from plumb.workflow.dag_engine import (
    MAX_AUTO_VERIFY_CLONES_PER_DIGEST,
    _maybe_materialize_constrained_report,
    maybe_auto_dispatch_dynamic_prober,
    register_dag_research,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
LAB_RUNNER_SCRIPT = REPO_ROOT / 'backend' / 'src' / 'plumb' / 'adapters' / 'lab_runner.py'
PACKAGE_STATIC_SCRIPT = (
    REPO_ROOT
    / 'backend'
    / 'src'
    / 'plumb'
    / 'modules'
    / 'knowledge'
    / 'content'
    / 'common'
    / 'scripts'
    / 'package_static_audit.py'
)


def _load_reader_document_class():
    """Import real ReaderDocument, providing a minimal prompt_toolkit shim only if absent."""
    try:
        from plumb.cli.expert_document import ReaderDocument

        return ReaderDocument
    except ModuleNotFoundError as exc:
        if exc.name != 'prompt_toolkit':
            raise
    pt = types.ModuleType('prompt_toolkit')
    pt_ft = types.ModuleType('prompt_toolkit.formatted_text')
    pt_utils = types.ModuleType('prompt_toolkit.formatted_text.utils')

    class _ANSI(str):
        pass

    def _to_formatted_text(val):
        return [('', str(val))]

    def _split_lines(frags):
        text = ''.join(part for _style, part in frags)
        return [[('', line)] for line in text.splitlines()] or [[]]

    pt_ft.ANSI = _ANSI
    pt_ft.to_formatted_text = _to_formatted_text
    pt_utils.split_lines = _split_lines
    pt.formatted_text = pt_ft
    pt_ft.utils = pt_utils

    with mock.patch.dict(sys.modules, {
        'prompt_toolkit': pt,
        'prompt_toolkit.formatted_text': pt_ft,
        'prompt_toolkit.formatted_text.utils': pt_utils,
    }):
        sys.modules.pop('plumb.cli.expert_document', None)
        from plumb.cli.expert_document import ReaderDocument

        return ReaderDocument


def _fake_mount(product_id='prod'):
    return {
        'product_id': product_id,
        'experts': [
            {'expert_id': 'conductor', 'role': 'lead', 'must_read': []},
            {'expert_id': 'dynamic_prober', 'role': 'expert', 'must_read': []},
            {'expert_id': 'vuln_code_exec', 'role': 'expert', 'must_read': []},
            {'expert_id': 'poc_author', 'role': 'expert', 'must_read': []},
        ],
    }


@dataclass(frozen=True)
class _FakeNode:
    node_id: str = 'ecs-1'
    host: str = '10.0.0.1'
    port: int = 22
    user: str = 'tester'
    python: str = 'python3'
    remote_root: str = '/opt/plumb-lab'
    product_dir: str = '/opt/target'
    dedicated: bool = True
    authorized: bool = True
    allow_setup: bool = True
    auth: object = field(default_factory=lambda: SimpleNamespace(password='secret-pw', identity_file=None))
    proxy: object = None

    def public(self) -> dict:
        return {
            'node_id': self.node_id,
            'host': self.host,
            'port': self.port,
            'user': self.user,
            'python': self.python,
            'remote_root': self.remote_root,
            'product_dir': self.product_dir,
            'dedicated': self.dedicated,
            'authorized': self.authorized,
            'allow_setup': self.allow_setup,
        }


def _fake_node(node_id='ecs-1', host='10.0.0.1', port=22):
    return _FakeNode(node_id=node_id, host=host, port=port)


def _seed_task(store: KernelStore, task_id='task-1', product_id='prod-1',
               status=statuses.RUNNING, *, mode=SIMULATION_ONLY,
               read_roots=('/tmp/read',)):
    task = Task(
        task_id=task_id,
        product_id=product_id,
        goal='Audit target product for unauth RCE',
        scope='authorized',
        mode=mode,
        status=status,
        budget=Budget.unbounded(),
        read_roots=read_roots,
    )
    store.create_task(task)
    store.save_budget(task_id, {
        'rounds_used': 0, 'tokens_used': 0, 'wall_clock_used_s': 0.0, 'cost_used_usd': 0.0,
    }, 0)
    return task


class _FakeExecutor:
    runtime_protocol = 'codex-handshake/v1'
    supports_host_tools = True

    def run(self, request):
        return SessionResult(request.task_id, {'ok': True}, UsageRecord(10, 0, 5, 0.0, True))


class _FakeNativeGoalTransport:
    """Minimal real-protocol fake transport driving NativeGoalRuntime without a real codex binary."""

    def __init__(self, *, forced_shutdown=False, raw=''):
        self.process = mock.Mock(returncode=0, pid=9999)
        self.process.poll.return_value = 0
        self.forced_shutdown = forced_shutdown
        self.raw = raw
        self.diagnostics = {
            'transport': 'app-server',
            'process_started': True,
            'exit_code': 0,
            'before_cleanup_exit_code': 0,
            'forced_shutdown': forced_shutdown,
            'cleanup_signals': ['SIGTERM'] if forced_shutdown else [],
            'io': {
                'stdout': {'bytes': len(raw.encode('utf-8')), 'eof': True, 'first_receive_s': 0.0},
                'stderr': {'bytes': 0, 'eof': True, 'first_receive_s': None},
            },
            'reader_errors': {},
            'stderr': '',
        }
        self._next_id = 0
        self._watched_responses = {}
        self.incoming = queue.Queue()
        self.written = []
        self.sent_calls = []
        self.published = []
        self.closed = 0
        self.turn_counter = 0

    def start(self):
        return None

    def publish(self, frame):
        self.published.append(frame)

    def write(self, body):
        self.written.append(body)

    def send(self, method, params, *, watch_response=False):
        self._next_id += 1
        req_id = self._next_id
        self.sent_calls.append((method, params, watch_response))
        self._watched_responses[req_id] = 0.001
        if method == 'turn/start':
            self.turn_counter += 1
            result = {'turn': {'id': f'turn-final-{self.turn_counter}'}}
        elif method in ('thread/goal/set', 'thread/goal/get', 'thread/goal/pause'):
            result = {
                'goal': {
                    'status': 'paused',
                    'objective': 'Verify unauth RCE',
                    'createdAt': '2026-12-08T00:00:00Z',
                    'tokenBudget': None,
                }
            }
        else:
            result = {}
        self.incoming.put({'id': req_id, 'result': result})
        return req_id

    def response_deadline(self, identifier, deadline):
        received_at = self._watched_responses.get(identifier)
        expired = time.monotonic() >= deadline and (received_at is None or received_at > deadline)
        return received_at, expired

    def forget_response(self, identifier):
        self._watched_responses.pop(identifier, None)

    def receive(self, timeout=0.01):
        try:
            return self.incoming.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self):
        self.closed += 1


# =============================================================================
# Group 1 — SQLite Pooling, Composite/Partial Indexes, write_gate FIFO,
#           task_version, & tool_completion Compact raw_result
# =============================================================================
class TestGroup1SQLitePoolingIndexesWriteGateAndCompactRawResult(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db_path = self.root / 'store.db'
        self.repo = Repository(self.db_path)
        self.addCleanup(self.repo.close)
        self.store = KernelStore(self.repo)

    def test_explain_query_plan_uses_composite_partial_and_work_order_indexes(self):
        # Seed realistic rows so SQLite's query planner exercises every target index.
        with self.repo.transaction() as tx:
            for idx in range(60):
                tid = f'task-{idx % 3}'
                wo_id = f'wo-{idx}'
                tx.save('work_orders', wo_id, {'task_id': tid, 'status': 'pending'}, 0)
                tx.save('deliveries', f'del-{idx}', {'work_order_id': wo_id, 'status': 'accepted'}, 0)
                tx.save(
                    'lab_operations',
                    f'lab-{idx}',
                    {'task_id': tid, 'cleanup_confirmed': idx % 10 != 0},
                    0,
                )
                tx.save(
                    'events',
                    f'evt-{idx}',
                    {'task_id': tid, 'kind': 'zero_day_exported' if idx % 15 == 1 else 'host_tool'},
                    0,
                )
                tx.save(
                    'host_tool_calls',
                    f'call-{idx}',
                    {'task_id': tid, 'work_order_id': wo_id, 'name': 'plumb_lab_run'},
                    0,
                )

        def explain(sql: str, params: tuple = ()) -> str:
            with self.repo._connect(read_only=True) as db:
                rows = db.execute('EXPLAIN QUERY PLAN ' + sql, params).fetchall()
            return ' | '.join(str(r[-1]) for r in rows)

        plan_lab = explain(
            "SELECT id, body, revision FROM records "
            "WHERE collection='lab_operations' AND json_extract(body, '$.cleanup_confirmed')=0 ORDER BY id"
        )
        self.assertIn('records_lab_uncleaned', plan_lab)

        plan_kind = explain(
            "SELECT id, body, revision FROM records "
            "WHERE collection=? AND json_extract(body, '$.task_id')=? "
            "AND json_extract(body, '$.kind') IN (?) ORDER BY id",
            ('events', 'task-1', 'zero_day_exported'),
        )
        self.assertIn('records_coll_task_kind', plan_kind)

        plan_wo = explain(
            "SELECT id, body, revision FROM records "
            "WHERE collection=? AND json_extract(body, '$.task_id')=? "
            "AND json_extract(body, '$.work_order_id')=? ORDER BY id",
            ('host_tool_calls', 'task-1', 'wo-1'),
        )
        self.assertIn('records_coll_task_wo', plan_wo)

        plan_deliv = explain(
            "SELECT id, body, revision FROM records INDEXED BY records_work_order_id "
            "WHERE collection=? AND json_extract(body, '$.work_order_id') IN "
            "(SELECT id FROM records WHERE collection='work_orders' "
            "AND json_extract(body, '$.task_id')=?) ORDER BY id",
            ('deliveries', 'task-1'),
        )
        self.assertIn('records_work_order_id', plan_deliv)

        # Verify actual list_collection queries hit the same indexable SQL and reuse pooled connection.
        seen_conns = []
        statements = []
        orig_connect = self.repo._connect

        @contextmanager
        def traced_connect(*args, **kwargs):
            with orig_connect(*args, **kwargs) as db:
                seen_conns.append(id(db))
                db.set_trace_callback(statements.append)
                try:
                    yield db
                finally:
                    db.set_trace_callback(None)

        with mock.patch.object(self.repo, '_connect', traced_connect):
            uncleaned = self.repo.list_collection('lab_operations', cleanup_confirmed=False)
            zd_events = self.repo.list_collection('events', task_id='task-1', kinds=('zero_day_exported',))
            wo_calls = self.repo.list_collection('host_tool_calls', task_id='task-1', work_order_id='wo-1')
            delivs = self.repo.list_collection('deliveries', work_order_task_id='task-1')

        self.assertEqual(len(uncleaned), 6)
        self.assertTrue(all(row['cleanup_confirmed'] is False for _, row, _ in uncleaned))
        self.assertEqual(len(zd_events), 4)
        self.assertEqual([row[0] for row in wo_calls], ['call-1'])
        self.assertEqual(len(delivs), 20)
        # Same thread reused the single pooled read-only connection across all 4 queries!
        self.assertEqual(len(set(seen_conns)), 1)
        self.assertTrue(any("collection='lab_operations' AND json_extract(body, '$.cleanup_confirmed')=0" in s
                            for s in statements))
        self.assertTrue(any('INDEXED BY records_work_order_id' in s for s in statements))

    def test_task_version_monotonic_on_inproc_and_cross_connection_writes(self):
        # Prime the pooled read-only connection's initial PRAGMA data_version.
        v0 = self.repo.task_version('task-alpha')
        v_beta0 = self.repo.task_version('task-beta')

        # 1. In-process save advances task-alpha's version monotonically (and exceeds untouched task-beta).
        self.repo.save('work_orders', 'wo-a1', {'task_id': 'task-alpha', 'status': 'pending'}, 0)
        v1 = self.repo.task_version('task-alpha')
        v_beta1 = self.repo.task_version('task-beta')
        self.assertGreater(v1, v0)
        self.assertGreater(v1 - v0, v_beta1 - v_beta0)
        # No-write repeat call stays stable (idempotent).
        self.assertEqual(self.repo.task_version('task-alpha'), v1)

        # 2. Cross-connection direct SQLite write advances task_version via PRAGMA data_version.
        ext_conn = sqlite3.connect(self.db_path)
        try:
            ext_conn.execute(
                'INSERT INTO records (collection, id, revision, body) VALUES (?, ?, ?, ?)',
                ('events', 'evt-ext-1', 1, json.dumps({'task_id': 'task-alpha', 'kind': 'ping'})),
            )
            ext_conn.commit()
        finally:
            ext_conn.close()

        v2 = self.repo.task_version('task-alpha')
        self.assertGreater(v2, v1)

        # 3. Subsequent cross-connection write keeps advancing monotonically.
        ext_conn2 = sqlite3.connect(self.db_path)
        try:
            ext_conn2.execute(
                'INSERT INTO records (collection, id, revision, body) VALUES (?, ?, ?, ?)',
                ('events', 'evt-ext-2', 1, json.dumps({'task_id': 'task-alpha', 'kind': 'pong'})),
            )
            ext_conn2.commit()
        finally:
            ext_conn2.close()

        v3 = self.repo.task_version('task-alpha')
        self.assertGreater(v3, v2)

    def test_write_gate_fifo_cancels_and_timeouts_without_hol_blocking_plus_concurrent_stress(self):
        gate_path = self.root / 'fifo_gate.db'
        holder_acquired = threading.Event()
        release_holder = threading.Event()
        cancel_t2 = threading.Event()
        t3_acquired = threading.Event()
        results = {}

        def holder():
            with writer_turn(gate_path, time.monotonic() + 5.0, None):
                holder_acquired.set()
                release_holder.wait(timeout=5.0)

        def waiter_timeout():
            try:
                with writer_turn(gate_path, time.monotonic() + 0.06, None):
                    results['t1'] = 'unexpected_acquired'
            except RepositoryBusy:
                results['t1'] = 'busy'

        def waiter_cancel():
            try:
                with writer_turn(gate_path, time.monotonic() + 5.0, cancel_t2.is_set):
                    results['t2'] = 'unexpected_acquired'
            except InterruptedError:
                results['t2'] = 'cancelled'

        def waiter_tail():
            with writer_turn(gate_path, time.monotonic() + 5.0, None):
                results['t3'] = 'acquired'
                t3_acquired.set()

        th0 = threading.Thread(target=holder)
        th0.start()
        self.assertTrue(holder_acquired.wait(timeout=2.0))

        th1 = threading.Thread(target=waiter_timeout)
        th1.start()
        # Wait until t1 is queued, then enqueue t2, then t3.
        deadline_q = time.monotonic() + 2.0
        while gate_diagnostics(gate_path)['queue_depth'] < 1 and time.monotonic() < deadline_q:
            time.sleep(0.005)
        th2 = threading.Thread(target=waiter_cancel)
        th2.start()
        while gate_diagnostics(gate_path)['queue_depth'] < 2 and time.monotonic() < deadline_q:
            time.sleep(0.005)
        th3 = threading.Thread(target=waiter_tail)
        th3.start()
        while gate_diagnostics(gate_path)['queue_depth'] < 3 and time.monotonic() < deadline_q:
            time.sleep(0.005)

        # Cancel t2 while holder still owns gate; wait for both t1 (timeout) and t2 (cancel) to exit.
        cancel_t2.set()
        th1.join(timeout=2.0)
        th2.join(timeout=2.0)
        self.assertEqual(results.get('t1'), 'busy')
        self.assertEqual(results.get('t2'), 'cancelled')
        # Dead head waiters must be removed immediately so queue_depth reflects ONLY t3.
        self.assertEqual(gate_diagnostics(gate_path)['queue_depth'], 1)

        # Release holder -> t3 acquires immediately with zero head-of-line blocking!
        t0 = time.monotonic()
        release_holder.set()
        self.assertTrue(t3_acquired.wait(timeout=1.0))
        self.assertLess(time.monotonic() - t0, 0.5)
        th0.join(timeout=2.0)
        th3.join(timeout=2.0)
        self.assertEqual(results.get('t3'), 'acquired')
        self.assertEqual(gate_diagnostics(gate_path)['queue_depth'], 0)

        # Verify strict FIFO acquisition order across queued non-cancelled waiters.
        fifo_order = []
        fifo_holder_ready = threading.Event()
        fifo_release = threading.Event()

        def fifo_holder():
            with writer_turn(gate_path, time.monotonic() + 5.0, None):
                fifo_holder_ready.set()
                fifo_release.wait(timeout=5.0)

        def fifo_waiter(label):
            with writer_turn(gate_path, time.monotonic() + 5.0, None):
                fifo_order.append(label)

        fh = threading.Thread(target=fifo_holder)
        fh.start()
        self.assertTrue(fifo_holder_ready.wait(timeout=2.0))
        fthreads = []
        for idx, label in enumerate(('first', 'second', 'third'), 1):
            t = threading.Thread(target=fifo_waiter, args=(label,))
            t.start()
            fthreads.append(t)
            wait_dl = time.monotonic() + 2.0
            while gate_diagnostics(gate_path)['queue_depth'] < idx and time.monotonic() < wait_dl:
                time.sleep(0.002)
        fifo_release.set()
        fh.join(timeout=2.0)
        for t in fthreads:
            t.join(timeout=2.0)
        self.assertEqual(fifo_order, ['first', 'second', 'third'])

        # Multi-threaded concurrent write stress across two Repository instances sharing one DB.
        repo2 = Repository(self.db_path)
        self.addCleanup(repo2.close)
        errors = []
        n_threads, per_thread = 12, 20

        def worker(wid: int):
            target_repo = self.repo if wid % 2 == 0 else repo2
            try:
                for i in range(per_thread):
                    target_repo.save('stress', f'rec-{wid}-{i}', {'task_id': 'task-s', 'w': wid, 'i': i}, 0)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        workers = [threading.Thread(target=worker, args=(w,)) for w in range(n_threads)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=10.0)
            self.assertFalse(w.is_alive(), 'Concurrent writer thread deadlocked')
        self.assertEqual(errors, [])
        self.assertEqual(len(self.repo.list_ids('stress')), n_threads * per_thread)
        self.assertEqual(gate_diagnostics(self.db_path)['queue_depth'], 0)

    def test_tool_completion_compact_raw_result_sha256_and_idempotency(self):
        owner = LabCallContext('task-1', 'wo-1', 'agent-1', 'sess-1').ownership()
        args = {'command': 'cat /opt/target/big.log'}
        effect = operation_effect('plumb_lab_run', args)
        running_row = {
            **owner,
            'call_id': 'call-big-1',
            'execution_id': 'exec-token-1',
            'name': 'plumb_lab_run',
            'arguments': args,
            'status': 'running',
            'environment_generation': 1,
            'operation_effect': effect.as_dict(),
        }
        self.repo.save('host_tool_calls', 'sess-1/call-big-1', running_row, 0)

        big_stdout = 'A' * 4096
        big_content = 'B' * 2048
        big_nested_text = 'C' * 3000
        raw_payload = {
            'status': 'succeeded',
            'operation_id': 'lab-99',
            'remote_call_started': True,
            'cleanup_confirmed': True,
            'exit_code': 0,
            'stdout': big_stdout,
            'content': big_content,
            'document': {'path': '/opt/target/big.log', 'text': big_nested_text},
        }
        expected_sha = _raw_result_sha256(raw_payload)

        host = object.__new__(HostTools)
        host.store = self.store
        host.ids = IdSequencer()
        host._owner = lambda _req: LabCallContext('task-1', 'wo-1', 'agent-1', 'sess-1')
        host._work = lambda _req: SimpleNamespace(expert_id='vuln_code_exec', work_order_id='wo-1')
        host.environment = SimpleNamespace(observe_result=lambda *_a, **_k: None)
        host._complete_output = lambda *_a, **_k: None
        host._raise_node_dependency = lambda _res: None
        record_calls = []

        def fake_record(task_id, name, arguments, res, **_kwargs):
            record_calls.append(name)
            obs_id = _kwargs['observation_id']
            observed = {**res, 'host_observation_id': obs_id}
            event = {'task_id': task_id, 'kind': 'host_tool', 'call_id': _kwargs['call_id'], 'evidence_id': obs_id}
            return obs_id, observed, event

        host._record = fake_record
        req = SimpleNamespace(task_id='task-1', session_dir='/sessions/sess-1', publish_runtime=None)

        settled = finish_call(
            host, req, 'plumb_lab_run', args, 'call-big-1', 'sess-1/call-big-1',
            1, raw_payload, True, effect, execution_id='exec-token-1',
        )
        self.assertEqual(settled['status'], 'succeeded')
        self.assertEqual(settled['stdout'], big_stdout)

        stored_row, _rev = self.repo.load('host_tool_calls', 'sess-1/call-big-1')
        self.assertEqual(stored_row['raw_result_sha256'], expected_sha)
        compact = stored_row['raw_result']
        # Large duplicate fields > 1024B are replaced by compact omission markers.
        self.assertEqual(compact['stdout'], {'_omitted_identical_to_result': True, 'bytes': 4096})
        self.assertEqual(compact['content'], {'_omitted_identical_to_result': True, 'bytes': 2048})
        self.assertEqual(
            compact['document']['text'],
            {'_omitted_identical_to_result': True, 'bytes': 3000},
        )
        self.assertEqual(compact['document']['path'], '/opt/target/big.log')
        # Control metadata is preserved verbatim in raw_result.
        self.assertEqual(compact['operation_id'], 'lab-99')
        self.assertIs(compact['remote_call_started'], True)
        self.assertEqual(compact['status'], 'succeeded')

        # Idempotent replay with identical full raw_payload succeeds cleanly using raw_result_sha256.
        replayed = finish_call(
            host, req, 'plumb_lab_run', args, 'call-big-1', 'sess-1/call-big-1',
            1, raw_payload, True, effect, execution_id='exec-token-1',
        )
        self.assertEqual(replayed['stdout'], big_stdout)
        self.assertEqual(len(record_calls), 1)

        # Replay with modified stdout (even though raw_result['stdout'] was compacted) MUST fail via sha256!
        tampered = {**raw_payload, 'stdout': 'A' * 4095 + 'X'}
        with self.assertRaises(ExecutorError) as ctx:
            finish_call(
                host, req, 'plumb_lab_run', args, 'call-big-1', 'sess-1/call-big-1',
                1, tampered, True, effect, execution_id='exec-token-1',
            )
        self.assertEqual(ctx.exception.diagnostics['error_kind'], 'call_completion_conflict')

    def test_mutation_receipts_queries_host_tool_calls_scoped_by_work_order_id(self):
        self.repo.save('host_tool_calls', 'c-mut-1', {
            'task_id': 'task-1', 'work_order_id': 'wo-1', 'session_id': 'sess-1',
            'call_id': 'c1', 'name': 'plumb_lab_run', 'status': 'finished',
            'operation_effect': {'version': 1, 'classification': SHARED_OR_UNKNOWN},
            'result': {'cleanup_confirmed': True},
        }, 0)
        self.repo.save('host_tool_calls', 'c-read-1', {
            'task_id': 'task-1', 'work_order_id': 'wo-1', 'session_id': 'sess-1',
            'call_id': 'c2', 'name': 'plumb_lab_run', 'status': 'finished',
            'operation_effect': {'version': 1, 'classification': SOURCE_READ},
            'result': {'cleanup_confirmed': True},
        }, 0)
        self.repo.save('host_tool_calls', 'c-other-wo', {
            'task_id': 'task-1', 'work_order_id': 'wo-2', 'session_id': 'sess-1',
            'call_id': 'c3', 'name': 'plumb_lab_run', 'status': 'finished',
            'operation_effect': {'version': 1, 'classification': SHARED_OR_UNKNOWN},
            'result': {'cleanup_confirmed': True},
        }, 0)

        calls = []
        orig_list = self.repo.list_collection

        def spy_list(collection, **kwargs):
            calls.append((collection, kwargs))
            return orig_list(collection, **kwargs)

        with mock.patch.object(self.repo, 'list_collection', side_effect=spy_list):
            receipts = mutation_receipts(self.store, 'task-1', 'wo-1', {'sess-1'})

        self.assertEqual([r['call_id'] for r in receipts], ['c1'])
        self.assertEqual(calls, [('host_tool_calls', {'task_id': 'task-1', 'work_order_id': 'wo-1'})])


# =============================================================================
# Group 2 — Crash-Safe Atomic LabService, Site A/B/C Recovery, & lab_runner.py
# =============================================================================
class TestGroup2LabServiceAtomicityRecoveryAndRunner(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = Repository(self.root / 'store.db')
        self.addCleanup(self.repo.close)
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()
        _seed_task(self.store, 'task-1')
        self.node = _fake_node()

    def test_perform_owned_stamps_protocol_writes_outside_tx_and_retries_busy_without_collision(self):
        class _V2Transport:
            runner_protocol = RUNNER_PROTOCOL

            def __init__(self, _node):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def run(self, command, cwd, **_kwargs):
                return {
                    'status': 'succeeded',
                    'exit_code': 0,
                    'stdout': 'ok\n',
                    'stderr': '',
                    'cleanup_confirmed': True,
                }

        lab = LabService(
            store=self.store,
            evidence=self.evidence,
            ids=self.ids,
            node_resolver=lambda _: self.node,
            transport_factory=_V2Transport,
        )
        lab.authorize('task-1', 'ecs-1', allow_setup=True)

        evidence_active_tx = []
        orig_put = self.evidence.put

        def spy_put(task_id, evidence_id, content, **kwargs):
            evidence_active_tx.append((evidence_id, self.repo._active_transaction()))
            return orig_put(task_id, evidence_id, content, **kwargs)

        # Fail the FIRST transaction attempt on both commit_intent (start) and commit_settle (_settle).
        tx_calls = {'count': 0}
        orig_tx = self.store.transaction

        @contextmanager
        def flaky_tx(*args, **kwargs):
            tx_calls['count'] += 1
            # Call 1 = commit_intent first try -> RepositoryBusy; Call 2 = commit_intent retry succeeds.
            # Call 3 = commit_settle first try -> RepositoryBusy; Call 4 = commit_settle retry succeeds.
            if tx_calls['count'] in (1, 3):
                raise RepositoryBusy('simulated transient sqlite busy')
            with orig_tx(*args, **kwargs) as tx:
                yield tx

        # Monotonically advancing clock proves finished_at is frozen before retries (no EvidenceStore collision!).
        tick = {'t': 1700000000.0}

        def advancing_time():
            tick['t'] += 1.25
            return tick['t']

        with mock.patch('plumb.service.lab._REPO_WRITE_BACKOFF_SECONDS', (0.0, 0.0, 0.0)), \
                mock.patch('plumb.service.lab.time.time', side_effect=advancing_time), \
                mock.patch.object(self.evidence, 'put', side_effect=spy_put), \
                mock.patch.object(self.store, 'transaction', side_effect=flaky_tx):
            result = lab.run('task-1', 'echo hello', cwd='/tmp')

        self.assertEqual(result['status'], 'succeeded')
        self.assertTrue(result['cleanup_confirmed'])
        self.assertEqual(tx_calls['count'], 4)

        op_id = result['operation_id']
        # Intent and receipt evidence were both written OUTSIDE any DB transaction.
        intent_ev = [tx for eid, tx in evidence_active_tx if eid == f'{op_id}-intent']
        receipt_ev = [tx for eid, tx in evidence_active_tx if eid == f'{op_id}-receipt']
        self.assertEqual(intent_ev, [None])
        self.assertEqual(receipt_ev, [None])

        # runner_protocol was stamped upfront in the initial intent row itself!
        intent_body = json.loads(self.evidence.read_bytes('task-1', f'{op_id}-intent'))
        self.assertEqual(intent_body.get('runner_protocol'), RUNNER_PROTOCOL)

        row, _rev = self.repo.load('lab_operations', op_id)
        self.assertEqual(row['runner_protocol'], RUNNER_PROTOCOL)
        self.assertEqual(row['status'], 'succeeded')
        self.assertTrue(row['cleanup_confirmed'])

        # Exactly one lab_started and one lab_finished event despite retries.
        lab_events = self.store.list_events('task-1', kinds=('lab_started', 'lab_finished'))
        self.assertEqual([e['kind'] for e in lab_events], ['lab_started', 'lab_finished'])

    def test_read_recovery_receipt_fallback_on_legacy_stranded_rows(self):
        # Case A: Pre-fix stranded row missing runner_protocol (Site A / lab-4407), read_receipt -> None.
        calls = []

        class _FallbackTransport:
            def __init__(self, _node):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read_receipt(self, path):
                calls.append(('read_receipt', path))
                if path.endswith('lab-4407.json'):
                    return None
                if path.endswith('lab-4408.json'):
                    # Non-finished v2 receipt left after runner crash.
                    return {
                        'event': 'started',
                        'pid': 77777,
                        'runner_protocol': RUNNER_PROTOCOL,
                        'operation_id': 'lab-4408',
                        'cleanup_confirmed': False,
                    }
                return None

            def reconcile_receipt(self, path):
                calls.append(('reconcile_receipt', path))
                op_id = Path(path).stem
                return {
                    'event': 'finished',
                    'runner_protocol': RUNNER_PROTOCOL,
                    'operation_id': op_id,
                    'exit_code': None,
                    'cleanup_confirmed': True,
                    'reconciled_after_runner_crash': True,
                    'error': 'Original runner crashed; explicit recovery confirmed process-group cleanup.',
                }

        # Direct unit check of _read_recovery_receipt for both legacy cases.
        transport = _FallbackTransport(self.node)
        r1 = _read_recovery_receipt(transport, '/tmp/lab-4407.json', {'operation_id': 'lab-4407'})
        self.assertEqual(r1['event'], 'finished')
        self.assertTrue(r1['cleanup_confirmed'])
        self.assertTrue(r1['reconciled_after_runner_crash'])

        r2 = _read_recovery_receipt(transport, '/tmp/lab-4408.json', {'operation_id': 'lab-4408'})
        self.assertEqual(r2['event'], 'finished')
        self.assertTrue(r2['cleanup_confirmed'])

        # Full LabService.recover() over stranded legacy row without runner_protocol!
        lab = LabService(
            store=self.store,
            evidence=self.evidence,
            ids=self.ids,
            node_resolver=lambda _: self.node,
            transport_factory=_FallbackTransport,
        )
        lab.authorize('task-1', 'ecs-1', allow_setup=True)
        self.repo.save('lab_operations', 'lab-4407', {
            'operation_id': 'lab-4407',
            'task_id': 'task-1',
            'work_order_id': 'wo-1',
            'session_id': 'sess-1',
            'node_id': 'ecs-1',
            'resource': ['10.0.0.1', 22],
            'operation': 'run',
            'request': {'command': 'curl http://target/'},
            'status': 'running',
            'cleanup_confirmed': False,
            'receipt_path': '/tmp/plumb-lab-legacy/lab-4407.json',
            'intent_evidence_id': 'lab-4407-intent',
            'created_at': 100.0,
        }, 0)

        recovered = lab.recover('task-1')
        self.assertTrue(recovered['cleanup_confirmed'])
        self.assertEqual(len(recovered['operations']), 1)
        row, _rev = self.repo.load('lab_operations', 'lab-4407')
        self.assertEqual(row['status'], 'recovered')
        self.assertTrue(row['cleanup_confirmed'])
        self.assertEqual(lab.pending('task-1'), [])

    def test_lab_runner_real_op_tmp_cleanup_paths_and_reconcile_locked(self):
        # Helper: keep stdin open while lab_runner executes (closing stdin signals SSH EOF cancellation).
        def _run_protocol_runner(envelope, request):
            proc = subprocess.Popen(
                [sys.executable, '-u', str(LAB_RUNNER_SCRIPT), json.dumps(envelope)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.addCleanup(lambda: proc.kill() if proc.poll() is None else None)
            try:
                proc.stdin.write(json.dumps(request) + '\n')
                proc.stdin.flush()
                frames = []
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    frame = json.loads(line)
                    frames.append(frame)
                    if frame.get('event') in ('finished', 'failed'):
                        break
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
                proc.wait(timeout=10)
            return proc.returncode, frames

        # --- (A) PLUMB_OP_TMP is exported to command and auto-deleted on exit ---
        ws_a = self.root / 'runner-ws-a'
        receipt_a = self.root / 'receipts' / 'lab-optmp.json'
        envelope_a = {
            'runner_protocol': RUNNER_PROTOCOL,
            'operation_id': 'lab-optmp',
            'receipt_path': str(receipt_a),
            'runtime': {'workspace': str(ws_a), 'session_id': 'sess-a', 'operation_id': 'lab-optmp'},
        }
        req_a = {
            'command': 'echo "OPTMP=$PLUMB_OP_TMP" && touch "$PLUMB_OP_TMP/scratch.bin" && test -f "$PLUMB_OP_TMP/scratch.bin"',
            'cwd': str(self.root),
            'execution_timeout_s': 10.0,
        }
        rc_a, frames_a = _run_protocol_runner(envelope_a, req_a)
        self.assertEqual(rc_a, 0)
        import base64
        stdout_chunks = [
            base64.b64decode(frame['data']).decode('utf-8')
            for frame in frames_a
            if frame.get('event') == 'stdout'
        ]
        joined_stdout = ''.join(stdout_chunks)
        self.assertIn('OPTMP=', joined_stdout)
        op_tmp_path = joined_stdout.split('OPTMP=', 1)[1].splitlines()[0].strip()
        self.assertTrue(op_tmp_path)
        self.assertTrue(op_tmp_path.startswith(str(ws_a / 'tmp')))
        # Auto-deleted on exit!
        self.assertFalse(Path(op_tmp_path).exists())
        final_a = json.loads(receipt_a.read_text(encoding='utf-8'))
        self.assertEqual(final_a['event'], 'finished')
        self.assertEqual(final_a['exit_code'], 0)
        self.assertTrue(final_a['cleanup_confirmed'])

        # --- (B1) cleanup_paths removes declared temp files even on timeout, refuses dir and / ---
        cfg_file = self.root / '11111111-2222-3333-4444-555555555555.config'
        cfg_file.write_text('temp-config', encoding='utf-8')
        keep_dir = self.root / 'do_not_delete_dir'
        keep_dir.mkdir()
        receipt_b = self.root / 'receipts' / 'lab-timeout.json'
        envelope_b = {
            'runner_protocol': RUNNER_PROTOCOL,
            'operation_id': 'lab-timeout',
            'receipt_path': str(receipt_b),
        }
        req_b = {
            'command': f'exec {sys.executable} -c "import time; time.sleep(30)"',
            'cwd': str(self.root),
            'execution_timeout_s': 0.15,
            'cleanup_paths': [str(cfg_file), str(keep_dir), '/'],
        }
        rc_b, _frames_b = _run_protocol_runner(envelope_b, req_b)
        self.assertEqual(rc_b, 0)
        final_b = json.loads(receipt_b.read_text(encoding='utf-8'))
        self.assertEqual(final_b['event'], 'finished')
        self.assertTrue(final_b['timed_out'])
        self.assertEqual(final_b['error_code'], 'command_timeout')
        self.assertTrue(final_b['cleanup_confirmed'])
        self.assertFalse(cfg_file.exists())
        self.assertIn(str(cfg_file), final_b['cleanup_paths_removed'])
        self.assertTrue(keep_dir.is_dir())
        refused_paths = {item['path'] for item in final_b['cleanup_paths_errors']}
        self.assertEqual(refused_paths, {str(keep_dir), '/'})

        # --- (B2) cleanup_paths removes declared temp files on explicit cancellation ---
        cfg_cancel = self.root / 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.config'
        cfg_cancel.write_text('cancel-config', encoding='utf-8')
        receipt_c = self.root / 'receipts' / 'lab-cancel.json'
        envelope_c = {
            'runner_protocol': RUNNER_PROTOCOL,
            'operation_id': 'lab-cancel',
            'receipt_path': str(receipt_c),
        }
        req_c = {
            'command': f'exec {sys.executable} -c "import time; time.sleep(30)"',
            'cwd': str(self.root),
            'execution_timeout_s': 30.0,
            'cleanup_paths': [str(cfg_cancel)],
        }
        proc_c = subprocess.Popen(
            [sys.executable, '-u', str(LAB_RUNNER_SCRIPT), json.dumps(envelope_c)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(lambda: proc_c.kill() if proc_c.poll() is None else None)
        started_seen = False
        try:
            proc_c.stdin.write(json.dumps(req_c) + '\n')
            proc_c.stdin.flush()
            # Wait until 'started' event arrives, then send cancel frame.
            while True:
                line = proc_c.stdout.readline()
                if not line:
                    break
                ev = json.loads(line)
                if ev.get('event') == 'started':
                    started_seen = True
                    proc_c.stdin.write('{"cancel":true}\n')
                    proc_c.stdin.flush()
                elif ev.get('event') == 'finished':
                    break
        finally:
            for stream in (proc_c.stdin, proc_c.stdout, proc_c.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            proc_c.wait(timeout=10)
        self.assertTrue(started_seen)
        final_c = json.loads(receipt_c.read_text(encoding='utf-8'))
        self.assertTrue(final_c['cancelled'])
        self.assertTrue(final_c['cleanup_confirmed'])
        self.assertFalse(cfg_cancel.exists())

        # --- (C) reconcile_locked kills live orphaned PID & reaps dead PID -> final receipt ---
        orphan = subprocess.Popen(
            [sys.executable, '-c', 'import time; time.sleep(60)'],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def _cleanup_orphan():
            if orphan.poll() is None:
                try:
                    os.killpg(orphan.pid, 9)
                except OSError:
                    pass
                orphan.wait(timeout=2)

        self.addCleanup(_cleanup_orphan)
        self.assertTrue(lab_runner.group_exists(orphan.pid))

        receipt_orphan = self.root / 'receipts' / 'lab-orphan.json'
        receipt_orphan.parent.mkdir(parents=True, exist_ok=True)
        receipt_orphan.write_text(json.dumps({
            'runner_protocol': RUNNER_PROTOCOL,
            'operation_id': 'lab-orphan',
            'event': 'started',
            'pid': orphan.pid,
            'cleanup_confirmed': False,
        }), encoding='utf-8')

        reconcile_env = {
            'runner_protocol': RUNNER_PROTOCOL,
            'operation_id': 'lab-orphan',
            'receipt_path': str(receipt_orphan),
            'reconcile': True,
        }
        # Spawn a waiter thread to reap our child zombie immediately once lab_runner kills it,
        # mirroring a real remote init/subreaper reaping an orphaned process group.
        reap_thread = threading.Thread(target=orphan.wait, daemon=True)
        reap_thread.start()
        subprocess.run(
            [sys.executable, '-u', str(LAB_RUNNER_SCRIPT), json.dumps(reconcile_env)],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        reap_thread.join(timeout=3.0)
        self.assertIsNotNone(orphan.poll())
        self.assertFalse(lab_runner.group_exists(orphan.pid))
        final_orphan = json.loads(receipt_orphan.read_text(encoding='utf-8'))
        self.assertEqual(final_orphan['event'], 'finished')
        self.assertEqual(final_orphan['pid'], orphan.pid)
        self.assertTrue(final_orphan['cleanup_confirmed'])
        self.assertTrue(final_orphan['reconciled_after_runner_crash'])

        # Direct dead-PID reconciliation test.
        short = subprocess.Popen(
            [sys.executable, '-c', 'pass'],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        dead_pid = short.pid
        short.wait(timeout=5)
        receipt_dead = self.root / 'receipts' / 'lab-dead.json'
        env_dead = {
            'runner_protocol': RUNNER_PROTOCOL,
            'operation_id': 'lab-dead',
            'receipt_path': str(receipt_dead),
            'reconcile': True,
        }
        prior_dead = {
            'runner_protocol': RUNNER_PROTOCOL,
            'operation_id': 'lab-dead',
            'event': 'starting',
            'pid': dead_pid,
            'cleanup_confirmed': False,
        }
        with mock.patch.object(lab_runner, 'emit'):
            lab_runner.reconcile_locked(env_dead, prior_dead)
        final_dead = json.loads(receipt_dead.read_text(encoding='utf-8'))
        self.assertEqual(final_dead['event'], 'finished')
        self.assertTrue(final_dead['cleanup_confirmed'])
        self.assertTrue(final_dead['reconciled_after_runner_crash'])


# =============================================================================
# Group 3 — Deadlock-Free cancelling / LeaseManager.reap / /stop,
#           lab_blockers runtime_observation, root_failure_reason, & Read-Only Cancel
# =============================================================================
class TestGroup3CancellingReapStopLabBlockersAndReadOnlyCancel(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = Repository(self.root / 'store.db')
        self.addCleanup(self.repo.close)
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()
        self.clock = ManualClock(1000.0)

    def test_compatible_shared_read_side_accepts_all_parallel_read_classifications(self):
        self.assertEqual(
            PARALLEL_READ_SIDE_CLASSIFICATIONS,
            frozenset({SOURCE_READ, PRIVATE_PROCESSING, RUNTIME_OBSERVATION}),
        )
        _seed_task(self.store, 'task-1')
        node = _fake_node()
        grant = LabAuthorization('task-1', node.public(), ('/tmp',), allow_setup=True, owner='own1')
        self.repo.save('lab_authorizations', 'task-1', grant.as_dict(), 0)
        self.store.create_work_order(WorkOrder(
            'wo-1', 'task-1', 'observe', ('ok',), 'dynamic_prober', status=statuses.RUNNING,
        ))
        self.store.create_session(Session(
            'sess-1', 'wo-1', 'task-1', 'expert', statuses.SESSION_RUNNING,
        ))

        for idx, cls_name in enumerate((RUNTIME_OBSERVATION, SOURCE_READ, PRIVATE_PROCESSING), 1):
            self.repo.save('lab_operations', f'lab-ok-{idx}', {
                'operation_id': f'lab-ok-{idx}',
                'task_id': 'task-1',
                'work_order_id': 'wo-1',
                'session_id': 'sess-1',
                'node_id': 'ecs-1',
                'resource': ['10.0.0.1', 22],
                'operation': 'run',
                'status': 'running',
                'cleanup_confirmed': False,
                'operation_effect': {'version': 1, 'classification': cls_name, 'tokens': []},
            }, 0)

        # Zero lab_cleanup_dependency blockers for concurrent read-side operations!
        self.assertEqual(cleanup_dependency_blockers(self.store, 'task-1'), [])

        # An exclusive / shared_or_unknown operation STILL blocks.
        self.repo.save('lab_operations', 'lab-excl', {
            'operation_id': 'lab-excl',
            'task_id': 'task-1',
            'work_order_id': 'wo-1',
            'session_id': 'sess-1',
            'node_id': 'ecs-1',
            'resource': ['10.0.0.1', 22],
            'operation': 'run',
            'status': 'running',
            'cleanup_confirmed': False,
            'operation_effect': {'version': 1, 'classification': SHARED_OR_UNKNOWN, 'tokens': []},
        }, 0)
        blockers = cleanup_dependency_blockers(self.store, 'task-1')
        self.assertEqual([b['operation_id'] for b in blockers], ['lab-excl'])

        # If the owner session dies (not running), even runtime_observation becomes a blocker.
        sess = self.store.load_session('sess-1')
        self.store.save_session(Stored(sess.record.with_status(statuses.SESSION_BLOCKED), sess.revision))
        blockers_dead = cleanup_dependency_blockers(self.store, 'task-1')
        self.assertEqual(len(blockers_dead), 4)

    def test_settle_failed_session_unconfirmed_remote_local_confirmed_releases_session_and_wo(self):
        _seed_task(self.store, 'task-1')
        self.store.create_work_order(WorkOrder(
            'wo-1', 'task-1', 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING, attempts=1,
        ))
        lease = LeaseManager(self.store, self.clock)
        self.store.create_session(Session(
            'sess-1', 'wo-1', 'task-1', 'expert', statuses.SESSION_RUNNING,
        ))
        lease.grant(self.store.load_session('sess-1'), owner='round:task-1')

        self.repo.save('lab_operations', 'lab-4407', {
            'operation_id': 'lab-4407', 'task_id': 'task-1', 'session_id': 'sess-1',
            'work_order_id': 'wo-1', 'status': 'running', 'cleanup_confirmed': False,
        }, 0)
        err = ExecutorError(
            'Remote lab-4407 cleanup unconfirmed.',
            cleanup_confirmed=False,
            diagnostics={'local_process_cleanup_confirmed': True},
        )
        with self.store.transaction() as tx:
            stored_sess = tx.load_session('sess-1')
            failure = record_failure(tx, stored_sess.record, err, self.clock.now())
            settle_failed_session(tx, stored_sess, err, failure)

        # Remote-lab-only unconfirmed cleanup fences the task via PAUSING (blocking new lab ops
        # while allowing healthy concurrent siblings to pause cleanly instead of permanent CANCELLED).
        self.assertEqual(self.store.load_task('task-1').record.status, statuses.PAUSING)
        sess_after = self.store.load_session('sess-1').record
        self.assertEqual(sess_after.status, statuses.SESSION_BLOCKED)
        self.assertIsNone(sess_after.lease_owner)
        self.assertIsNone(sess_after.lease_expires_at)

        wo_after = self.store.load_work_order('wo-1').record
        self.assertEqual(wo_after.status, statuses.BLOCKED)
        self.assertEqual(wo_after.waiting_for, 'lab_cleanup')
        self.assertIn('lab-4407', wo_after.wait_reason)

    def test_lease_manager_reap_reclaims_cancelling_dead_session_and_converges_to_cancelled(self):
        _seed_task(self.store, 'task-1', status=statuses.CANCELLING)
        self.store.create_work_order(WorkOrder(
            'wo-1', 'task-1', 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING, attempts=1,
        ))
        lease = LeaseManager(self.store, self.clock, ttl_s=300.0)
        self.store.create_session(Session(
            'sess-1', 'wo-1', 'task-1', 'expert', statuses.SESSION_RUNNING,
        ))
        lease.grant(self.store.load_session('sess-1'), owner='round:task-1')
        # Local subprocess exited cleanly and recorded a finished receipt.
        SessionRuntime(self.evidence, 'task-1', 'sess-1').append({
            'phase': 'finished', 'cleanup_confirmed': True,
        })
        # Also leave an uncleaned lab operation so cleanup_callback is exercised.
        self.repo.save('lab_operations', 'lab-stuck-1', {
            'operation_id': 'lab-stuck-1',
            'task_id': 'task-1',
            'session_id': 'sess-1',
            'operation': 'run',
            'status': 'running',
            'cleanup_confirmed': False,
        }, 0)

        callback_calls = []

        def cleanup_cb(tid):
            callback_calls.append(tid)
            row, rev = self.repo.load('lab_operations', 'lab-stuck-1')
            self.repo.save('lab_operations', 'lab-stuck-1', {**row, 'status': 'recovered', 'cleanup_confirmed': True}, rev)

        reclaimed = lease.reap(task_id='task-1', evidence=self.evidence, cleanup_callback=cleanup_cb)
        self.assertEqual(reclaimed, ['sess-1'])
        self.assertEqual(callback_calls, ['task-1'])
        self.assertEqual(self.store.load_session('sess-1').record.status, statuses.SESSION_BLOCKED)
        self.assertIsNone(self.store.load_session('sess-1').record.lease_owner)
        self.assertEqual(self.store.load_work_order('wo-1').record.status, statuses.CANCELLED)
        self.assertEqual(self.store.load_task('task-1').record.status, statuses.CANCELLED)

    def test_plumb_service_stop_recovers_and_converges_cancelling_to_cancelled(self):
        service = build_service(
            db_path=self.root / 'svc.db',
            evidence_root=self.root / 'svc-evidence',
            executor=_FakeExecutor(),
            product_id='prod-stop',
            mount=_fake_mount,
            clock=self.clock,
        )
        self.addCleanup(service._store._repo.close)
        started = service.start(scope='authorized', goal='test stop convergence')
        task_id = started['task_id']

        node = _fake_node()

        class _RecoveringTransport:
            def __init__(self, _node):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read_receipt(self, _path):
                return None

            def reconcile_receipt(self, path):
                return {
                    'event': 'finished',
                    'runner_protocol': RUNNER_PROTOCOL,
                    'operation_id': Path(path).stem,
                    'exit_code': None,
                    'cleanup_confirmed': True,
                    'reconciled_after_runner_crash': True,
                }

        lab = LabService(
            store=service._store,
            evidence=service._evidence,
            ids=service._ids,
            node_resolver=lambda _: node,
            transport_factory=_RecoveringTransport,
        )
        lab.authorize(task_id, 'ecs-1', allow_setup=True)
        service._host_tools = SimpleNamespace(lab=lab)

        # Seed stranded CANCELLING task with a dead running session + stranded lab op.
        service._store.create_work_order(WorkOrder(
            'wo-stop-1', task_id, 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING, attempts=1,
        ))
        service._store.create_session(Session(
            'sess-stop-1', 'wo-stop-1', task_id, 'expert', statuses.SESSION_RUNNING,
        ))
        service._lease.grant(service._store.load_session('sess-stop-1'), owner=f'round:{task_id}')
        SessionRuntime(service._evidence, task_id, 'sess-stop-1').append({
            'phase': 'finished', 'cleanup_confirmed': True,
        })
        service._store._repo.save('lab_operations', 'lab-stop-1', {
            'operation_id': 'lab-stop-1',
            'task_id': task_id,
            'work_order_id': 'wo-stop-1',
            'session_id': 'sess-stop-1',
            'node_id': 'ecs-1',
            'resource': ['10.0.0.1', 22],
            'operation': 'run',
            'status': 'running',
            'cleanup_confirmed': False,
            'receipt_path': '/tmp/plumb-lab-stop/lab-stop-1.json',
            'intent_evidence_id': 'lab-stop-1-intent',
            'created_at': 100.0,
        }, 0)
        stored_task = service._store.load_task(task_id)
        service._store.save_task(Stored(stored_task.record.with_status(statuses.CANCELLING), stored_task.revision))

        result = service.stop(task_id)
        self.assertEqual(result['status'], statuses.CANCELLED)
        self.assertEqual(service._store.load_task(task_id).record.status, statuses.CANCELLED)
        self.assertEqual(service._store.load_session('sess-stop-1').record.status, statuses.SESSION_BLOCKED)
        self.assertEqual(lab.pending(task_id), [])

    def test_execution_failures_superseded_and_root_failure_reason_ranking(self):
        _seed_task(self.store, 'task-1', status=statuses.CANCELLING)
        # 1. Replaced WO whose failure had confirmed cleanup -> superseded!
        self.store.create_work_order(WorkOrder(
            'wo-old', 'task-1', 'old work', ('ok',), 'dynamic_prober', status=statuses.BLOCKED, attempts=1,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-new', 'task-1', 'replacement', ('ok',), 'dynamic_prober',
            status=statuses.PENDING, replacement_of='wo-old',
        ))
        # 2. Rate-limited WO with retry_at in past -> retry_state='ready', newer timestamp.
        self.store.create_work_order(WorkOrder(
            'wo-rl', 'task-1', 'rate limited', ('ok',), 'dynamic_prober', status=statuses.PENDING, attempts=1,
        ))
        # 3. Cleanup-pending WO with older timestamp -> MUST outrank both!
        self.store.create_work_order(WorkOrder(
            'wo-clean', 'task-1', 'uncleaned lab op', ('ok',), 'dynamic_prober', status=statuses.BLOCKED, attempts=1,
        ))

        for sid, wid in (('sess-old', 'wo-old'), ('sess-rl', 'wo-rl'), ('sess-clean', 'wo-clean')):
            self.store.create_session(Session(sid, wid, 'task-1', 'expert', statuses.SESSION_BLOCKED))

        self.repo.save('runtime_failures', 'sess-old', {
            'task_id': 'task-1', 'session_id': 'sess-old', 'work_order_id': 'wo-old',
            'expert_id': 'dynamic_prober', 'attempt': 1, 'phase': 'execution',
            'error_kind': 'executor_error', 'reason': 'stale lab-2842 replaced failure',
            'cleanup_confirmed': True, 'retryable_startup': False, 'retry_at': None, 'created_at': 100.0,
        }, 0)
        self.repo.save('runtime_retry_state', 'work:wo-old', {
            'task_id': 'task-1', 'session_id': 'sess-old', 'work_order_id': 'wo-old',
            'cleanup_confirmed': True, 'retry_at': None, 'active_session_id': None, 'resolved': False,
        }, 0)

        self.repo.save('runtime_failures', 'sess-rl', {
            'task_id': 'task-1', 'session_id': 'sess-rl', 'work_order_id': 'wo-rl',
            'expert_id': 'dynamic_prober', 'attempt': 1, 'phase': 'execution',
            'error_kind': 'provider_rate_limit', 'reason': '[RPM LIMIT] transient 429',
            'cleanup_confirmed': True, 'retryable_startup': False, 'retryable_rate_limit': True,
            'retry_at': 150.0, 'created_at': 300.0,
        }, 0)
        self.repo.save('runtime_retry_state', 'work:wo-rl', {
            'task_id': 'task-1', 'session_id': 'sess-rl', 'work_order_id': 'wo-rl',
            'cleanup_confirmed': True, 'retry_at': 150.0, 'active_session_id': None, 'resolved': False,
        }, 0)

        self.repo.save('runtime_failures', 'sess-clean', {
            'task_id': 'task-1', 'session_id': 'sess-clean', 'work_order_id': 'wo-clean',
            'expert_id': 'dynamic_prober', 'attempt': 1, 'phase': 'execution',
            'error_kind': 'executor_error', 'reason': 'lab-4407 cleanup unconfirmed',
            'cleanup_confirmed': False, 'retryable_startup': False, 'retry_at': None, 'created_at': 200.0,
        }, 0)
        self.repo.save('runtime_retry_state', 'work:wo-clean', {
            'task_id': 'task-1', 'session_id': 'sess-clean', 'work_order_id': 'wo-clean',
            'cleanup_confirmed': False, 'retry_at': None, 'active_session_id': None, 'resolved': False,
        }, 0)

        rows = {row['session_id']: row for row in execution_failures(self.store, 'task-1', now=250.0)}
        self.assertEqual(rows['sess-old']['retry_state'], 'superseded')
        self.assertEqual(rows['sess-rl']['retry_state'], 'ready')
        self.assertEqual(rows['sess-clean']['retry_state'], 'cleanup_pending')
        self.assertEqual(root_failure_reason(self.store, 'task-1'), 'lab-4407 cleanup unconfirmed')

    def test_kernel_loop_check_session_cancelled_is_pure_read_only(self):
        _seed_task(self.store, 'task-1')
        self.store.create_work_order(WorkOrder(
            'wo-1', 'task-1', 'audit', ('ok',), 'vuln_code_exec', status=statuses.RUNNING,
        ))
        self.store.create_session(Session(
            'sess-1', 'wo-1', 'task-1', 'expert', statuses.SESSION_RUNNING,
        ))
        lease = LeaseManager(self.store, self.clock)
        lease.grant(self.store.load_session('sess-1'), owner='round:task-1')
        kernel = KernelLoop(
            store=self.store,
            executor=_FakeExecutor(),
            lease_manager=lease,
            evidence_store=self.evidence,
            clock=self.clock,
            ids=self.ids,
            mount=_fake_mount,
            product_id='prod-1',
        )

        with mock.patch.object(lease, 'heartbeat', side_effect=AssertionError('heartbeat must not be called')), \
                mock.patch.object(self.repo, 'transaction', side_effect=AssertionError('must be read-only')):
            self.assertFalse(kernel._check_session_cancelled('task-1', 'sess-1', 1005.0))
            self.assertFalse(kernel._session_cancelled('task-1', 'sess-1'))

        # Mark task CANCELLING (outside read-only patch), then verify cancel check detects it read-only.
        task_stored = self.store.load_task('task-1')
        self.store.save_task(Stored(task_stored.record.with_status(statuses.CANCELLING), task_stored.revision))
        kernel._invalidate_cancel_cache('task-1')
        with mock.patch.object(lease, 'heartbeat', side_effect=AssertionError('heartbeat must not be called')), \
                mock.patch.object(self.repo, 'transaction', side_effect=AssertionError('must be read-only')):
            self.assertTrue(kernel._check_session_cancelled('task-1', 'sess-1', 1010.0))


# =============================================================================
# Group 4 — CLI O(1) Performance, Append-Only JSONL Streams,
#           Zero-Keystroke SQLite, & Stress Test
# =============================================================================
class TestGroup4CLIPerformanceJSONLStreamsAndUI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = EvidenceStore(self.root / 'evidence')

    def test_jsonl_streams_10000_frames_incremental_idle_zero_open_and_legacy_fallback(self):
        task_id = 'task-stream-stress'
        runtimes = [SessionRuntime(self.evidence, task_id, f'sess-{i}') for i in range(1, 6)]
        for rt_idx, rt in enumerate(runtimes, 1):
            for seq in range(1, 2001):
                rt.publish_stream({
                    'phase': f'stream-{seq}',
                    'wall': 1000.0 + seq * 0.001 + rt_idx * 0.0001,
                    'kind': 'message',
                    'event': 'delta',
                    'item_id': 'm1',
                    'text': f'tok-{seq}',
                })

        task_dir = self.evidence.root / task_id
        streams_dir = task_dir / 'streams'
        self.assertTrue(streams_dir.is_dir())
        jsonl_files = sorted(p.name for p in streams_dir.glob('*.jsonl'))
        self.assertEqual(jsonl_files, [f'sess-{i}.jsonl' for i in range(1, 6)])
        # Must NOT have created 10,000 flat .blob stream files!
        legacy_blobs = list(task_dir.glob('*-process-stream-*.blob'))
        self.assertEqual(legacy_blobs, [])

        # Full initial read of all 10,000 frames.
        frames, cursors = stream_frames(self.evidence, task_id)
        self.assertEqual(len(frames), 10000)
        self.assertEqual(cursors, {f'sess-{i}': 2000 for i in range(1, 6)})

        # Incremental append of 50 frames -> fast (<100ms) incremental read via integer cursors.
        for seq in range(2001, 2051):
            runtimes[0].publish_stream({
                'phase': f'stream-{seq}',
                'wall': 2000.0 + seq * 0.001,
                'kind': 'message',
                'event': 'delta',
                'item_id': 'm1',
                'text': f'inc-{seq}',
            })
        t0 = time.monotonic()
        delta, cursors2 = stream_frames(self.evidence, task_id, cursors)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.assertEqual(len(delta), 50)
        self.assertEqual(cursors2['sess-1'], 2050)
        self.assertLess(elapsed_ms, 100.0, f'Incremental JSONL read took {elapsed_ms:.1f}ms (>100ms)')

        # Idle re-read must open ZERO .jsonl files!
        opened_jsonl = []
        orig_os_open = os.open

        def spy_open(path, *args, **kwargs):
            if str(path).endswith('.jsonl'):
                opened_jsonl.append(str(path))
            return orig_os_open(path, *args, **kwargs)

        with mock.patch('plumb.persistence.session_runtime.os.open', side_effect=spy_open):
            idle_frames, cursors3 = stream_frames(self.evidence, task_id, cursors2)
        self.assertEqual(idle_frames, [])
        self.assertEqual(cursors3, cursors2)
        self.assertEqual(opened_jsonl, [], f'Idle stream_frames opened files: {opened_jsonl}')

        # Legacy flat *-process-stream-*.blob fallback still works with integer seq comparison (10 > 2).
        for seq in (2, 10):
            body = {
                'phase': f'stream-{seq}',
                'wall': 3000.0 + seq,
                'kind': 'message',
                'event': 'completed',
                'text': f'legacy-{seq}',
                'task_id': task_id,
                'session_id': 'sess-legacy',
            }
            self.evidence.put(
                task_id,
                f'sess-legacy-process-stream-{seq}',
                json.dumps(body).encode('utf-8'),
                kind='session_runtime',
            )
        leg_frames, leg_cursors = stream_frames(
            self.evidence, task_id, {**cursors3, 'sess-legacy': 2},
        )
        self.assertEqual(len(leg_frames), 1)
        self.assertEqual(leg_frames[0]['session_id'], 'sess-legacy')
        self.assertEqual(leg_frames[0]['seq'], 10)
        self.assertEqual(leg_frames[0]['text'], 'legacy-10')
        self.assertEqual(leg_cursors['sess-legacy'], 10)

    def test_event_publisher_delta_coalescing_first_immediate_and_flushes(self):
        emitted = []
        req = SimpleNamespace(publish_runtime=emitted.append)
        pub = EventPublisher(req)

        # First token for item m1 emits immediately for instant TTFT.
        pub.emit('message', 'H', event='delta', thread_id='th1', turn_id='t1', item_id='m1')
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]['text'], 'H')

        # Rapid subsequent deltas coalesce into pending buffer without immediate emission.
        for ch in ('e', 'l', 'l', 'o', '!'):
            pub.emit('message', ch, event='delta', thread_id='th1', turn_id='t1', item_id='m1')
        self.assertEqual(len(emitted), 1)

        # Non-delta completion flushes coalesced delta before emitting completed event.
        pub.emit('message', 'Hello!', event='completed', thread_id='th1', turn_id='t1', item_id='m1')
        self.assertEqual(len(emitted), 3)
        self.assertEqual(emitted[1]['event'], 'delta')
        self.assertEqual(emitted[1]['text'], 'ello!')
        self.assertEqual(emitted[2]['event'], 'completed')
        self.assertEqual(emitted[2]['text'], 'Hello!')

        # Byte threshold (DELTA_FLUSH_BYTES = 4096) triggers immediate flush.
        pub.emit('output', '0', event='delta', thread_id='th1', turn_id='t1', item_id='m2')
        self.assertEqual(len(emitted), 4)
        pub.emit('output', 'x' * 2048, event='delta', thread_id='th1', turn_id='t1', item_id='m2')
        self.assertEqual(len(emitted), 4)
        pub.emit('output', 'y' * 2048, event='delta', thread_id='th1', turn_id='t1', item_id='m2')
        self.assertEqual(len(emitted), 5)
        self.assertEqual(emitted[4]['text'], 'x' * 2048 + 'y' * 2048)

    def test_summary_lines_zero_sqlite_list_events_when_zero_day_outputs_empty(self):
        spy_store = SimpleNamespace(
            list_events=mock.Mock(side_effect=AssertionError('summary_lines must not call store.list_events!'))
        )
        controller = SimpleNamespace(
            state={
                'task_id': 'task-1',
                'status': 'running',
                'goal': 'Audit target',
                'zero_day_outputs': [],
            },
            agents=[],
            authorization_action=None,
            store=spy_store,
            terminal=SimpleNamespace(service=SimpleNamespace(_store=spy_store)),
        )
        lines = summary_lines(controller, width=80)
        self.assertEqual(len(lines), 3)
        spy_store.list_events.assert_not_called()

    def test_stress_research_members_status_progress_3000_events_50_wos_50_sessions(self):
        service = build_service(
            db_path=self.root / 'stress.db',
            evidence_root=self.root / 'stress-ev',
            executor=_FakeExecutor(),
            product_id='prod-stress',
            mount=_fake_mount,
            clock=ManualClock(5000.0),
        )
        self.addCleanup(service._store._repo.close)
        started = service.start(scope='authorized', goal='Stress benchmark')
        task_id = started['task_id']
        store = service._store
        repo = store._repo
        evidence = service._evidence
        metering = MeteringStore(repo)

        # Bulk-seed 50 WOs, 50 agents, 50 settled sessions, usage records, and 3,000 events.
        with repo.transaction() as tx:
            tx_store = KernelStore(tx)
            for i in range(1, 51):
                wo_id = f'wo-{i}'
                sess_id = f'sess-{i}'
                agent_id = f'agent-{i}'
                tx_store.create_work_order(WorkOrder(
                    wo_id, task_id, f'Audit module {i}', ('ok',), 'vuln_code_exec',
                    status=statuses.COMPLETED, attempts=1,
                ))
                tx.save(AGENTS, agent_id, {
                    'agent_id': agent_id, 'task_id': task_id, 'expert_id': 'vuln_code_exec',
                    'role': 'expert', 'status': 'idle', 'lane': wo_id, 'thread_id': f'th-{i}',
                    'active_session_id': None, 'sessions': [sess_id],
                }, 0)
                tx_store.create_session(Session(
                    sess_id, wo_id, task_id, 'expert', statuses.SESSION_FINISHED,
                    agent_id=agent_id,
                ))
                tx.save('usage_records', sess_id, {
                    'session_id': sess_id, 'task_id': task_id,
                    'usage': UsageRecord(100, 10, 50, 0.01, complete=(i % 2 == 0)).as_dict(),
                }, 0)
            for e in range(3000):
                kind = 'host_tool' if e % 5 else 'lab_finished'
                tx.save('events', f'evt-bulk-{e:04d}', {
                    'id': f'evt-bulk-{e:04d}', 'task_id': task_id, 'kind': kind,
                    'work_order_id': f'wo-{(e % 50) + 1}', 'session_id': f'sess-{(e % 50) + 1}',
                }, 0)

        # Write process-result diagnostic blobs for incomplete sessions so usage_diagnostics reads & caches them.
        for i in range(1, 51, 2):
            evidence.put(
                task_id,
                f'sess-{i}-process-result',
                json.dumps({
                    'task_id': task_id, 'session_id': f'sess-{i}', 'phase': 'result',
                    'usage_diagnostics': {
                        'schema': 'usage-diagnostics/v1',
                        'scope': 'executor_result',
                        'complete': False,
                        'reason_codes': ['missing_turn_usage'],
                    },
                }).encode('utf-8'),
                kind='session_runtime',
            )

        # Count list_collection('events') calls to prove O(1) queries rather than O(50) quadratic scans!
        event_scans = []
        orig_list = repo.list_collection

        def spy_list(collection, **kwargs):
            if collection == 'events':
                event_scans.append(kwargs)
            return orig_list(collection, **kwargs)

        t0 = time.monotonic()
        with mock.patch.object(repo, 'list_collection', side_effect=spy_list):
            members = research_members(store, task_id, evidence=evidence)
            st = service.status(task_id)
            prog = task_progress(store, task_id)
        elapsed_s = time.monotonic() - t0

        self.assertEqual(len(members), 50)
        self.assertEqual(st['task_id'], task_id)
        self.assertEqual(len(prog), 50)
        self.assertLess(elapsed_s, 2.5, f'3000-event 50-WO projection took {elapsed_s:.2f}s')
        # Must NOT scan events once per WO/session (would be >= 50 scans in quadratic code!).
        self.assertLess(len(event_scans), 25, f'Too many event scans: {len(event_scans)}')

        # Second call leverages _EXECUTED_SESSION_CACHE and _DIAGNOSTIC_CACHE cleanly.
        t1 = time.monotonic()
        members2 = research_members(store, task_id, evidence=evidence)
        self.assertEqual(len(members2), 50)
        self.assertLess(time.monotonic() - t1, 1.5)
        self.assertEqual(len(metering.by_session(task_id)), 50)

    def test_transcript_caching_eviction_scrollback_fingerprint_and_reader_document_viewport(self):
        # 1. Transcript revision caching + MAX_ENTRIES sliding eviction.
        transcript = Transcript()
        transcript.MAX_ENTRIES = 50
        for i in range(1, 75):
            transcript.frame({
                'session_id': 'sess-1',
                'seq': i,
                'wall': float(i),
                'kind': 'command',
                'command': f'cmd-{i}',
                'event': 'completed',
                'status': 'completed',
                'item_id': f'tool-{i}',
                'agent_id': 'agent-1',
                'expert_id': 'vuln_code_exec',
            })
        self.assertGreaterEqual(transcript.revision, 74)
        self.assertLessEqual(len(transcript.entries), 50)
        # Oldest completed tool entries were evicted while newest remain.
        self.assertNotIn('sess-1:tool-1', transcript.entries)
        self.assertIn('sess-1:tool-74', transcript.entries)
        vis1 = transcript.visible(details=True)
        cached_sorted = transcript._sorted_all
        vis2 = transcript.visible(details=True)
        self.assertEqual(len(vis1), len(vis2))
        self.assertIs(transcript._sorted_all, cached_sorted)

        # 2. ScrollbackTranscript uses version-fingerprinting and never invokes repr(entry.item).
        class _NoRepr:
            def __repr__(self):
                raise AssertionError('ScrollbackTranscript must not call repr(entry.item)!')

        sb = ScrollbackTranscript()
        e_v1 = ChatEntry(
            key='k1', role='assistant', text='hello world', created_at=1.0,
            kind='message', item={'opaque': _NoRepr()}, version=1,
        )
        e_v0 = ChatEntry(
            key='k0', role='assistant', text='legacy entry', created_at=2.0,
            kind='message', item={'opaque': _NoRepr()}, version=0,
        )
        out1 = sb.render([e_v1, e_v0])
        self.assertIn('hello world', out1)
        self.assertIn('legacy entry', out1)
        # Re-rendering unchanged entries produces empty string and still never calls repr().
        self.assertEqual(sb.render([e_v1, e_v0]), '')

        # 3. ReaderDocument viewport-windowed fragments() on a 2,000-line document.
        ReaderDocument = _load_reader_document_class()
        doc = ReaderDocument()
        blocks = [{'key': f'blk-{i}', 'markdown': f'Line payload {i}'} for i in range(1000)]
        # Populate 2,000 styled lines directly (avoiding 1,000 Rich Markdown console runs) to test windowing fast.
        doc.blocks = blocks
        doc._blocks_by_key = {b['key']: b for b in blocks}
        lines, spans, starts, by_key = [], [], [], {}
        for i, b in enumerate(blocks):
            start = len(lines)
            lines.append([('', f'Line payload {i}')])
            lines.append([])
            end = len(lines)
            spans.append((b['key'], start, end))
            starts.append(start)
            by_key[b['key']] = (start, end)
        doc.lines, doc.spans, doc._span_starts, doc._spans_by_key = lines, spans, starts, by_key
        self.assertEqual(len(doc.lines), 2000)

        doc.following = False
        doc.cursor = 1000
        doc._scroll_top = 980
        frags = doc.fragments(viewport_rows=40, scroll_top=980)
        rendered_text = ''.join(text for _style, text in frags)
        rendered_lines = rendered_text.split('\n')
        # Exact total line count preserved!
        self.assertEqual(len(rendered_lines), 2000)
        # Cursor marker is at exact line index 1000 with exact content.
        self.assertEqual(rendered_lines[1000], '› Line payload 500')
        # Lines outside viewport+overscan are empty padding (windowed, NOT all 2,000 lines materialized!).
        self.assertEqual(rendered_lines[0], '')
        self.assertEqual(rendered_lines[1999], '')
        self.assertLess(len(frags), 800)

        # Also verify update() + anchor() + line_at() preserve scroll offset cleanly.
        small_doc = ReaderDocument()
        small_doc.following = False
        changed, new_top = small_doc.update(
            [{'key': 'b1', 'markdown': 'alpha'}, {'key': 'b2', 'markdown': 'beta'}],
            width=80,
            top=0,
        )
        self.assertTrue(changed)
        self.assertEqual(new_top, 0)
        self.assertIsNotNone(small_doc.anchor(0))


# =============================================================================
# Group 5 — Clone-Proof auto_verify, Daily Quota Circuit-Breaker,
#           NON-STOPPING 0day Closure Priority, Per-WO Budgets, 82% Metering Fix,
#           is_converged, package_static_audit.py & constrained_report
# =============================================================================
class TestGroup5QuotaAutoVerify0dayPriorityBudgetsMeteringAndAudit(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = Repository(self.root / 'store.db')
        self.addCleanup(self.repo.close)
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()
        self.clock = ManualClock(datetime(2026, 12, 8, 12, 0, 0).timestamp())

    def test_quota_exhausted_vs_rate_limit_and_reset_timestamp_parsing(self):
        quota_msg = '已超过模型使用上限，可等待2026-12-09重置'
        self.assertTrue(is_quota_exhausted(quota_msg))
        self.assertTrue(quota_exhausted_failure({'reason': quota_msg}))
        self.assertFalse(rate_limit_failure({'reason': quota_msg}))

        now_ts = datetime(2026, 12, 8, 12, 0, 0).timestamp()
        parsed_ts = parse_quota_reset_timestamp(quota_msg, now_ts)
        expected_ts = datetime(2026, 12, 9, 0, 5, 0).timestamp()
        self.assertEqual(parsed_ts, expected_ts)

        # Past reset date clamps to now + QUOTA_MIN_PROBE_WINDOW_S (1800s).
        future_now = datetime(2026, 12, 10, 8, 0, 0).timestamp()
        self.assertEqual(
            parse_quota_reset_timestamp(quota_msg, future_now),
            future_now + QUOTA_MIN_PROBE_WINDOW_S,
        )

        # Transient RPM 429 is rate_limit_failure, NOT quota_exhausted.
        rpm_fail = {
            'reason': 'HTTP 429 [RPM LIMIT] slow down',
            'provider_error': {'codexErrorInfo': 'rateLimitExceeded'},
        }
        self.assertFalse(is_quota_exhausted(rpm_fail['reason'], rpm_fail))
        self.assertFalse(quota_exhausted_failure(rpm_fail))
        self.assertTrue(rate_limit_failure(rpm_fail))

    def _seed_streaming_dag_task(self, task_id: str) -> str:
        _seed_task(self.store, task_id, product_id='prod-dag')
        register_dag_research(
            store=self.store,
            evidence=self.evidence,
            ids=self.ids,
            task_id=task_id,
            has_deployment=True,
            bootstrap=False,
            streaming_dynamic_verification=True,
        )
        publish_packet(
            self.store,
            task_id=task_id,
            port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer',
            work_order_id='wo-dep',
            artifacts=[],
            capabilities=[CAP_HTTP_REACHABLE],
            summary_meta={'instance_id': 'inst-1'},
            status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.record_static_candidates(
            self.store,
            task_id=task_id,
            product_id='prod-dag',
            source_expert_id='vuln_code_exec',
            point_ids=['pt-rce-01'],
            delivery_id='del-static-1',
        )
        return 'vuln_code_exec::pt-rce-01'

    def test_auto_verify_clone_prevention_cap_and_startup_recovery_dedup(self):
        task_id = 'task-autoverify'
        self._seed_streaming_dag_task(task_id)
        now = self.clock.now()

        # 1. Quota circuit open -> refuses to auto-dispatch dynamic_prober.
        record_quota_exhaustion(
            self.store, 'default', now=now, until=now + 3600.0, reason='已超过模型使用上限',
        )
        self.assertIsNone(maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_id, now=now + 10.0))
        clear_quota_circuit(self.store, 'default')

        # 2. First dispatch succeeds; blocking on rate_limit / quota / repository_busy prevents cloning!
        wo1_id = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_id, now=now + 10.0)
        self.assertIsNotNone(wo1_id)

        for idx, (err_kind, err_reason) in enumerate((
            ('provider_rate_limit', '[RPM LIMIT] rate limit exceeded'),
            (ERROR_KIND_QUOTA_EXHAUSTED, '已超过模型使用上限，可等待2026-12-09重置'),
            ('repository_busy', 'Repository is busy: database is locked'),
        ), 1):
            wo1_stored = self.store.load_work_order(wo1_id)
            self.store.save_work_order(Stored(
                replace(wo1_stored.record, status=statuses.BLOCKED, wait_reason=err_reason),
                wo1_stored.revision,
            ))
            self.repo.save('runtime_failures', f'sess-av-{idx}', {
                'task_id': task_id, 'session_id': f'sess-av-{idx}', 'work_order_id': wo1_id,
                'error_kind': err_kind, 'reason': err_reason, 'cleanup_confirmed': True,
                'created_at': now + idx,
            }, 0)
            VulnLedgerReducer.rollback_verifying(self.store, task_id, wo1_id, reason=err_reason)
            self.assertIsNone(
                maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_id, now=now + 20.0),
                f'Must NOT clone auto_verify WO blocked on {err_kind}',
            )

        # 3. Clone cap per digest at MAX_AUTO_VERIFY_CLONES_PER_DIGEST (2) on a fresh task.
        self.assertEqual(MAX_AUTO_VERIFY_CLONES_PER_DIGEST, 2)
        task_cap = 'task-autoverify-cap'
        self._seed_streaming_dag_task(task_cap)
        w_a = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_cap, now=now)
        self.assertIsNotNone(w_a)
        wa_s = self.store.load_work_order(w_a)
        self.store.save_work_order(Stored(
            replace(wa_s.record, status=statuses.BLOCKED, wait_reason='target crash'),
            wa_s.revision,
        ))
        VulnLedgerReducer.rollback_verifying(self.store, task_cap, w_a, reason='target crash')

        w_b = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_cap, now=now + 1.0)
        self.assertIsNotNone(w_b)
        self.assertNotEqual(w_b, w_a)
        wb_s = self.store.load_work_order(w_b)
        self.store.save_work_order(Stored(
            replace(wb_s.record, status=statuses.BLOCKED, wait_reason='target crash 2'),
            wb_s.revision,
        ))
        VulnLedgerReducer.rollback_verifying(self.store, task_cap, w_b, reason='target crash 2')

        # 3rd clone for the same digest is blocked by cap=2!
        self.assertIsNone(maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_cap, now=now + 2.0))

        # 4. recover_startup_failures deduplicates pre-existing duplicate BLOCKED :auto_verify clones!
        task_dedup = 'task-autoverify-dedup'
        _seed_task(self.store, task_dedup, product_id='prod-dag')
        digest = hashlib.sha256(b'vuln_code_exec::pt-dup-1').hexdigest()[:12]
        for idx in range(1, 5):
            self.store.create_work_order(WorkOrder(
                f'wo-dup-{idx}',
                task_dedup,
                'duplicate auto_verify',
                ('ok',),
                'dynamic_prober',
                status=statuses.BLOCKED,
                attempts=1,
                research_stage='dag:1:auto_verify',
                port_bindings={
                    'unverified_vuln_keys': ['vuln_code_exec::pt-dup-1'],
                    'batch_keys_digest': digest,
                },
            ))

        recover_startup_failures(self.store, self.evidence, task_dedup, now=now + 50.0)
        after = [s.record for s in self.store.list_work_orders(task_dedup)]
        kept = [w for w in after if w.status != statuses.CANCELLED]
        cancelled = [w for w in after if w.status == statuses.CANCELLED]
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(cancelled), 3)
        self.assertTrue(all(w.wait_reason == DEDUP_AUTO_VERIFY_REASON for w in cancelled))

    def test_conductor_no_auto_rearm_on_transient_errors_and_auto_pauses_on_quota(self):
        def build_conductor(task_id: str) -> ConductorLoop:
            _seed_task(self.store, task_id)
            lease = LeaseManager(self.store, self.clock)
            kernel = KernelLoop(
                store=self.store,
                executor=_FakeExecutor(),
                lease_manager=lease,
                evidence_store=self.evidence,
                clock=self.clock,
                ids=self.ids,
                mount=_fake_mount,
                product_id='prod-1',
            )
            return ConductorLoop(
                store=self.store,
                executor=_FakeExecutor(),
                kernel_loop=kernel,
                ids=self.ids,
                mount=_fake_mount,
                product_id='prod-1',
            )

        # (A) No Lead auto-rearm on provider_rate_limit and repository_busy.
        for err_kind, err_msg, tid in (
            ('provider_rate_limit', '[RPM LIMIT] slow down', 'task-lead-rl'),
            ('repository_busy', 'Repository is busy; database is locked', 'task-lead-busy'),
        ):
            conductor = build_conductor(tid)
            lead_sid = f'sess-{tid}'
            self.store.create_session(Session(lead_sid, '', tid, 'lead', statuses.SESSION_BLOCKED))
            SessionRuntime(self.evidence, tid, lead_sid).append({'phase': 'finished', 'cleanup_confirmed': True})
            self.repo.save('runtime_failures', lead_sid, {
                'task_id': tid, 'session_id': lead_sid, 'work_order_id': None,
                'expert_id': 'conductor', 'error_kind': err_kind, 'reason': err_msg,
                'cleanup_confirmed': True, 'created_at': self.clock.now(),
            }, 0)

            attempts = []

            def fake_plan_attempt(*_args, **_kwargs):
                attempts.append(1)
                return PlanRoundResult(lead_sid, execution_failed=True, reason=err_msg)

            with mock.patch.object(conductor, '_plan_attempt', side_effect=fake_plan_attempt):
                outcome = conductor.plan_round(tid)

            self.assertEqual(len(attempts), 1, f'Conductor must NOT auto-rearm Lead on {err_kind}')
            self.assertTrue(outcome.execution_failed)
            self.assertEqual(self.store.list_events(tid, kinds=('lead_execution_retry_scheduled',)), [])

        # (B) Auto-pauses cleanly on provider_quota_exhausted and opens provider quota circuit-breaker.
        tid_q = 'task-lead-quota'
        conductor_q = build_conductor(tid_q)
        lead_sid_q = 'sess-lead-quota'
        quota_reason = '已超过模型使用上限，可等待2026-12-09重置'
        self.store.create_session(Session(lead_sid_q, '', tid_q, 'lead', statuses.SESSION_BLOCKED))
        SessionRuntime(self.evidence, tid_q, lead_sid_q).append({'phase': 'finished', 'cleanup_confirmed': True})
        self.repo.save('runtime_failures', lead_sid_q, {
            'task_id': tid_q, 'session_id': lead_sid_q, 'work_order_id': None,
            'expert_id': 'conductor', 'error_kind': ERROR_KIND_QUOTA_EXHAUSTED,
            'reason': quota_reason, 'cleanup_confirmed': True, 'created_at': self.clock.now(),
        }, 0)

        q_attempts = []

        def fake_quota_attempt(*_args, **_kwargs):
            q_attempts.append(1)
            return PlanRoundResult(lead_sid_q, execution_failed=True, reason=quota_reason)

        with mock.patch.object(conductor_q, '_plan_attempt', side_effect=fake_quota_attempt):
            outcome_q = conductor_q.plan_round(tid_q)

        self.assertEqual(len(q_attempts), 1)
        self.assertTrue(outcome_q.interrupted)
        self.assertEqual(self.store.load_task(tid_q).record.status, statuses.PAUSED)
        paused_events = self.store.list_events(tid_q, kinds=('provider_quota_paused',))
        self.assertEqual(len(paused_events), 1)
        circuit = quota_circuit_status(self.store, conductor_q._kernel.scheduling.provider_id, self.clock.now())
        self.assertIsNotNone(circuit)
        self.assertEqual(circuit['quota_exhausted_until'], datetime(2026, 12, 9, 0, 5, 0).timestamp())

    def test_non_stopping_0day_closure_priority_sorts_and_claims_lane_without_stopping_discovery(self):
        task_id = 'task-0day-prio'
        _seed_task(self.store, task_id)
        # Note lower priority number = earlier in normal tiebreak; give discovery WOs earlier IDs & priority 0/1
        # while giving closure WOs later IDs & priority 5 to prove Tier-0 overrides!
        self.store.create_work_order(WorkOrder(
            'wo-1', task_id, 'static discovery', ('ok',), 'vuln_code_exec', priority=0,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-2', task_id, 'dynamic verification', ('ok',), 'dynamic_prober', priority=1,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-3', task_id, 'author PoC', ('ok',), 'poc_author', priority=5,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-4', task_id, 'independent blind replay', ('ok',), 'review_attack_validator', priority=5,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-5', task_id, 'write 0day report', ('ok',), 'report_writer', priority=5,
        ))

        self.assertEqual(expert_target_lane_mode('vuln_code_exec'), LANE_NONE)
        self.assertEqual(expert_target_lane_mode('dynamic_prober'), LANE_MUTATING_PROBE)
        self.assertEqual(expert_target_lane_mode('poc_author'), LANE_MUTATING_PROBE)
        self.assertEqual(expert_target_lane_mode('review_attack_validator'), LANE_EXCLUSIVE_RESET)
        self.assertEqual(expert_target_lane_mode('report_writer'), LANE_NONE)

        pending = self.store.list_pending_work_orders(task_id)
        ordered = order_pending(self.store, task_id, pending)
        ordered_experts = [row.record.expert_id for row in ordered]
        # Tier-0 closure WOs sort ahead of dynamic_prober (Tier 2) and vuln_code_exec (Tier 3).
        self.assertEqual(ordered_experts[:3], ['poc_author', 'review_attack_validator', 'report_writer'])
        self.assertEqual(ordered_experts[3:], ['dynamic_prober', 'vuln_code_exec'])

        wo_static = self.store.load_work_order('wo-1').record
        wo_prober = self.store.load_work_order('wo-2').record
        wo_poc = self.store.load_work_order('wo-3').record

        # poc_author claims MUTATING_PROBE lane with zero wait reason.
        self.assertIsNone(target_lane_reason(self.store, task_id, wo_poc, inflight_sessions=[], now=self.clock.now()))
        # dynamic_prober yields MUTATING_PROBE lane to ready Tier-0 closure work.
        yield_reason = target_lane_reason(self.store, task_id, wo_prober, inflight_sessions=[], now=self.clock.now())
        self.assertIsNotNone(yield_reason)
        self.assertIn('Yielding target_lane', yield_reason)
        # vuln_code_exec (LANE_NONE) is NOT blocked and runs in parallel!
        self.assertIsNone(target_lane_reason(self.store, task_id, wo_static, inflight_sessions=[], now=self.clock.now()))
        # Non-stopping guarantee: neither vuln_code_exec nor dynamic_prober was cancelled!
        self.assertEqual(self.store.load_work_order('wo-1').record.status, statuses.PENDING)
        self.assertEqual(self.store.load_work_order('wo-2').record.status, statuses.PENDING)

    def test_session_request_role_budgets_native_goal_finalization_and_82pct_metering_fix(self):
        # --- (A) Per-role SessionRequest defaults for dynamic_prober ---
        task_id = 'task-budgets'
        _seed_task(self.store, task_id)
        self.store.create_work_order(WorkOrder(
            'wo-dp', task_id, 'verify batch', ('ok',), 'dynamic_prober', status=statuses.RUNNING,
        ))
        self.store.create_session(Session(
            'sess-dp', 'wo-dp', task_id, 'expert', statuses.SESSION_RUNNING,
        ))
        prepare_agent(self.store, self.ids, 'sess-dp', 'dynamic_prober')

        with mock.patch.dict(os.environ, {}, clear=False):
            for k in (
                'PLUMB_EXPERT_SOFT_TIMEOUT_S', 'PLUMB_EXPERT_TIMEOUT_S',
                'PLUMB_EXPERT_MAX_TOOL_CALLS', 'PLUMB_EXPERT_MAX_LAB_OPS',
                'PLUMB_EXPERT_MAX_STAGNATION_TURNS',
            ):
                os.environ.pop(k, None)
            budgets = expert_execution_budgets(self.store, 'sess-dp', role='expert')
            self.assertEqual(budgets, {
                'soft_timeout_s': 900.0,
                'timeout_s': 1200.0,
                'max_tool_calls': 120,
                'max_lab_ops': 80,
                'max_stagnation_turns': 8,
            })

            kernel = KernelLoop(
                store=self.store,
                executor=_FakeExecutor(),
                lease_manager=LeaseManager(self.store, self.clock),
                evidence_store=self.evidence,
                clock=self.clock,
                ids=self.ids,
                mount=_fake_mount,
                product_id='prod-1',
            )
            sess_dir = self.root / 'sess-dp-dir'
            sess_dir.mkdir()
            tp_path = sess_dir / 'taskpack.json'
            tp_path.write_text('{}', encoding='utf-8')
            req = build_request(
                kernel, task_id, 'sess-dp', sess_dir, tp_path,
                prompt='probe', output_schema={'type': 'object'}, role='expert',
            )
            self.assertEqual(req.soft_timeout_s, 900.0)
            self.assertEqual(req.timeout_s, 1200.0)
            self.assertEqual(req.max_tool_calls, 120)
            self.assertEqual(req.max_lab_ops, 80)
            self.assertEqual(req.max_stagnation_turns, 8)

        # --- (B) NativeGoalRuntime graceful finalization on soft_timeout_s, max_lab_ops, max_stagnation_turns ---
        def make_native_request(**overrides):
            capability = CapabilityRequest(
                transport='app-server',
                features=FeatureSet(
                    required=('native_goal',),
                    parameters=(('native_goal_objective', 'Verify unauth RCE'),),
                ),
            )
            defaults = dict(
                task_id='task-ng',
                session_dir=str(self.root),
                taskpack_path=str(self.root / 'tp.json'),
                prompt='probe',
                output_schema={'type': 'object', 'required': ['work_order_id', 'status']},
                scope='authorized',
                role='expert',
                tool_profile='structured',
                allowed_read_roots=(str(self.root),),
                capability_request=capability,
                call_tool=lambda _name, _args, _cid: {'status': 'succeeded', 'stdout': 'ok'},
            )
            defaults.update(overrides)
            return SessionRequest(**defaults)

        policy = AppServerPolicy(initialize_timeout_s=1.0, rpc_timeout_s=1.0, max_starting=2)

        # (B1) soft_timeout_s triggers host_slice_budget_finalization + SLICE_BUDGET_FINAL_NOTE
        tr_soft = _FakeNativeGoalTransport()
        rt_soft = NativeGoalRuntime(tr_soft, make_native_request(soft_timeout_s=0.05), 'gpt-test', policy)
        rt_soft.state.thread_id = 'th-soft'
        rt_soft.goal_control.created = True
        rt_soft.soft_deadline = time.monotonic() - 1.0
        reason_soft = rt_soft._research_reason()
        self.assertEqual(reason_soft, 'host_slice_budget_finalization')
        rt_soft._finalize_delivery(reason_soft)
        turn_starts = [p for m, p, _w in tr_soft.sent_calls if m == 'turn/start']
        self.assertEqual(len(turn_starts), 1)
        self.assertIn(SLICE_BUDGET_FINAL_NOTE.strip(), turn_starts[0]['input'][0]['text'])

        # (B2) max_lab_ops soft-steers tool response and triggers host_slice_budget_finalization
        tr_lab = _FakeNativeGoalTransport()
        rt_lab = NativeGoalRuntime(tr_lab, make_native_request(max_lab_ops=2), 'gpt-test', policy)
        rt_lab.quiescing = False
        rt_lab.state.thread_id = 'th-lab'
        rt_lab.state.ensure_turn('turn-1')
        for idx in range(1, 4):
            answer_tool(rt_lab, {
                'id': f'rpc-{idx}',
                'method': 'item/tool/call',
                'params': {
                    'threadId': 'th-lab', 'turnId': 'turn-1', 'callId': f'c-{idx}',
                    'tool': 'plumb_lab_read', 'arguments': {'path': f'/a/{idx}'},
                },
            })
        third_reply = json.loads(tr_lab.written[-1]['result']['contentItems'][0]['text'])
        self.assertEqual(third_reply['status'], 'lab_op_budget_exhausted')
        self.assertEqual(rt_lab._research_reason(), 'host_slice_budget_finalization')

        # (B3) max_stagnation_turns triggers host_stagnation_finalization + STAGNATION_FINAL_NOTE
        tr_stag = _FakeNativeGoalTransport()
        rt_stag = NativeGoalRuntime(tr_stag, make_native_request(max_stagnation_turns=2), 'gpt-test', policy)
        rt_stag.state.thread_id = 'th-stag'
        rt_stag.goal_control.created = True
        for idx in (1, 2):
            tid = f'turn-s-{idx}'
            rt_stag.state.ensure_turn(tid)
            rt_stag.state.tools[tid].add(f'call-{idx}')
            rt_stag._observe_tool_outcome(tid, 'plumb_lab_run', {'command': 'curl /bad'}, {'status': 'failed', 'error': '500'}, False)
            rt_stag.state.notification({
                'method': 'turn/completed',
                'params': {
                    'threadId': 'th-stag', 'turnId': tid,
                    'turn': {'id': tid, 'status': 'completed', 'error': None, 'items': []},
                },
            })
        reason_stag = rt_stag._research_reason()
        self.assertEqual(reason_stag, 'host_stagnation_finalization')
        rt_stag._finalize_delivery(reason_stag)
        stag_turn_starts = [p for m, p, _w in tr_stag.sent_calls if m == 'turn/start']
        self.assertIn(STAGNATION_FINAL_NOTE.strip(), stag_turn_starts[0]['input'][0]['text'])

        # --- (C) 82% Metering Fix: completed turns + idle forced_shutdown=True keeps usage_complete=True! ---
        final_answer_json = json.dumps({'work_order_id': 'wo-1', 'status': 'complete'})
        raw_events = '\n'.join(json.dumps(ev) for ev in (
            {
                'method': 'thread/tokenUsage/updated',
                'params': {
                    'threadId': 'th-m', 'turnId': 'turn-1',
                    'tokenUsage': {
                        'total': {'inputTokens': 1000, 'cachedInputTokens': 200, 'outputTokens': 300},
                        'last': {'inputTokens': 1000, 'cachedInputTokens': 200, 'outputTokens': 300},
                    },
                },
            },
            {
                'method': 'turn/completed',
                'params': {
                    'threadId': 'th-m', 'turnId': 'turn-1',
                    'turn': {'id': 'turn-1', 'status': 'completed', 'error': None, 'items': []},
                },
            },
            {
                'method': 'thread/tokenUsage/updated',
                'params': {
                    'threadId': 'th-m', 'turnId': 'turn-2',
                    'tokenUsage': {
                        'total': {'inputTokens': 1500, 'cachedInputTokens': 300, 'outputTokens': 500},
                        'last': {'inputTokens': 500, 'cachedInputTokens': 100, 'outputTokens': 200},
                    },
                },
            },
            {
                'method': 'turn/completed',
                'params': {
                    'threadId': 'th-m', 'turnId': 'turn-2',
                    'turn': {
                        'id': 'turn-2', 'status': 'completed', 'error': None,
                        'items': [{
                            'type': 'agentMessage', 'id': 'msg-final', 'phase': None,
                            'text': final_answer_json,
                        }],
                    },
                },
            },
        )) + '\n'

        tr_meter = _FakeNativeGoalTransport(forced_shutdown=True, raw=raw_events)
        rt_meter = NativeGoalRuntime(tr_meter, make_native_request(), 'gpt-test', policy)
        rt_meter.state.thread_id = 'th-m'
        rt_meter.state.ensure_turn('turn-1')
        rt_meter.state.ensure_turn('turn-2')
        rt_meter.state.final_turn_id = 'turn-2'

        rt_meter._finalize_usage(stopped=None)
        self.assertTrue(rt_meter._confirmed_completed_usage(stopped=None))
        self.assertTrue(rt_meter._baseline_complete())
        self.assertTrue(rt_meter.state.usage_complete)
        self.assertFalse(rt_meter.state.usage_forced_shutdown_invalidated)

        result_ok = rt_meter.state.result(raw_events, stopped=None)
        self.assertTrue(result_ok.usage.complete)
        self.assertEqual(result_ok.usage.input_tokens, 1500)
        self.assertEqual(result_ok.usage.output_tokens, 500)
        self.assertEqual(result_ok.output, {'work_order_id': 'wo-1', 'status': 'complete'})

        # Contrast: if stopped='timeout' while forced_shutdown=True, usage IS invalidated.
        tr_bad = _FakeNativeGoalTransport(forced_shutdown=True, raw=raw_events)
        rt_bad = NativeGoalRuntime(tr_bad, make_native_request(), 'gpt-test', policy)
        rt_bad.state.thread_id = 'th-m'
        rt_bad.state.ensure_turn('turn-1')
        rt_bad.state.ensure_turn('turn-2')
        rt_bad.state.final_turn_id = 'turn-2'
        rt_bad._finalize_usage(stopped='timeout')
        self.assertFalse(rt_bad.state.usage_complete)
        self.assertTrue(rt_bad.state.usage_forced_shutdown_invalidated)

    def test_is_converged_vs_is_loop_halted_across_task_statuses(self):
        task_id = 'task-conv'
        _seed_task(self.store, task_id, status=statuses.RUNNING)
        self.store.create_work_order(WorkOrder('wo-1', task_id, 'work', ('ok',), 'vuln_code_exec'))
        self.assertFalse(is_converged(self.store, task_id))
        self.assertFalse(is_loop_halted(self.store, task_id))

        for halted_status in (
            statuses.CANCELLING,
            statuses.PAUSING,
            statuses.PAUSED,
            statuses.BLOCKED,
            statuses.FAILED,
            statuses.CANCELLED,
        ):
            stored = self.store.load_task(task_id)
            self.store.save_task(Stored(stored.record.with_status(halted_status), stored.revision))
            self.assertFalse(
                is_converged(self.store, task_id),
                f'is_converged must be False for {halted_status}',
            )
            self.assertTrue(
                is_loop_halted(self.store, task_id),
                f'is_loop_halted must be True for {halted_status}',
            )

        stored = self.store.load_task(task_id)
        self.store.save_task(Stored(stored.record.with_status(statuses.COMPLETED), stored.revision))
        self.assertTrue(is_converged(self.store, task_id))
        self.assertTrue(is_loop_halted(self.store, task_id))

    def test_package_static_audit_mixed_point_to_covs_and_refuted_to_covs(self):
        # Mix both point_to_covs (candidate) and refuted_to_covs (refuted) hits where
        # coverage_id hits a list and sub_item_id misses (tuple default) and vice-versa!
        ce_units = [
            'ce01-os-command-string', 'ce02-structured-command-argv',
            'ce03-external-program-delegate', 'ce04-native-code-eval',
            'ce05-expression-language', 'ce06-template-engine',
            'ce07-remote-code-loading', 'ce08-script-engine',
            'ce09-action-descriptor', 'ce10-job-or-scheduler',
            'ce11-plugin-loader', 'ce12-custom-dsl',
            'ce13-stateful-log-parser', 'ce14-web-server-map-helper',
            'ce15-configuration-dsl', 'ce16-recovery-script',
            'ce17-recursive-shell', 'ce18-encoding-normalization',
        ]
        rows = []
        for u in ce_units:
            if u == 'ce08-script-engine':
                # coverage_id differs from sub_item_id -> hits list on cov_id and default () on sub_item!
                rows.append({
                    'coverage_id': 'cov-ce08-hit',
                    'sub_item_id': u,
                    'result': 'candidate',
                    'class_state': 'script_eval',
                    'row_locator': 'src/ScriptRunner.java:88',
                    'class_reason': 'GroovyShell.evaluate on untrusted scriptText',
                    'evidence_refs': ['obs-1'],
                })
            elif u == 'ce01-os-command-string':
                # Refuted row hitting refuted_to_covs via cov_id (list) while sub_item misses (tuple)!
                rows.append({
                    'coverage_id': 'cov-ce01-refuted',
                    'sub_item_id': u,
                    'result': 'refuted',
                    'class_state': 'command_construct',
                    'row_locator': 'src/ExecHelper.java:42',
                    'class_reason': 'Fixed constant argv with no user input',
                    'evidence_refs': ['obs-1'],
                })
            else:
                rows.append({
                    'sub_item_id': u,
                    'result': 'not_applicable',
                    'class_state': 'other',
                    'row_locator': f'sweep:{u}',
                    'class_reason': f'No {u} primitive present',
                    'evidence_refs': ['obs-1'],
                })

        draft = {
            'expert_id': 'vuln_code_exec',
            'work_order_id': 'wo-ce-mix',
            'baseline_key': 'interfaces',
            'baseline_identifier': 'api_0001',
            'rows': rows,
            'candidates': [{
                'point_id': 'ce-groovy-01',
                'coverage_ids': ['cov-ce08-hit'],
                'expert_class_state': 'script_eval',
                'auth_precondition': 'none',
                'entry_point': '/api/groovy/run',
                'interface': {'method': 'POST', 'path_or_symbol': '/api/groovy/run', 'location': 'src/ScriptRunner.java:40'},
                'sink': {'location': 'src/ScriptRunner.java:88', 'type': 'GroovyShell.evaluate'},
                'controlled_inputs': [{'name': 'scriptText', 'request_part': 'json', 'request_locator': '"scriptText"', 'required': True}],
                'request_burp': 'POST /api/groovy/run HTTP/1.1\nHost: target\nContent-Type: application/json\n\n{"scriptText":"1+1"}\n',
                'execution_identity': {
                    'name': 'groovy', 'version': '3.0.9', 'dialect': 'GroovyShell', 'evidence_refs': ['obs-1'],
                    'interceptor_or_normalizer': {'location': 'src/ScriptRunner.java:60', 'state': 'none', 'evidence_refs': ['obs-1']},
                    'attribution': {
                        'engine_identity': 'src/ScriptRunner.java:12',
                        'engine_version': 'lib/groovy.jar:1',
                        'dialect_or_call_form': 'src/ScriptRunner.java:88',
                    },
                },
                'evidence_refs': ['obs-1'],
            }],
            'refuted_points': [{
                'point_id': 'ce-refuted-01',
                'coverage_ids': ['cov-ce01-refuted'],
                'expert_class_state': 'command_construct',
                'evidence_refs': ['obs-1'],
            }],
        }
        draft_path = self.root / 'mix_draft.json'
        out_dir = self.root / 'mix_out'
        draft_path.write_text(json.dumps(draft), encoding='utf-8')

        proc = subprocess.run(
            [sys.executable, str(PACKAGE_STATIC_SCRIPT), '--draft', str(draft_path), '--out-dir', str(out_dir)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f'package_static_audit failed: {proc.stderr}')
        outcome = json.loads(proc.stdout)
        self.assertTrue(outcome['ok'])
        self.assertEqual(outcome['candidate_point_count'], 1)
        matrix_text = (out_dir / 'coverage_matrix.csv').read_text(encoding='utf-8')
        self.assertIn('ce-groovy-01', matrix_text)
        self.assertIn('ce-refuted-01', matrix_text)
        self.assertTrue((out_dir / 'points' / 'ce-groovy-01' / 'point.json').is_file())

    def test_constrained_report_filters_optional_completed_prereqs_and_hides_stale_after_resume(self):
        task_id = 'task-constrained'
        _seed_task(self.store, task_id, status=statuses.BLOCKED)
        self.store.create_work_order(WorkOrder(
            'wo-done', task_id, 'completed consumer', ('ok',), 'extractor', status=statuses.COMPLETED,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-blocked', task_id, 'blocked consumer', ('ok',), 'dynamic_prober', status=statuses.BLOCKED,
        ))

        # 1. Optional degraded-progress cfr prerequisite -> MUST be ignored.
        self.repo.save('prerequisite_requests', 'prereq-cfr-opt', {
            'request_id': 'prereq-cfr-opt',
            'task_id': task_id,
            'consumer_work_order_id': 'wo-blocked',
            'action_kind': 'cfr_decompile',
            'status': 'blocked',
            'optional_for_degraded_progress': True,
            'resume_condition': 'Install optional CFR decompiler',
        }, 0)
        # 2. Completed-consumer cfr prerequisite -> MUST be ignored.
        self.repo.save('prerequisite_requests', 'prereq-cfr-done', {
            'request_id': 'prereq-cfr-done',
            'task_id': task_id,
            'consumer_work_order_id': 'wo-done',
            'action_kind': 'cfr_decompile',
            'status': 'blocked',
            'resume_condition': 'Install CFR for already-completed extractor',
        }, 0)
        # 3. Genuine active blocker -> MUST be included.
        self.repo.save('prerequisite_requests', 'prereq-real', {
            'request_id': 'prereq-real',
            'task_id': task_id,
            'consumer_work_order_id': 'wo-blocked',
            'action_kind': 'auth_seed',
            'status': 'blocked',
            'resume_condition': 'Provide target admin credentials',
        }, 0)

        with self.store.transaction() as tx:
            info = _maybe_materialize_constrained_report(
                tx,
                self.ids,
                task_id,
                {'port_packets': [], 'open_items': ['Need credentials'], 'vuln_ledger': []},
            )
        self.assertIsNotNone(info)
        self.assertEqual(info['resume_conditions'], ['Provide target admin credentials'])
        self.assertTrue(Path(info['report_path']).is_file())
        self.assertTrue(Path(info['continuation_contract_path']).is_file())

        # Visible in public_summary while blocked.
        summary_before = research_summary(self.store, task_id)
        self.assertIn('constrained_report', summary_before)
        self.assertEqual(
            summary_before['constrained_report']['resume_conditions'],
            ['Provide target admin credentials'],
        )

        # After a recovery(resumed=True) event, stale constrained_report MUST be hidden!
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_id,
            'kind': 'recovery',
            'resumed': True,
            'cleanup_confirmed': True,
            'simulation': True,
        })
        summary_after = research_summary(self.store, task_id)
        self.assertNotIn('constrained_report', summary_after)


class TestGroup6HardeningAuditRegressions(unittest.TestCase):
    """Explicit regression guards for all C1-C6 and M1-M5 cross-workstream audit fixes."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = Repository(self.root / 'store.db')
        self.addCleanup(self.repo.close)
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()
        self.clock = ManualClock(datetime(2026, 12, 8, 12, 0, 0).timestamp())

    def test_c1_tool_specs_and_host_tools_share_exact_lab_run_cleanup_paths_schema(self):
        from plumb.contracts.host_tools import tool_specs
        from plumb.executor.tool_contracts import schema_shape
        from plumb.service.tool_runtime import HostTools

        _seed_task(self.store, 'task-c1')
        work = WorkOrder('wo-c1', 'task-c1', 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING)
        self.store.create_work_order(work)
        session = Session('sess-c1', 'wo-c1', 'task-c1', 'expert', statuses.SESSION_RUNNING)
        self.store.create_session(session)

        grant = {
            'task_id': 'task-c1',
            'services': [],
            'node': {'node_id': 'lab', 'allow_setup': True, 'host': '127.0.0.1', 'port': 22, 'remote_root': '/tmp/lab'},
            'environment_workflow': 1,
            'owner': 'owner1234567890',
        }
        canonical = {spec['name']: spec['inputSchema'] for spec in tool_specs(grant)}
        self.assertIn('plumb_lab_run', canonical)
        self.assertIn('cleanup_paths', canonical['plumb_lab_run']['properties'])

        host = HostTools(
            SimpleNamespace(compute={}, workspace=None),
            self.store, self.evidence, self.ids,
            lab=SimpleNamespace(authorization=lambda _t: grant),
        )
        runtime_specs = {spec['name']: spec['inputSchema'] for spec in host._specs(grant, work, session)}
        self.assertEqual(canonical['plumb_lab_run'], runtime_specs['plumb_lab_run'])
        self.assertEqual(
            schema_shape(canonical['plumb_lab_run']),
            schema_shape(runtime_specs['plumb_lab_run']),
        )

    def test_c2_and_m1_quota_classification_runtime_failures_and_no_false_positives(self):
        from plumb.executor.app_server_state import TurnState

        # M1: target paths mentioning /api/billing or credit_card.py must NOT trip quota exhaustion.
        for benign_msg, benign_diag in (
            ("File not found: /app/src/api/billing/invoice.py", {'error_kind': 'executor_error'}),
            ("Error reading credit_card.py in workspace", {'error_kind': 'executor_error'}),
            ("tool failed on billing endpoint", {'error_kind': 'repeated_invalid_tool_arguments'}),
            ("credit check timeout", {'error_kind': 'command_timeout'}),
        ):
            self.assertFalse(
                is_quota_exhausted(benign_msg, benign_diag),
                f'Benign message falsely tripped quota circuit: {benign_msg}',
            )

        # C2a: app_server_state classifies quota exhaustion as provider_quota_exhausted.
        from plumb.executor.codex import CodexError
        req = SessionRequest(
            task_id='task-c2', session_dir=str(self.root), taskpack_path=str(self.root / 'tp.json'),
            prompt='probe', scope='prod', allowed_read_roots=(str(self.root),),
        )
        ts = TurnState(req)
        ts.completed = {
            'id': 't-1',
            'status': 'failed',
            'error': {
                'message': 'rate limit exceeded: 已超过模型使用上限，可等待2026-12-09重置',
                'codexErrorInfo': 'rateLimitExceeded',
            },
        }
        with self.assertRaises(CodexError) as ctx:
            ts.result('')
        self.assertEqual(ctx.exception.diagnostics['error_kind'], ERROR_KIND_QUOTA_EXHAUSTED)

        # C2b: runtime_failures.record_failure classifies quota exhaustion, opens circuit, preserves provider_error.
        _seed_task(self.store, 'task-c2')
        self.store.create_work_order(WorkOrder(
            'wo-c2', 'task-c2', 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING, attempts=1,
        ))
        self.store.create_session(Session(
            'sess-c2', 'wo-c2', 'task-c2', 'expert', statuses.SESSION_RUNNING, provider_id='custom',
        ))
        err = ExecutorError(
            'Codex app-server failed during native-goal/stream: rate limit exceeded: 已超过模型使用上限，可等待2026-12-09重置',
            cleanup_confirmed=True,
            diagnostics={
                'provider_error': {
                    'message': '已超过模型使用上限，可等待2026-12-09重置',
                    'codexErrorInfo': 'rateLimitExceeded',
                },
            },
        )
        with self.store.transaction() as tx:
            failure = record_failure(tx, tx.load_session('sess-c2').record, err, self.clock.now())
        self.assertEqual(failure['error_kind'], ERROR_KIND_QUOTA_EXHAUSTED)
        self.assertEqual(failure['provider_id'], 'custom')
        self.assertIsNotNone(failure['provider_error'])
        self.assertIsNotNone(failure['quota_exhausted_until'])
        self.assertIsNotNone(quota_circuit_status(self.store, 'custom', self.clock.now() + 10.0))

    def test_c3_continue_paused_task_clears_quota_circuit_and_deduplicates_auto_verify(self):
        from plumb.service.facade import build_service

        svc = build_service(
            db_path=self.root / 'c3.db',
            evidence_root=self.root / 'c3_ev',
            executor=SimpleNamespace(),
            product_id='prod-c3',
            clock=self.clock,
        )
        self.addCleanup(svc.shutdown_worker)
        task_id = 'task-c3'
        _seed_task(svc._store, task_id, status=statuses.PAUSED)
        now = self.clock.now()
        record_quota_exhaustion(
            svc._store, 'custom', now=now, until=now + 7200.0, reason='已超过模型使用上限',
        )
        for wid in ('wo-dup-1', 'wo-dup-2'):
            svc._store.create_work_order(WorkOrder(
                wid, task_id, 'verify', ('ok',), 'dynamic_prober',
                status=statuses.BLOCKED, research_stage='dag:1:auto_verify',
                port_bindings={'unverified_vuln_keys': ['vuln_code_exec:k1'], 'batch_keys_digest': 'digest-k1'},
            ))
        self.assertIsNotNone(quota_circuit_status(svc._store, 'custom', now + 10.0))

        self.clock.advance(10.0)
        svc._continue_paused_locked(task_id)

        self.assertIsNone(quota_circuit_status(svc._store, 'custom', self.clock.now()))
        self.assertEqual(svc._store.load_task(task_id).record.status, statuses.RUNNING)
        cancelled = [
            row.record.work_order_id for row in svc._store.list_work_orders(task_id)
            if row.record.status == statuses.CANCELLED
        ]
        self.assertEqual(cancelled, ['wo-dup-2'])

    def test_c4_session_guard_runs_background_heartbeat_for_lead_sessions(self):
        from unittest.mock import patch
        import plumb.kernel.loop as loop_mod

        _seed_task(self.store, 'task-c4')
        lease = LeaseManager(self.store, self.clock, ttl_s=300.0)
        self.store.create_session(Session(
            'lead-c4', 'lead-c4', 'task-c4', 'lead', statuses.SESSION_RUNNING,
        ))
        stored_lead = lease.grant(self.store.load_session('lead-c4'), owner='lead:task-c4')
        kernel = KernelLoop(
            store=self.store, executor=SimpleNamespace(), lease_manager=lease,
            evidence_store=self.evidence, clock=self.clock, ids=self.ids,
            mount=lambda _p: {'experts': []}, product_id='prod-c4',
        )
        heartbeats = []
        orig_hb = lease.heartbeat
        def _record_hb(sess, *, store=None):
            heartbeats.append(sess.record.session_id)
            return orig_hb(sess, store=store)

        with patch.object(loop_mod, 'HEARTBEAT_INTERVAL_S', 0.02), \
             patch.object(lease, 'heartbeat', side_effect=_record_hb):
            with kernel.session_guard(None, stored_lead.record):
                time.sleep(0.08)
        self.assertGreaterEqual(len(heartbeats), 1)
        self.assertEqual(heartbeats[0], 'lead-c4')

    def test_c5_quota_pause_uses_pausing_when_sibling_active_and_paused_when_idle(self):
        from plumb.workflow.conductor.loop import ConductorLoop

        task_id = 'task-c5'
        _seed_task(self.store, task_id, status=statuses.RUNNING)
        self.store.create_work_order(WorkOrder(
            'wo-sib', task_id, 'sibling', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1,
        ))
        self.store.create_session(Session(
            'sess-sib', 'wo-sib', task_id, 'expert', statuses.SESSION_RUNNING,
        ))
        conductor = ConductorLoop(
            store=self.store,
            executor=SimpleNamespace(),
            kernel_loop=SimpleNamespace(
                _clock=self.clock, _ids=self.ids, _evidence=self.evidence,
                scheduling=SimpleNamespace(provider_id='custom'),
            ),
            ids=self.ids,
            mount=lambda _p: {'experts': []},
            product_id='prod-c5',
        )
        # With an active sibling session, quota exhaustion MUST hold PAUSING (never jump straight to PAUSED).
        paused = conductor._check_and_pause_on_quota_exhaustion(
            task_id, reason='已超过模型使用上限，可等待2026-12-09重置',
        )
        self.assertTrue(paused)
        self.assertEqual(self.store.load_task(task_id).record.status, statuses.PAUSING)

        # Once idle (no running sessions/uncleaned ops), quota exhaustion atomically settles to PAUSED.
        task_idle = 'task-c5-idle'
        _seed_task(self.store, task_idle, status=statuses.RUNNING)
        paused_idle = conductor._check_and_pause_on_quota_exhaustion(
            task_idle, reason='已超过模型使用上限，可等待2026-12-09重置',
        )
        self.assertTrue(paused_idle)
        self.assertEqual(self.store.load_task(task_idle).record.status, statuses.PAUSED)

    def test_c6_native_goal_cleanup_failure_never_prematurely_releases_or_converges(self):
        from plumb.kernel.execution import finish_stopped_task

        task_id = 'task-c6'
        _seed_task(self.store, task_id, status=statuses.RUNNING)
        self.store.create_work_order(WorkOrder(
            'wo-c6', task_id, 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING, attempts=1,
        ))
        lease = LeaseManager(self.store, self.clock)
        self.store.create_session(Session(
            'sess-c6', 'wo-c6', task_id, 'expert', statuses.SESSION_RUNNING,
        ))
        lease.grant(self.store.load_session('sess-c6'), owner='round:task-c6')

        # Write finished(cleanup_confirmed=True) + native-goal(cleanup_confirmed=False).
        rt = SessionRuntime(self.evidence, task_id, 'sess-c6')
        rt.append({'phase': 'finished', 'cleanup_confirmed': True})
        rt.append({'phase': 'native-goal', 'cleanup_confirmed': False, 'reason': 'goal pause failed'})
        # SessionRuntime.cleanup_receipt MUST NOT report cleanup_confirmed=True!
        receipt = rt.cleanup_receipt()
        self.assertFalse(receipt['cleanup_confirmed'])

        # settle_failed_session MUST NOT early-release session on native_goal_cleanup.
        err = ExecutorError(
            'Native goal pause failed.',
            cleanup_confirmed=False,
            diagnostics={'error_kind': 'native_goal_cleanup', 'local_process_cleanup_confirmed': True},
        )
        with self.store.transaction() as tx:
            stored_sess = tx.load_session('sess-c6')
            failure = record_failure(tx, stored_sess.record, err, self.clock.now())
            settle_failed_session(tx, stored_sess, err, failure)
            finish_stopped_task(tx, task_id)
        self.assertEqual(self.store.load_task(task_id).record.status, statuses.CANCELLING)
        self.assertEqual(self.store.load_session('sess-c6').record.status, statuses.SESSION_RUNNING)

    def test_m2_publish_stream_monotonic_seq_across_host_output_interleaving(self):
        rt = SessionRuntime(self.evidence, 'task-m2', 'sess-m2')
        rt.publish_stream({'phase': 'stream-1', 'kind': 'delta', 'text': 'a'})
        # Interleave 5 host-output frames -> advances internal seq to 6.
        for idx in range(5):
            rt.publish_stream({'phase': 'host-output', 'kind': 'host_output', 'text': f'h{idx}'})
        # Subsequent EventPublisher stream-2..stream-5 MUST get monotonic seq 7..10, never dropped!
        for n in (2, 3, 4, 5):
            rt.publish_stream({'phase': f'stream-{n}', 'kind': 'delta', 'text': f'm{n}'})

        frames, cursors = stream_frames(self.evidence, 'task-m2', {})
        self.assertEqual(len(frames), 10)
        seqs = [f['seq'] for f in frames]
        self.assertEqual(seqs, list(range(1, 11)))
        self.assertEqual(cursors.get('sess-m2'), 10)
        self.assertEqual([f['text'] for f in frames if f['kind'] == 'delta'], ['a', 'm2', 'm3', 'm4', 'm5'])

    def test_m3_cleanup_paths_forces_shared_or_unknown_and_disables_source_read(self):
        from plumb.service.lab_effects import effect_for_operation, operation_effect

        eff_arg = operation_effect(
            'plumb_lab_run',
            {'command': 'cat /etc/hostname', 'cleanup_paths': ['/tmp/target.config']},
        )
        self.assertEqual(eff_arg.classification, SHARED_OR_UNKNOWN)
        self.assertTrue(eff_arg.requires_exclusive_node)

        eff_op = effect_for_operation(
            'run',
            {'command': 'cat /etc/hostname', 'cleanup_paths': ['/tmp/target.config']},
        )
        self.assertEqual(eff_op.classification, SHARED_OR_UNKNOWN)

    def test_m4_auto_verify_advances_past_exhausted_first_batch_to_later_candidates(self):
        task_id = 'task-m4'
        _seed_task(self.store, task_id, product_id='prod-m4')
        register_dag_research(
            store=self.store, evidence=self.evidence, ids=self.ids, task_id=task_id,
            has_deployment=True, bootstrap=False, streaming_dynamic_verification=True,
        )
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-dep',
            artifacts=[], capabilities=[CAP_HTTP_REACHABLE],
            summary_meta={'instance_id': 'inst-1'}, status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.record_static_candidates(
            self.store, task_id=task_id, product_id='prod-m4',
            source_expert_id='vuln_code_exec',
            point_ids=['p01', 'p02', 'p03', 'p04', 'p05'],
            delivery_id='del-m4',
        )
        now = self.clock.now()
        # Exhaust first batch [p01, p02, p03] twice (non-systemic target crash).
        for attempt in range(2):
            wid = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_id, now=now + attempt)
            self.assertIsNotNone(wid)
            stored = self.store.load_work_order(wid)
            self.store.save_work_order(Stored(
                replace(stored.record, status=statuses.BLOCKED, wait_reason=f'target crash {attempt}'),
                stored.revision,
            ))
            VulnLedgerReducer.rollback_verifying(self.store, task_id, wid, reason='target crash')

        # 3rd call MUST skip exhausted [p01, p02, p03] and dispatch [p04, p05] instead of starving!
        wid_next = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_id, now=now + 3)
        self.assertIsNotNone(wid_next)
        next_keys = self.store.load_work_order(wid_next).record.port_bindings.get('unverified_vuln_keys')
        self.assertEqual(next_keys, ['vuln_code_exec:p04', 'vuln_code_exec:p05'])

    def test_m5_transcript_copy_on_write_prevents_torn_reads_on_existing_snapshots(self):
        transcript = Transcript()
        transcript.frame({
            'session_id': 'sess-m5', 'seq': 1, 'kind': 'message', 'event': 'delta',
            'item_id': 'item-1', 'text': 'hello', 'wall': 10.0,
        })
        snap1 = transcript.visible()
        self.assertEqual(len(snap1), 1)
        entry_before = snap1[0]
        self.assertEqual(entry_before.text, 'hello')
        v1 = entry_before.version

        # Subsequent frame updates replace the entry via copy-on-write, leaving snap1 untouched!
        transcript.frame({
            'session_id': 'sess-m5', 'seq': 2, 'kind': 'message', 'event': 'delta',
            'item_id': 'item-1', 'text': ' world', 'wall': 11.0,
        })
        self.assertEqual(entry_before.text, 'hello')
        self.assertEqual(entry_before.version, v1)
        snap2 = transcript.visible()
        self.assertEqual(snap2[0].text, 'hello world')
        self.assertGreater(snap2[0].version, v1)
        self.assertFalse(hasattr(transcript, 'dirty_keys'))


if __name__ == '__main__':
    unittest.main()
