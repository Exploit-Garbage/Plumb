"""Regression tests for stale provider quota circuit-breaker recovery across tasks and dialogues."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

from plumb.cli.terminal_chat import ChatController
from plumb.contracts.authorization import Authorization
from plumb.contracts.budget import Budget
from plumb.contracts.executor import SessionResult, UsageRecord
from plumb.contracts.io_registry import PortType
from plumb.contracts.provider_error import ERROR_KIND_QUOTA_EXHAUSTED
from plumb.contracts.scheduling import SchedulingPolicy
from plumb.executor.base import ExecutorError
from plumb.kernel import (
    IdSequencer,
    KernelLoop,
    KernelStore,
    LeaseManager,
    ManualClock,
    statuses,
)
from plumb.kernel.port_bus import CAP_HTTP_REACHABLE, PACKET_ACCEPTED, publish_packet
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.runtime_failures import record_failure, retry_state, settle_failed_session
from plumb.kernel.store import Stored
from plumb.kernel.vuln_ledger import VulnLedgerReducer
from plumb.persistence.dialogue_runtime import settle_runtime
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.provider_cooldown import (
    COLLECTION as COOLDOWN_COLLECTION,
    admission_reason,
    has_quota_circuit,
    quota_circuit_status,
    record_cooldown,
    record_quota_exhaustion,
)
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import SessionRuntime
from plumb.service.dialogue_runtime import _provider_fault
from plumb.service.facade import build_service
from plumb.service.operations import doctor
from plumb.workflow.conductor import ConductorLoop, PlanRoundResult
from plumb.workflow.dag_engine import maybe_auto_dispatch_dynamic_prober, register_dag_research


def _fake_mount(product_id: str = '') -> dict:
    _ = product_id
    return {
        'experts': [
            {
                'expert_id': 'conductor',
                'role': 'lead',
                'tools': [],
                'must_read': [],
                'policy': {'budget': {'max_rounds': 10}},
            },
            {
                'expert_id': 'vuln_code_exec',
                'role': 'expert',
                'tools': [],
                'must_read': [],
                'policy': {'budget': {'max_rounds': 10}},
            },
            {
                'expert_id': 'dynamic_prober',
                'role': 'expert',
                'tools': [],
                'must_read': [],
                'policy': {'budget': {'max_rounds': 10}},
            },
        ],
    }


class _StubRuntimeConfig:
    def __init__(self, provider_id: str = 'provider-a'):
        self._provider_id = provider_id
        self.research = {}
        self.host_tools = {}
        self.remote_nodes = {}
        self.services = {}

    def scheduling_policy(self) -> SchedulingPolicy:
        return SchedulingPolicy(
            max_inflight=4,
            max_inflight_per_task=4,
            provider_id=self._provider_id,
            provider_max_inflight=4,
        )


class _DummyExecutor:
    runtime_protocol = 'executor/v1'
    supports_host_tools = False

    def __init__(self, handler=None):
        self.calls = 0
        self._handler = handler

    def run(self, request):
        self.calls += 1
        if self._handler is not None:
            return self._handler(request, self.calls)
        return SessionResult(
            task_id=request.task_id,
            output={'progress_narrative': 'ok', 'next_work_orders': [], 'stop_recommendation': True},
            usage=UsageRecord(input_tokens=10, output_tokens=10, complete=True),
        )


class TestProviderQuotaCircuitRecovery(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.clock = ManualClock(datetime(2026, 12, 21, 19, 0, 0).timestamp())

    def _build_service(self, *, provider_id: str = 'provider-a', executor=None):
        exec_obj = executor or _DummyExecutor()
        svc = build_service(
            db_path=self.root / 'plumb.db',
            evidence_root=self.root / 'evidence',
            executor=exec_obj,
            product_id='prod-test',
            mount=_fake_mount,
            clock=self.clock,
        )
        svc._kernel.scheduling = _StubRuntimeConfig(provider_id).scheduling_policy()
        svc._scheduler.scheduling = svc._kernel.scheduling
        self.addCleanup(svc.shutdown_worker)
        return svc

    def _seed_stale_quota(
        self,
        store: KernelStore,
        provider_id: str = 'provider-a',
        *,
        source_task_id: str | None = 'task-old',
        source_session_id: str | None = 'sess-old',
        reason: str = '已超过模型使用上限，可等待2026-12-22重置',
        until: float | None = None,
        now: float | None = None,
    ) -> float:
        ts = self.clock.now() if now is None else now
        target_until = (
            datetime(2026, 12, 22, 0, 5, 0).timestamp() if until is None else until
        )
        with store.transaction() as tx:
            return record_quota_exhaustion(
                tx,
                provider_id,
                now=ts,
                until=target_until,
                reason=reason,
                source_task_id=source_task_id,
                source_session_id=source_session_id,
            )

    def test_new_task_start_clears_stale_quota_circuit_even_after_history_cleanup(self):
        executor = _DummyExecutor()
        svc = self._build_service(provider_id='provider-a', executor=executor)
        now = self.clock.now()

        # Simulate a stale quota circuit persisted from an earlier deleted task (plus RPM cooldown metadata),
        # and an unrelated provider's circuit that must remain intact.
        with svc._store.transaction() as tx:
            record_cooldown(tx, 'provider-a', now - 100.0, 10.0, 'sess-rpm')
            record_quota_exhaustion(
                tx,
                'provider-a',
                now=now - 60.0,
                until=datetime(2026, 12, 22, 0, 5, 0).timestamp(),
                reason='已超过模型使用上限，可等待2026-12-22重置',
                source_task_id='task-deleted',
                source_session_id='sess-deleted',
            )
            record_quota_exhaustion(
                tx,
                'provider-b',
                now=now - 60.0,
                until=datetime(2026, 12, 22, 0, 5, 0).timestamp(),
                reason='other provider exhausted',
                source_task_id='task-other',
            )

        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-a', now))
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-b', now))

        # Starting a brand-new task after quota expansion clears provider-a's stale quota circuit
        # while preserving provider-b's circuit and provider-a's adaptive_capacity metadata.
        started = svc.start(scope='test-scope', goal='audit target', read_roots=(str(self.root),))
        self.assertEqual(started['status'], statuses.RUNNING)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))
        self.assertFalse(has_quota_circuit(svc._store, 'provider-a'))
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-b', now))
        stored_a = svc._store._repo.load(COOLDOWN_COLLECTION, 'provider-a')[0]
        self.assertIn('adaptive_capacity', stored_a)

        # Also verify legacy rows without quota_source_task_id are cleared by start_goal / start_debug_expert.
        with svc._store.transaction() as tx:
            tx._repo.save(
                COOLDOWN_COLLECTION,
                'provider-a',
                {
                    'provider_id': 'provider-a',
                    'cooldown_until': 0,
                    'pace_until': 0,
                    'next_admission_at': 0,
                    'quota_exhausted_until': datetime(2026, 12, 22, 0, 5, 0).timestamp(),
                    'quota_reason': '已超过模型使用上限，可等待2026-12-22重置',
                    'quota_recorded_at': now - 30.0,
                    'updated_at': now - 30.0,
                },
                tx._repo.load(COOLDOWN_COLLECTION, 'provider-a')[1],
            )
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-a', now))
        svc.start_goal(scope='test-scope', goal='verify goal', read_roots=(str(self.root),))
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        self._seed_stale_quota(svc._store, 'provider-a')
        svc.start_debug_expert(
            expert_id='vuln_code_exec',
            prompt='inspect target',
            scope='test-scope',
            read_roots=(str(self.root),),
        )
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

    def test_new_task_probes_live_and_reopens_circuit_if_provider_still_exhausted(self):
        svc = self._build_service(provider_id='provider-a')
        t0 = self.clock.now()
        self._seed_stale_quota(
            svc._store,
            'provider-a',
            source_task_id='task-old',
            source_session_id='sess-old',
            reason='已超过模型使用上限，可等待2026-12-22重置',
            now=t0,
        )

        self.clock.advance(120.0)
        t1 = self.clock.now()
        started = svc.start(scope='test-scope', goal='second run', read_roots=(str(self.root),))
        task_id = started['task_id']
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', t1))

        # Live provider still returns quota exhaustion -> Conductor probes once, records fresh provenance, and pauses.
        fresh_reason = '已超过模型使用上限，可等待2026-12-23重置'
        lead_sid = 'sess-fresh-lead'
        svc._store.create_session(Session(lead_sid, '', task_id, 'lead', statuses.SESSION_BLOCKED, provider_id='provider-a'))
        SessionRuntime(svc._evidence, task_id, lead_sid).append({'phase': 'finished', 'cleanup_confirmed': True})
        svc._store._repo.save(
            'runtime_failures',
            lead_sid,
            {
                'task_id': task_id,
                'session_id': lead_sid,
                'work_order_id': None,
                'expert_id': 'conductor',
                'provider_id': 'provider-a',
                'error_kind': ERROR_KIND_QUOTA_EXHAUSTED,
                'reason': fresh_reason,
                'cleanup_confirmed': True,
                'created_at': t1,
            },
            0,
        )

        attempts = []

        def fake_plan_attempt(*_args, **_kwargs):
            attempts.append(1)
            return PlanRoundResult(lead_sid, execution_failed=True, reason=fresh_reason)

        with mock.patch.object(svc._conductor, '_plan_attempt', side_effect=fake_plan_attempt):
            outcome = svc._conductor.plan_round(task_id)

        self.assertEqual(len(attempts), 1)
        self.assertTrue(outcome.interrupted)
        self.assertEqual(svc._store.load_task(task_id).record.status, statuses.PAUSED)
        circuit = quota_circuit_status(svc._store, 'provider-a', t1)
        self.assertIsNotNone(circuit)
        self.assertEqual(circuit['source_task_id'], task_id)
        self.assertEqual(circuit['source_session_id'], lead_sid)
        self.assertEqual(circuit['recorded_at'], t1)
        self.assertEqual(circuit['quota_exhausted_until'], datetime(2026, 12, 23, 0, 5, 0).timestamp())

    def test_conductor_shared_circuit_preserves_timestamp_and_clears_orphaned_or_terminal_circuit(self):
        svc = self._build_service(provider_id='provider-a')
        t0 = self.clock.now()

        # Two tasks exist; task_a hits quota at t0 and pauses (still non-terminal).
        svc._store.create_task(Task('task-a', 'prod-test', 'goal a', 'scope', 'simulation_only', status=statuses.PAUSED))
        svc._store.create_task(Task('task-b', 'prod-test', 'goal b', 'scope', 'simulation_only', status=statuses.RUNNING))
        self._seed_stale_quota(
            svc._store,
            'provider-a',
            source_task_id='task-a',
            source_session_id='sess-a',
            now=t0,
        )

        # Concurrently running task-b sees task-a's active shared circuit at t0+60s:
        # task-b pauses, AND provider_cooldowns.quota_recorded_at / source_task_id MUST NOT be overwritten!
        self.clock.advance(60.0)
        paused_b = svc._conductor._check_and_pause_on_quota_exhaustion('task-b')
        self.assertIsNotNone(paused_b)
        self.assertEqual(svc._store.load_task('task-b').record.status, statuses.PAUSED)
        circuit_after_b = quota_circuit_status(svc._store, 'provider-a', self.clock.now())
        self.assertIsNotNone(circuit_after_b)
        self.assertEqual(circuit_after_b['recorded_at'], t0)
        self.assertEqual(circuit_after_b['source_task_id'], 'task-a')
        self.assertEqual(circuit_after_b['source_session_id'], 'sess-a')
        paused_events_b = svc._store.list_events('task-b', kinds=('provider_quota_paused',))
        self.assertEqual(len(paused_events_b), 1)
        self.assertTrue(paused_events_b[0].get('from_shared_circuit'))

        # Case 2: Source task was explicitly stopped (terminal CANCELLED) -> orphaned circuit is cleared for task-c!
        loaded_a = svc._store.load_task('task-a')
        svc._store.save_task(Stored(loaded_a.record.with_status(statuses.CANCELLED), loaded_a.revision))
        svc._store.create_task(Task('task-c', 'prod-test', 'goal c', 'scope', 'simulation_only', status=statuses.RUNNING))
        self.assertIsNone(svc._conductor._check_and_pause_on_quota_exhaustion('task-c'))
        self.assertEqual(svc._store.load_task('task-c').record.status, statuses.RUNNING)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', self.clock.now()))

        # Case 3: Source task was deleted from SQLite (history cleanup leaving provider_cooldowns behind) -> cleared!
        self._seed_stale_quota(
            svc._store,
            'provider-a',
            source_task_id='task-purged-from-db',
            source_session_id='sess-purged',
            now=self.clock.now(),
        )
        self.assertIsNone(svc._conductor._check_and_pause_on_quota_exhaustion('task-c'))
        self.assertEqual(svc._store.load_task('task-c').record.status, statuses.RUNNING)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', self.clock.now()))

    def test_dialogue_admission_formatting_post_retry_resume_and_completion_clear_circuit(self):
        svc = self._build_service(provider_id='provider-a')
        now = self.clock.now()
        self._seed_stale_quota(svc._store, 'provider-a', now=now)

        # admission_reason formats quota reset time cleanly (YYYY-MM-DD HH:MM:SS), not raw float epoch.
        reason_text = admission_reason(svc._store, 'provider-a', now)
        self.assertIsNotNone(reason_text)
        self.assertIn('2026-12-22 00:05:00', reason_text)
        self.assertNotIn(str(datetime(2026, 12, 22, 0, 5, 0).timestamp()), reason_text)

        # User sends a fresh conversation message after expanding quota -> clears stale circuit!
        conv = svc.new_conversation(title='chat after topup')
        msg = svc.post_message(conv['conversation_id'], '请开始分析代码')
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        # Dialogue turn hits real quota exhaustion -> _provider_fault records fresh circuit.
        runtime = {
            'turn_id': 'turn-1',
            'conversation_id': conv['conversation_id'],
            'task_id': None,
            'provider_id': 'provider-a',
        }
        err = ExecutorError(
            'rate limit exceeded: 已超过模型使用上限，可等待2026-12-22重置',
            cleanup_confirmed=True,
            diagnostics={
                'provider_error': {
                    'message': '已超过模型使用上限，可等待2026-12-22重置',
                    'codexErrorInfo': 'rateLimitExceeded',
                },
            },
        )
        _provider_fault(svc, runtime, err)
        circuit = quota_circuit_status(svc._store, 'provider-a', now)
        self.assertIsNotNone(circuit)
        self.assertEqual(circuit['source_session_id'], 'turn-1')

        # Retrying the failed message clears the circuit so retry probes live.
        stored_msg, rev = svc._store._repo.load('conversation_messages', msg['message_id'])
        svc._store._repo.save(
            'conversation_messages',
            msg['message_id'],
            {**stored_msg, 'routing_state': 'reply_failed', 'reply_status': 'failed'},
            rev,
        )
        svc.retry_message(conv['conversation_id'], msg['message_id'])
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        # ChatController.resume_pending_reply also clears any stale quota circuit before polling.
        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        terminal = SimpleNamespace(_service=lambda: svc)
        chat = ChatController(terminal)
        chat.conversation = {'conversation_id': conv['conversation_id'], 'task_id': None, 'messages': []}
        with mock.patch.object(chat.dialogue, 'poll'):
            chat.resume_pending_reply()
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        # Successful dialogue turn completion (settle_runtime) clears any active quota circuit.
        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        agent_id = 'agent-dlg-1'
        svc._store._repo.save(
            'conversation_agents',
            agent_id,
            {
                'agent_id': agent_id,
                'conversation_id': conv['conversation_id'],
                'active_dialogue_turn_id': 'turn-2',
            },
            0,
        )
        rt_body = {
            'turn_id': 'turn-2',
            'conversation_id': conv['conversation_id'],
            'task_id': None,
            'product_id': 'prod-test',
            'reply_id': 'reply-2',
            'message_ids': [msg['message_id']],
            'agent_id': agent_id,
            'agent_collection': 'conversation_agents',
            'provider_id': 'provider-a',
            'status': 'running',
            'created_at': now,
            'cleanup_confirmed': False,
        }
        svc._store._repo.save('dialogue_runtimes', 'turn-2', rt_body, 0)
        settle_runtime(
            svc,
            rt_body,
            {
                'status': 'completed',
                'output': {'reply': 'ok', 'inputs': []},
                'usage': UsageRecord(complete=True).as_dict(),
                'elapsed_s': 0.5,
                'cleanup_confirmed': True,
                'thread_id': 'thr-2',
            },
        )
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

    def test_explicit_run_plan_approve_enqueue_clear_stale_circuit_only_for_running_tasks(self):
        svc = self._build_service(provider_id='provider-a')
        now = self.clock.now()

        # Non-RUNNING (COMPLETED) task must NOT clear an active circuit on run/plan.
        svc._store.create_task(
            Task('task-done', 'prod-test', 'done goal', 'scope', 'simulation_only', status=statuses.COMPLETED)
        )
        svc._store.save_budget('task-done', {'rounds': 0, 'tokens': 0, 'wall_clock_s': 0.0, 'cost_usd': 0.0}, 0)
        self._seed_stale_quota(svc._store, 'provider-a', source_task_id='task-live', now=now)
        svc.run('task-done')
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-a', now))
        svc.plan('task-done')
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-a', now))

        # Running task: explicit run / plan / approve / enqueue each clear the stale circuit.
        started = svc.start(scope='scope', goal='live goal', read_roots=(str(self.root),))
        tid = started['task_id']

        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        with mock.patch.object(svc, '_run_adaptive', return_value={'status': 'running'}):
            svc.run(tid)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        with mock.patch.object(svc._conductor, 'plan_round', return_value=PlanRoundResult('sess-p', narrative='ok')):
            svc.plan(tid)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        with mock.patch.object(svc, '_drain', return_value=()):
            svc.approve(tid)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        svc.enqueue(tid)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

    def test_continue_rearms_paused_sibling_quota_failure_and_ignores_cancelled_dedup_retry_state(self):
        svc = self._build_service(provider_id='provider-a')
        now = self.clock.now()
        started = svc.start(scope='scope', goal='multi expert quota', read_roots=(str(self.root),))
        tid = started['task_id']

        # Two sibling experts + one duplicate :auto_verify order fail with provider_quota_exhausted.
        wo1 = WorkOrder('wo-1', tid, 'expert 1', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1)
        wo2 = WorkOrder('wo-2', tid, 'expert 2', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1)
        wo3_a = WorkOrder(
            'wo-3a', tid, 'verify a', ('ok',), 'dynamic_prober',
            status=statuses.BLOCKED, attempts=1, research_stage='dag:1:auto_verify',
            port_bindings={'unverified_vuln_keys': ['vuln_code_exec::pt-1'], 'batch_keys_digest': 'dig-1'},
        )
        wo3_b = WorkOrder(
            'wo-3b', tid, 'verify b', ('ok',), 'dynamic_prober',
            status=statuses.RUNNING, attempts=1, research_stage='dag:1:auto_verify',
            port_bindings={'unverified_vuln_keys': ['vuln_code_exec::pt-1'], 'batch_keys_digest': 'dig-1'},
        )
        for wo in (wo1, wo2, wo3_a, wo3_b):
            svc._store.create_work_order(wo)

        err = ExecutorError(
            '已超过模型使用上限，可等待2026-12-22重置',
            cleanup_confirmed=True,
            diagnostics={'error_kind': ERROR_KIND_QUOTA_EXHAUSTED},
        )
        # wo-1 fails while task is RUNNING -> settled to BLOCKED.
        s1 = Session('sess-q1', 'wo-1', tid, 'expert', statuses.SESSION_RUNNING, provider_id='provider-a')
        svc._store.create_session(s1)
        with svc._store.transaction() as tx:
            f1 = record_failure(tx, s1, err, now)
            settle_failed_session(tx, tx.load_session('sess-q1'), err, f1, ids=svc._ids, now=now)
        self.assertEqual(svc._store.load_work_order('wo-1').record.status, statuses.BLOCKED)

        # Conductor pauses task (moves to PAUSING because wo-2/wo-3b still running).
        s2 = Session('sess-q2', 'wo-2', tid, 'expert', statuses.SESSION_RUNNING, provider_id='provider-a')
        s3b = Session('sess-q3b', 'wo-3b', tid, 'expert', statuses.SESSION_RUNNING, provider_id='provider-a')
        svc._store.create_session(s2)
        svc._store.create_session(s3b)
        paused_reason = svc._conductor._check_and_pause_on_quota_exhaustion(tid)
        self.assertIsNotNone(paused_reason)
        self.assertEqual(svc._store.load_task(tid).record.status, statuses.PAUSING)

        # Now wo-2 fails while task is PAUSING -> settled to PAUSED (not BLOCKED!), carrying unresolved retry_state.
        # And wo-3b fails -> settled to PAUSED, then later gets deduplicated/cancelled.
        with svc._store.transaction() as tx:
            f2 = record_failure(tx, s2, err, now + 1.0)
            settle_failed_session(tx, tx.load_session('sess-q2'), err, f2, ids=svc._ids, now=now + 1.0)
            f3b = record_failure(tx, s3b, err, now + 1.0)
            settle_failed_session(tx, tx.load_session('sess-q3b'), err, f3b, ids=svc._ids, now=now + 1.0)
            # Mark wo-3b BLOCKED so deduplication cancels it on continue, leaving its retry_state behind.
            w3b_loaded = tx.load_work_order('wo-3b')
            tx.save_work_order(Stored(w3b_loaded.record.with_status(statuses.BLOCKED), w3b_loaded.revision))
            loaded_t = tx.load_task(tid)
            tx.save_task(Stored(loaded_t.record.with_status(statuses.PAUSED), loaded_t.revision))

        self.assertEqual(svc._store.load_work_order('wo-2').record.status, statuses.PAUSED)

        # Operator expands quota and executes /continue!
        self.clock.advance(60.0)
        svc.continue_task(tid)

        self.assertEqual(svc._store.load_task(tid).record.status, statuses.RUNNING)
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', self.clock.now()))
        # Both wo-1 (was BLOCKED) and wo-2 (was PAUSED -> requeued PENDING) are cleanly rearmed!
        self.assertEqual(svc._store.load_work_order('wo-1').record.status, statuses.PENDING)
        self.assertEqual(svc._store.load_work_order('wo-2').record.status, statuses.PENDING)
        self.assertIsNotNone(retry_state(svc._store, tid, svc._store.load_work_order('wo-1').record)['retry_at'])
        self.assertIsNotNone(retry_state(svc._store, tid, svc._store.load_work_order('wo-2').record)['retry_at'])
        # Deduplicated wo-3b was cancelled; its historical retry_state must NOT trigger a phantom re-pause!
        self.assertEqual(svc._store.load_work_order('wo-3b').record.status, statuses.CANCELLED)
        self.assertIsNone(svc._conductor._check_and_pause_on_quota_exhaustion(tid))

    def test_completed_model_turn_clears_quota_without_ramping_rpm_and_dag_scopes_provider_and_doctor(self):
        svc = self._build_service(provider_id='provider-a')
        now = self.clock.now()
        started = svc.start(scope='scope', goal='commit check', read_roots=(str(self.root),))
        tid = started['task_id']

        # Seed both RPM adaptive_capacity=2 and a quota circuit on provider-a.
        with svc._store.transaction() as tx:
            tx._repo.save(
                COOLDOWN_COLLECTION,
                'provider-a',
                {
                    'provider_id': 'provider-a',
                    'cooldown_until': 0,
                    'pace_until': 0,
                    'next_admission_at': 0,
                    'adaptive_capacity': 2,
                    'configured_capacity': 4,
                    'last_limit_at': now - 120.0,
                    'quota_exhausted_until': datetime(2026, 12, 22, 0, 5, 0).timestamp(),
                    'quota_reason': '已超过模型使用上限',
                    'quota_recorded_at': now - 10.0,
                    'quota_source_task_id': tid,
                    'quota_source_session_id': 'sess-q',
                    'updated_at': now - 10.0,
                },
                0,
            )

        # operations doctor exposes active provider_quota_circuits.
        doc = doctor(svc)
        self.assertEqual(len(doc['provider_quota_circuits']), 1)
        self.assertEqual(doc['provider_quota_circuits'][0]['provider_id'], 'provider-a')
        self.assertEqual(doc['provider_quota_circuits'][0]['source_task_id'], tid)

        # An expert session completes a normal model turn whose Delivery is BLOCKED (not ACCEPTED):
        # quota circuit MUST clear immediately (provider proved live quota), while adaptive_capacity stays 2!
        wo = WorkOrder('wo-c1', tid, 'check', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1)
        svc._store.create_work_order(wo)
        sess = Session('sess-c1', 'wo-c1', tid, 'expert', statuses.SESSION_RUNNING, provider_id='provider-a')
        svc._store.create_session(sess)
        res = SessionResult(
            task_id=tid,
            output={'work_order_id': 'wo-c1', 'status': 'partial', 'findings': [], 'open_items': ['more']},
            usage=UsageRecord(input_tokens=5, output_tokens=5, complete=True),
        )
        svc._kernel._commit_delivery(
            svc._store.load_work_order('wo-c1'),
            svc._store.load_session('sess-c1'),
            res,
            1.0,
        )
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))
        cooldown_row = svc._store._repo.load(COOLDOWN_COLLECTION, 'provider-a')[0]
        self.assertEqual(cooldown_row['adaptive_capacity'], 2)

        # Lead _commit_plan completing a non-empty model turn also clears a stale quota circuit.
        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        lead_sess = Session('sess-lead-ok', '', tid, 'lead', statuses.SESSION_RUNNING, provider_id='provider-a')
        svc._store.create_session(lead_sess)
        lead_res = SessionResult(
            task_id=tid,
            output={'progress_narrative': 'ok', 'next_work_orders': [], 'stop_recommendation': False},
            usage=UsageRecord(input_tokens=5, output_tokens=5, complete=True),
        )
        with svc._store.transaction() as tx:
            svc._conductor._commit_plan(
                tx, tid, 'sess-lead-ok', lead_res, _fake_mount(), None,
            )
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        # DAG auto-verify scopes quota check to active provider_id:
        # provider-a circuit MUST NOT block provider-b!
        tid_dag = 'task-dag-scope'
        svc._store.create_task(Task(tid_dag, 'prod-test', 'dag', 'scope', 'simulation_only', status=statuses.RUNNING))
        register_dag_research(
            store=svc._store,
            evidence=svc._evidence,
            ids=svc._ids,
            task_id=tid_dag,
            has_deployment=True,
            bootstrap=False,
            streaming_dynamic_verification=True,
        )
        publish_packet(
            svc._store,
            task_id=tid_dag,
            port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer',
            work_order_id='wo-dep',
            artifacts=[],
            capabilities=[CAP_HTTP_REACHABLE],
            summary_meta={'instance_id': 'inst-1'},
            status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.record_static_candidates(
            svc._store,
            task_id=tid_dag,
            product_id='prod-test',
            source_expert_id='vuln_code_exec',
            point_ids=['pt-1'],
            delivery_id='del-1',
        )
        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        self.assertIsNone(
            maybe_auto_dispatch_dynamic_prober(
                svc._store, svc._ids, tid_dag, now=now + 5.0, provider_id='provider-a',
            )
        )
        dispatched_b = maybe_auto_dispatch_dynamic_prober(
            svc._store, svc._ids, tid_dag, now=now + 5.0, provider_id='provider-b',
        )
        self.assertIsNotNone(dispatched_b)

    def test_pausing_draining_sibling_and_busy_lock_do_not_erase_active_quota_circuit(self):
        from plumb.persistence.source_runtime import RuntimeBusy
        from plumb.service.scheduler import task_dispatch_lock

        svc = self._build_service(provider_id='provider-a')
        now = self.clock.now()
        started = svc.start(scope='scope', goal='pausing drain test', read_roots=(str(self.root),))
        tid = started['task_id']

        # Task enters PAUSING after sibling hits quota exhaustion -> active circuit is open.
        wo = WorkOrder('wo-drain', tid, 'draining sibling', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1)
        svc._store.create_work_order(wo)
        sess = Session('sess-drain', 'wo-drain', tid, 'expert', statuses.SESSION_RUNNING, provider_id='provider-a')
        svc._store.create_session(sess)
        self._seed_stale_quota(svc._store, 'provider-a', source_task_id=tid, source_session_id='sess-hit', now=now)
        loaded_t = svc._store.load_task(tid)
        svc._store.save_task(Stored(loaded_t.record.with_status(statuses.PAUSING), loaded_t.revision))

        # Draining sibling finishes its model turn while task is PAUSING (blocked='Task is pausing.'):
        # it MUST NOT erase provider-a's freshly opened quota circuit!
        res = SessionResult(
            task_id=tid,
            output={'work_order_id': 'wo-drain', 'status': 'complete', 'findings': [], 'open_items': []},
            usage=UsageRecord(input_tokens=5, output_tokens=5, complete=True),
        )
        svc._kernel._commit_delivery(
            svc._store.load_work_order('wo-drain'),
            svc._store.load_session('sess-drain'),
            res,
            1.0,
        )
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-a', now))

        # Contended run() that hits RuntimeBusy on task_dispatch_lock MUST NOT clear the circuit either.
        loaded_t2 = svc._store.load_task(tid)
        svc._store.save_task(Stored(loaded_t2.record.with_status(statuses.RUNNING), loaded_t2.revision))
        with mock.patch('plumb.service.facade.task_dispatch_lock', side_effect=RuntimeBusy('busy')):
            with self.assertRaises(RuntimeBusy):
                svc.run(tid)
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-a', now))

        # Also check empty model output on a RUNNING task does NOT clear quota circuit.
        wo_empty = WorkOrder('wo-empty', tid, 'empty', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1)
        svc._store.create_work_order(wo_empty)
        sess_empty = Session('sess-empty', 'wo-empty', tid, 'expert', statuses.SESSION_RUNNING, provider_id='provider-a')
        svc._store.create_session(sess_empty)
        empty_res = SessionResult(
            task_id=tid,
            output=None,
            final_text='   ',
            usage=UsageRecord(complete=True),
        )
        svc._kernel._commit_delivery(
            svc._store.load_work_order('wo-empty'),
            svc._store.load_session('sess-empty'),
            empty_res,
            0.5,
        )
        self.assertIsNotNone(quota_circuit_status(svc._store, 'provider-a', now))

    def test_tui_waiting_reply_card_notice_edit_queued_and_rate_limit_timestamp_formatting(self):
        from plumb.service.dialogue_settlement import wait_reply
        from plumb.persistence.dialogue_state import TURNS

        svc = self._build_service(provider_id='provider-a')
        now = self.clock.now()

        # RPM cooldown_until is formatted as YYYY-MM-DD HH:MM:SS (no raw float epoch).
        with svc._store.transaction() as tx:
            until = record_cooldown(tx, 'provider-a', now, 30.0, 'sess-rl')
        rl_reason = admission_reason(svc._store, 'provider-a', now)
        self.assertIsNotNone(rl_reason)
        self.assertIn(datetime.fromtimestamp(until).strftime('%Y-%m-%d %H:%M:%S'), rl_reason)
        self.assertNotIn(str(until), rl_reason)

        # edit_queued_message clears stale quota circuit too.
        conv = svc.new_conversation(title='edit test')
        msg = svc.post_message(conv['conversation_id'], 'initial prompt')
        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        svc.edit_queued_message(conv['conversation_id'], msg['message_id'], 'edited prompt')
        self.assertIsNone(quota_circuit_status(svc._store, 'provider-a', now))

        # Simulate a dialogue turn entering waiting on quota exhaustion -> pending_interaction_cards
        # MUST surface a reply_resume card with waiting copy and resume_pending_reply action.
        conv2 = svc.new_conversation(title='waiting card test')
        msg2 = svc.post_message(conv2['conversation_id'], 'hello')
        self._seed_stale_quota(svc._store, 'provider-a', now=now)
        quota_wait_msg = admission_reason(svc._store, 'provider-a', now)
        turn = {
            'turn_id': 'turn-wait-1',
            'conversation_id': conv2['conversation_id'],
            'task_id': None,
            'task_revision': 0,
            'reply_id': 'reply-wait-1',
            'message_ids': [msg2['message_id']],
            'status': 'claimed',
            'cancel_requested': False,
            'owner_id': 'cli-1',
        }
        svc._store._repo.save(TURNS, 'turn-wait-1', turn, 0)
        wait_reply(svc, turn, {'status': 'waiting', 'reason': quota_wait_msg})

        cards = svc.pending_interaction_cards(conv2['conversation_id'], reply_paused=True)
        resume_cards = [c for c in cards if c.kind == 'reply_resume']
        self.assertEqual(len(resume_cards), 1)
        self.assertEqual(resume_cards[0].title, '待回复消息已暂停等待')
        self.assertTrue(any('配额已耗尽' in line for line in resume_cards[0].detail_lines))
        self.assertTrue(any(a.action_id == 'resume_pending_reply' for a in resume_cards[0].actions))

        # DialogueController._settled() 3rd waiting attempt on quota in chat-only mode (task_id=None)
        # must NOT blame abnormal crash or suggest /continue.
        terminal = SimpleNamespace(_service=lambda: svc)
        chat = ChatController(terminal)
        chat.conversation = {'conversation_id': conv2['conversation_id'], 'task_id': None, 'messages': []}
        notices = []
        chat.notice = notices.append
        chat.dialogue.result = {'status': 'waiting', 'reason': quota_wait_msg}
        for _ in range(3):
            chat.dialogue._settled(svc)
        self.assertTrue(chat.dialogue.reply_paused)
        self.assertEqual(len(notices), 1)
        self.assertNotIn('异常中断', notices[0])
        self.assertNotIn('/continue', notices[0])
        self.assertIn('Shift+Tab', notices[0])

        # With an attached task_id, quota waiting notice may suggest /continue alongside Shift+Tab.
        notices.clear()
        chat.conversation['task_id'] = 'task-attached'
        chat.dialogue.allow_next_reply()
        chat.dialogue.result = {'status': 'waiting', 'reason': quota_wait_msg}
        for _ in range(3):
            chat.dialogue._settled(svc)
        self.assertEqual(len(notices), 1)
        self.assertNotIn('异常中断', notices[0])
        self.assertIn('/continue', notices[0])


if __name__ == '__main__':
    unittest.main()
