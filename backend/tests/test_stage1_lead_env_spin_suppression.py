"""Regression tests for Stage 1 Lead high-frequency spinning suppression."""

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from plumb.contracts.deployment_policy import policy_from_config
from plumb.contracts.environment import environment_for, has_unplanned_environment
from plumb.contracts.plan import Plan
from plumb.kernel import statuses
from plumb.kernel.ids import IdSequencer
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.store import KernelStore, Stored
from plumb.persistence.environment_state import (
    initialize as init_environment,
    invalidate as invalidate_environment,
    save as save_environment,
)
from plumb.persistence.repository import Repository
from plumb.workflow.conductor.impact import (
    current_inputs,
    dispatch_guard,
    freeze_turn,
    pending_inputs,
)
from plumb.workflow.conductor.loop import ConductorLoop, PlanRoundResult
from plumb.workflow.conductor.plan_results import observed_inputs, record_plan_event
from plumb.workflow.conductor.review_dispatch import review_before_plan


class _FakeClock:
    def __init__(self, start: float = 100.0):
        self._now = start

    def now(self) -> float:
        return self._now

    def advance(self, delta: float = 1.0) -> float:
        self._now += delta
        return self._now


class _StubKernel:
    def __init__(self, store: KernelStore, clock: _FakeClock, *, on_wait=None):
        self._store = store
        self._clock = clock
        self._evidence = None
        self._max_attempts = 2
        self._on_wait = on_wait
        self.wait_calls = 0
        self.scheduling = SimpleNamespace(provider_id='test-provider')

    def has_active(self, task_id: str) -> bool:
        return any(
            row.record.task_id == task_id and row.record.role != 'lead'
            for row in self._store.list_inflight_sessions()
        )

    def has_pending_completions(self, _task_id: str) -> bool:
        return False

    def wait_for_activity(self, task_id: str, timeout: float = 0.1) -> None:
        self.wait_calls += 1
        if self._on_wait is not None:
            self._on_wait(self.wait_calls)

    def advance_research(self, _task_id: str) -> None:
        return

    def mount_report(self, _task_id: str):
        return SimpleNamespace(experts=())

    def session_admission_reason(self, _store, _task_id: str, *, work=None) -> str:
        return ''

    def session_admission_problem(self, _store, _task_id: str, *, work=None, role: str = 'expert'):
        return None

    def _work_role(self, _work) -> str:
        return 'expert'


class Stage1LeadEnvSpinSuppressionTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / 'plumb.db'
        self.repo = Repository(self.db_path)
        self.store = KernelStore(self.repo)
        self.ids = IdSequencer()
        self.clock = _FakeClock()

    def tearDown(self):
        self._tmp.cleanup()

    def _seed_task(
        self,
        task_id: str,
        *,
        policy: dict | None = None,
        status: str = statuses.RUNNING,
    ) -> Task:
        task = Task(
            task_id, 'default', 'Assess demo-app target', 'remote:/opt/demo-app',
            'simulation_only', status=status,
        )
        self.store.create_task(task)
        self.store.save_budget(task_id, BudgetLedger().as_dict(), 0)
        self.store.append_decision(
            self.ids.mint('dec'),
            {'by': 'operator', 'task_id': task_id, 'disposition': 'approved'},
        )
        bind_research_contract(self.store, task, self.clock.now())
        grant = {
            'task_id': task_id,
            'services': [],
            'environment_workflow': True,
            **({'deployment_policy': policy} if policy is not None else {}),
        }
        self.repo.save('task_capabilities', task_id, grant, 0)
        init_environment(self.store, self.ids, task_id)
        return task

    def _record_lead_plan(
        self,
        task_id: str,
        *,
        stop_recommendation: bool = False,
        materialized: tuple[str, ...] = (),
        observed_results: dict | None = None,
        review_only: bool = False,
        bump_before_freeze=None,
    ) -> PlanRoundResult:
        lead_id = self.ids.mint('lead')
        session = Session(
            lead_id, lead_id, task_id, 'lead', status=statuses.SESSION_RUNNING,
            lease_owner=f'session:{lead_id}', lease_expires_at=self.clock.now() + 60.0,
            thread_id='thr', turn_id='turn',
        )
        self.store.create_session(session)
        if bump_before_freeze is not None:
            bump_before_freeze()
        freeze_turn(self.store, self.ids, session, now=self.clock.now(), interval_s=30.0)
        env = environment_for(self.store, task_id)
        plan = Plan(progress_narrative='plan', stop_recommendation=stop_recommendation)
        record_plan_event(
            self.store, self.ids, task_id, lead_id, plan, (), 0,
            env['generation'] if env else None,
            review_only=review_only,
            observed_results=observed_results or {},
            materialized=materialized,
        )
        stored_sess = self.store.load_session(lead_id)
        self.store.save_session(Stored(
            replace(stored_sess.record, status=statuses.SESSION_FINISHED),
            stored_sess.revision,
        ))
        return PlanRoundResult(
            lead_session_id=lead_id,
            materialized=materialized,
            stop_recommendation=stop_recommendation,
            review_only=review_only,
        )

    def _start_running_work(
        self,
        task_id: str,
        work_order_id: str,
        expert_id: str,
        *,
        research_stage: str = 'lab:environment:deployment',
    ) -> tuple[WorkOrder, Session]:
        wo = WorkOrder(
            work_order_id, task_id, f'Run {expert_id}', ('ready',), expert_id,
            status=statuses.RUNNING, research_stage=research_stage,
        )
        self.store.create_work_order(wo)
        sess_id = self.ids.mint('sess')
        sess = Session(
            sess_id, work_order_id, task_id, 'expert', status=statuses.SESSION_RUNNING,
            lease_owner=f'session:{sess_id}', lease_expires_at=self.clock.now() + 60.0,
        )
        self.store.create_session(sess)
        return wo, sess

    def _finish_work(
        self,
        task_id: str,
        work_order_id: str,
        session_id: str,
        *,
        status: str = statuses.COMPLETED,
        with_delivery: bool = True,
        transient_cancelled: bool = False,
    ) -> None:
        stored_wo = self.store.load_work_order(work_order_id)
        self.store.save_work_order(Stored(
            replace(stored_wo.record, status=status),
            stored_wo.revision,
        ))
        stored_sess = self.store.load_session(session_id)
        self.store.save_session(Stored(
            replace(stored_sess.record, status=statuses.SESSION_FINISHED),
            stored_sess.revision,
        ))
        if with_delivery:
            del_id = self.ids.mint('del')
            body = {
                'delivery_id': del_id,
                'work_order_id': work_order_id,
                'session_id': session_id,
                'attempt': 1,
                'disposition': 'accepted' if status == statuses.COMPLETED else 'blocked',
                'output': {},
            }
            if transient_cancelled:
                body['interrupted'] = True
                body['stop_reason'] = 'cancelled'
            self.store.append_delivery(del_id, body)

    def _bump_env_by_work(
        self,
        task_id: str,
        work_order_id: str,
        expert_id: str = 'deployment_engineer',
        *,
        stage: str = 'execution',
        status: str = 'running',
        increment_gen: bool = True,
    ) -> dict:
        state = environment_for(self.store, task_id)
        next_gen = state['generation'] + (1 if increment_gen else 0)
        updated = {
            **state,
            'stage': stage,
            'status': status,
            'generation': next_gen,
            'material_generation': next_gen if stage == 'execution' and status == 'running' else state['material_generation'],
        }
        return save_environment(
            self.store, self.ids, updated,
            text=f'{stage}:{status}',
            expert_id=expert_id,
            work_order_id=work_order_id,
        )

    def _build_conductor(self, kernel: _StubKernel) -> ConductorLoop:
        conductor = ConductorLoop(
            store=self.store, ids=self.ids, mount=object(),
            executor=object(), kernel_loop=kernel, product_id='default',
        )
        conductor._auto_dispatch_streaming_work = lambda _tid: None
        conductor._static_baseline_gap = lambda _tid, **_kw: False
        return conductor

    # ------------------------------------------------------------------
    # 1. Core E2E: 20+ Stage 1 generation bumps (including mid-WO ready)
    #    must produce 0 extra Lead turns until wo-1 finishes
    # ------------------------------------------------------------------
    def test_01_stage1_deploy_generation_bumps_suppress_lead_spin_in_v3_and_v2(self):
        for order_name in ('adaptive', 'deployment_first'):
            with self.subTest(research_order=order_name):
                task_id = f'task-spin-{order_name}'
                wo_id = f'wo-deploy-{order_name}'
                policy = policy_from_config({'research_order': order_name})
                self._seed_task(task_id, policy=policy)
                state_holder = {'wo_id': wo_id, 'sess_id': None, 'plan_calls': 0}

                def on_wait(tick: int):
                    if tick <= 10:
                        # Simulate +2 generation per mutating SSH command (begin_change + observe_result)
                        self._bump_env_by_work(task_id, wo_id, stage='execution', status='running')
                        self._bump_env_by_work(task_id, wo_id, stage='execution', status='observed')
                    elif tick == 11:
                        # plumb_lab_verify START (+1) and FINISH (ready=True, +0) while wo-deploy STILL running!
                        # Must NOT wake Lead prematurely (preserves lead-570 pre-publication protection).
                        self._bump_env_by_work(task_id, wo_id, stage='readiness', status='running')
                        self._bump_env_by_work(
                            task_id, wo_id, stage='readiness', status='ready', increment_gen=False,
                        )
                    elif tick == 12:
                        self._finish_work(task_id, wo_id, state_holder['sess_id'], status=statuses.COMPLETED)

                kernel = _StubKernel(self.store, self.clock, on_wait=on_wait)
                conductor = self._build_conductor(kernel)

                def fake_plan_round(tid: str):
                    state_holder['plan_calls'] += 1
                    if state_holder['plan_calls'] == 1:
                        _, sess = self._start_running_work(
                            tid, wo_id, 'deployment_engineer',
                            research_stage='lab:environment:deployment',
                        )
                        state_holder['sess_id'] = sess.session_id
                        # Even if wo-deploy bumps generation right before post-dispatch check!
                        res = self._record_lead_plan(tid, materialized=(wo_id,))
                        self._bump_env_by_work(tid, wo_id, stage='execution', status='running')
                        return res
                    # Turn 2: after wo-deploy completes, Lead sees settled result + final gen and stops.
                    deliveries = self.store.latest_deliveries_for_task(tid)
                    obs_results = {
                        wo_id: {
                            'status': statuses.COMPLETED,
                            'delivery_id': deliveries[wo_id]['delivery_id'],
                        }
                    }
                    return self._record_lead_plan(
                        tid, stop_recommendation=True, observed_results=obs_results,
                    )

                conductor.plan_round = fake_plan_round
                conductor.dispatch_batch = lambda _tid, **_kw: SimpleNamespace(
                    dispatched=(), completed=(), scheduling_wait=False,
                )

                conductor._drive_convergence(task_id)

                final_env = environment_for(self.store, task_id)
                self.assertGreaterEqual(final_env['generation'], 22)
                self.assertEqual(final_env['status'], 'ready')
                # Exactly 2 Lead rounds total (Turn 1 dispatch + Turn 2 post-delivery), NOT 22+!
                self.assertEqual(state_holder['plan_calls'], 2)
                self.assertEqual(kernel.wait_calls, 12)

    # ------------------------------------------------------------------
    # 2. Fail-closed: environment_state.invalidate() wakes Lead immediately
    #    even if wo-deploy is still running and bumps generation afterward
    # ------------------------------------------------------------------
    def test_02_unattributed_invalidation_defeats_suppression_even_after_later_wo_bump(self):
        task_id = 'task-invalidate-failclosed'
        self._seed_task(task_id, policy=policy_from_config({'research_order': 'adaptive'}))
        state_holder = {'sess_id': None, 'plan_calls': 0, 'woken_after_invalidate': False}

        def on_wait(tick: int):
            if tick == 1:
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='running')
            elif tick == 2:
                # Simulate cleanup_confirmed=False / cross-task invalidation (work_order_id==''),
                # followed immediately by another wo-deploy command bump!
                invalidate_environment(
                    self.store, self.ids, task_id, 'SSH cleanup unconfirmed', blocked=True,
                )
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='running')
            elif tick >= 3:
                self._finish_work(task_id, 'wo-deploy', state_holder['sess_id'], status=statuses.COMPLETED)

        kernel = _StubKernel(self.store, self.clock, on_wait=on_wait)
        conductor = self._build_conductor(kernel)

        def fake_plan_round(tid: str):
            state_holder['plan_calls'] += 1
            if state_holder['plan_calls'] == 1:
                _, sess = self._start_running_work(tid, 'wo-deploy', 'deployment_engineer')
                state_holder['sess_id'] = sess.session_id
                return self._record_lead_plan(tid, materialized=('wo-deploy',))
            if state_holder['plan_calls'] == 2:
                # Must be woken while wo-deploy is STILL running because invalidate() occurred!
                wo = self.store.load_work_order('wo-deploy').record
                self.assertEqual(wo.status, statuses.RUNNING)
                self.assertTrue(environment_for(self.store, tid).get('needs_reverify'))
                state_holder['woken_after_invalidate'] = True
                return self._record_lead_plan(tid)
            deliveries = self.store.latest_deliveries_for_task(tid)
            return self._record_lead_plan(
                tid, stop_recommendation=True,
                observed_results={'wo-deploy': {'status': statuses.COMPLETED,
                                                'delivery_id': deliveries['wo-deploy']['delivery_id']}},
            )

        conductor.plan_round = fake_plan_round
        conductor.dispatch_batch = lambda _tid, **_kw: SimpleNamespace(
            dispatched=(), completed=(), scheduling_wait=False,
        )

        conductor._drive_convergence(task_id)

        self.assertTrue(state_holder['woken_after_invalidate'])
        self.assertEqual(state_holder['plan_calls'], 3)

    # ------------------------------------------------------------------
    # 3. No Hazard B premature _block_idle when wo-deploy becomes
    #    transient_cancelled / PENDING without a 'result' input
    # ------------------------------------------------------------------
    def test_03_transient_cancelled_requeue_wakes_lead_and_never_blocks_idle(self):
        task_id = 'task-transient-requeue'
        self._seed_task(task_id, policy=policy_from_config({'research_order': 'adaptive'}))
        state_holder = {'sess_id': None, 'plan_calls': 0, 'reconciled': False}

        def on_wait(tick: int):
            if tick <= 3:
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='running')
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='observed')
            elif tick == 4:
                # Transient interruption requeues wo-deploy to PENDING (omitted from result_inputs!).
                # Because loop-local inputs stayed pinned at gen 0, Lead MUST wake to observe gen 6
                # rather than letting _block_idle falsely block the task.
                self._finish_work(
                    task_id, 'wo-deploy', state_holder['sess_id'],
                    status=statuses.PENDING, with_delivery=True, transient_cancelled=True,
                )

        kernel = _StubKernel(self.store, self.clock, on_wait=on_wait)
        conductor = self._build_conductor(kernel)

        def fake_plan_round(tid: str):
            state_holder['plan_calls'] += 1
            if state_holder['plan_calls'] == 1:
                _, sess = self._start_running_work(tid, 'wo-deploy', 'deployment_engineer')
                state_holder['sess_id'] = sess.session_id
                return self._record_lead_plan(tid, materialized=('wo-deploy',))
            # Lead wakes on pinned ('environment', 6) even with zero new 'result' inputs!
            self.assertEqual(environment_for(self.store, tid)['generation'], 6)
            state_holder['reconciled'] = True
            stored_wo = self.store.load_work_order('wo-deploy')
            self.store.save_work_order(Stored(
                replace(stored_wo.record, status=statuses.COMPLETED), stored_wo.revision,
            ))
            deliveries = self.store.latest_deliveries_for_task(tid)
            return self._record_lead_plan(
                tid, stop_recommendation=True,
                observed_results={'wo-deploy': {'status': statuses.COMPLETED,
                                                'delivery_id': deliveries['wo-deploy']['delivery_id']}},
            )

        conductor.plan_round = fake_plan_round
        conductor.dispatch_batch = lambda _tid, **_kw: SimpleNamespace(
            dispatched=(), completed=(), scheduling_wait=False,
        )

        conductor._drive_convergence(task_id)

        self.assertTrue(state_holder['reconciled'])
        self.assertEqual(state_holder['plan_calls'], 2)
        self.assertEqual(self.store.load_task(task_id).record.status, statuses.RUNNING)

    # ------------------------------------------------------------------
    # 4. Never swallows plan.waiting or concurrent static results / notes
    # ------------------------------------------------------------------
    def test_04_preserves_plan_waiting_and_wakes_once_for_concurrent_static_result(self):
        task_id = 'task-wait-and-parallel'
        self._seed_task(task_id, policy=policy_from_config({'research_order': 'adaptive'}))
        state_holder = {'dep_sess': None, 'static_sess': None, 'plan_calls': 0, 'waiting_once': False}

        def on_wait(tick: int):
            if tick == 1:
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='running')
            elif tick == 2:
                # Parallel static extractor finishes while wo-deploy is still running!
                self._finish_work(task_id, 'wo-static', state_holder['static_sess'], status=statuses.COMPLETED)
            elif tick == 3:
                # While Turn 2 is in plan.waiting, wo-deploy bumps generation again -> must NOT cancel plan.waiting!
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='observed')
            elif tick == 4:
                # After Turn 2 succeeds, more wo-deploy bumps must again be suppressed!
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='running')
                self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='observed')
            elif tick == 5:
                self._finish_work(task_id, 'wo-deploy', state_holder['dep_sess'], status=statuses.COMPLETED)

        kernel = _StubKernel(self.store, self.clock, on_wait=on_wait)
        conductor = self._build_conductor(kernel)

        def fake_plan_round(tid: str):
            state_holder['plan_calls'] += 1
            if state_holder['plan_calls'] == 1:
                _, dep_sess = self._start_running_work(tid, 'wo-deploy', 'deployment_engineer')
                _, st_sess = self._start_running_work(
                    tid, 'wo-static', 'extractor', research_stage='lab:static',
                )
                state_holder['dep_sess'] = dep_sess.session_id
                state_holder['static_sess'] = st_sess.session_id
                return self._record_lead_plan(tid, materialized=('wo-deploy', 'wo-static'))
            if state_holder['plan_calls'] == 2:
                # Return waiting once; next iteration MUST still re-enter plan_round despite env bump!
                state_holder['waiting_once'] = True
                return PlanRoundResult(lead_session_id='', waiting=True)
            if state_holder['plan_calls'] == 3:
                deliveries = self.store.latest_deliveries_for_task(tid)
                return self._record_lead_plan(
                    tid,
                    observed_results={'wo-static': {'status': statuses.COMPLETED,
                                                    'delivery_id': deliveries['wo-static']['delivery_id']}},
                )
            deliveries = self.store.latest_deliveries_for_task(tid)
            return self._record_lead_plan(
                tid, stop_recommendation=True,
                observed_results={
                    'wo-static': {'status': statuses.COMPLETED,
                                  'delivery_id': deliveries['wo-static']['delivery_id']},
                    'wo-deploy': {'status': statuses.COMPLETED,
                                  'delivery_id': deliveries['wo-deploy']['delivery_id']},
                },
            )

        conductor.plan_round = fake_plan_round
        conductor.dispatch_batch = lambda _tid, **_kw: SimpleNamespace(
            dispatched=(), completed=(), scheduling_wait=False,
        )

        conductor._drive_convergence(task_id)

        self.assertTrue(state_holder['waiting_once'])
        # Turn 1 (dispatch) + Turn 2 (waiting) + Turn 3 (consumed wo-static) + Turn 4 (wo-deploy done)
        self.assertEqual(state_holder['plan_calls'], 4)

    # ------------------------------------------------------------------
    # 5. Parallel static exit_gate_review unstarved while runtime
    #    review_attack_validator remains strictly fail-closed
    # ------------------------------------------------------------------
    def test_05_review_before_plan_and_dispatch_guard_with_env_generation_delta(self):
        task_id = 'task-review-parity'
        self._seed_task(task_id, policy=policy_from_config({'research_order': 'adaptive'}))
        self._record_lead_plan(task_id)
        _, dep_sess = self._start_running_work(task_id, 'wo-deploy', 'deployment_engineer')
        self._bump_env_by_work(task_id, 'wo-deploy', stage='execution', status='running')

        # Static work awaiting exit_gate_review + pending static reviewer (review_reanalyst)
        wo_static = WorkOrder(
            'wo-static', task_id, 'audit static', ('c1',), 'vuln_sqli',
            status=statuses.WAITING, waiting_for='exit_gate_review', research_stage='lab:static',
        )
        wo_static_rev = WorkOrder(
            'wo-static-rev', task_id, 'review static', ('c1',), 'review_reanalyst',
            status=statuses.PENDING, exit_review_for='wo-static', research_stage='lab:static',
        )
        # Dynamic work awaiting exit_gate_review + pending runtime reviewer (review_attack_validator)
        wo_dyn = WorkOrder(
            'wo-dyn', task_id, 'probe dynamic', ('c1',), 'dynamic_prober',
            status=statuses.WAITING, waiting_for='exit_gate_review', research_stage='lab:dynamic',
        )
        wo_dyn_rev = WorkOrder(
            'wo-dyn-rev', task_id, 'validate attack', ('c1',), 'review_attack_validator',
            status=statuses.PENDING, exit_review_for='wo-dyn', research_stage='lab:dynamic',
        )
        for wo in (wo_static, wo_static_rev, wo_dyn, wo_dyn_rev):
            self.store.create_work_order(wo)
        self.store.append_delivery('del-101', {
            'delivery_id': 'del-101', 'work_order_id': 'wo-static',
            'attempt': 1, 'disposition': 'provisional',
        })
        self.store.append_delivery('del-102', {
            'delivery_id': 'del-102', 'work_order_id': 'wo-dyn',
            'attempt': 1, 'disposition': 'provisional',
        })

        pend = pending_inputs(self.store, task_id, now=self.clock.now())
        self.assertIn(('environment', 1), pend)
        # Static exit review MUST pass BOTH review_before_plan and dispatch_guard (no Hazard A livelock!)
        self.assertTrue(review_before_plan(self.store, task_id, pend, candidate=wo_static_rev))
        self.assertTrue(dispatch_guard(self.store, wo_static_rev, now=self.clock.now()))
        # Runtime-sensitive review_attack_validator MUST remain strictly fail-closed!
        self.assertFalse(review_before_plan(self.store, task_id, pend, candidate=wo_dyn_rev))
        self.assertFalse(dispatch_guard(self.store, wo_dyn_rev, now=self.clock.now()))
        # Non-environment inputs (e.g. operator note) still block review_before_plan
        self.assertFalse(review_before_plan(
            self.store, task_id, pend | {('note', 0)}, candidate=wo_static_rev,
        ))
        self.assertIsNotNone(dep_sess)

    # ------------------------------------------------------------------
    # 6. Mid-task repair with needs_reverify=True still suppresses spin;
    #    non-env expert mutation & orphaned RUNNING WO stay fail-closed
    # ------------------------------------------------------------------
    def test_06_mid_task_repair_suppression_and_non_env_or_orphan_fail_closed(self):
        task_id = 'task-repair-and-guards'
        self._seed_task(task_id, policy=policy_from_config({'research_order': 'adaptive'}))
        kernel = _StubKernel(self.store, self.clock)
        conductor = self._build_conductor(kernel)

        # Bring environment to ready (Stage 1 complete), then invalidate (needs_reverify=True persists!),
        # and have Lead observe the invalidation before dispatching mid-task repair.
        self._bump_env_by_work(task_id, 'wo-init', stage='readiness', status='ready')
        invalidate_environment(self.store, self.ids, task_id, 'operator_pause', blocked=False)
        self._record_lead_plan(task_id)
        observed = current_inputs(self.store, task_id, now=self.clock.now(), interval_s=30.0)
        self.assertIn(('environment', 2), observed)
        self.assertTrue(environment_for(self.store, task_id).get('needs_reverify'))

        # Dispatch env_doctor repair WO while needs_reverify is STILL True
        _, repair_sess = self._start_running_work(
            task_id, 'wo-repair', 'env_doctor', research_stage='lab:environment:compatibility',
        )
        self._bump_env_by_work(task_id, 'wo-repair', expert_id='env_doctor', stage='execution', status='running')
        self._bump_env_by_work(task_id, 'wo-repair', expert_id='env_doctor', stage='execution', status='observed')
        changed = current_inputs(self.store, task_id, now=self.clock.now(), interval_s=30.0) - observed
        self.assertTrue(conductor._is_routine_active_environment_delta(task_id, changed, observed))

        # Orphaned RUNNING work order (no live inflight session) MUST NOT suppress Lead!
        stored_sess = self.store.load_session(repair_sess.session_id)
        self.store.save_session(Stored(
            replace(stored_sess.record, status=statuses.SESSION_FINISHED), stored_sess.revision,
        ))
        self.assertFalse(conductor._is_routine_active_environment_delta(task_id, changed, observed))

        # Restore live session, then have a non-env work order mutate environment -> MUST fail-closed!
        stored_sess2 = self.store.load_session(repair_sess.session_id)
        self.store.save_session(Stored(
            replace(stored_sess2.record, status=statuses.SESSION_RUNNING), stored_sess2.revision,
        ))
        self._start_running_work(task_id, 'wo-other', 'extractor', research_stage='lab:static')
        self._bump_env_by_work(task_id, 'wo-other', expert_id='extractor', stage='execution', status='running')
        changed2 = current_inputs(self.store, task_id, now=self.clock.now(), interval_s=30.0) - observed
        self.assertFalse(conductor._is_routine_active_environment_delta(task_id, changed2, observed))

    # ------------------------------------------------------------------
    # 7. has_unplanned_environment (v2 dag:*, review_only, v1) &
    #    observed_inputs frozen-environment sync
    # ------------------------------------------------------------------
    def test_07_has_unplanned_environment_and_observed_inputs_sync(self):
        # (a) v2 isolated_planning with dag:1:bootstrap deployment_engineer & review_only plan
        tid_v2 = 'task-v2-dag'
        self._seed_task(tid_v2, policy=policy_from_config({'research_order': 'deployment_first'}))
        self._record_lead_plan(tid_v2)
        _, sess_v2 = self._start_running_work(
            tid_v2, 'wo-dag-dep', 'deployment_engineer', research_stage='dag:1:bootstrap',
        )
        self._bump_env_by_work(tid_v2, 'wo-dag-dep', stage='readiness', status='ready')
        # Running dag:1:bootstrap deployment_engineer must suppress has_unplanned_environment!
        self.assertFalse(has_unplanned_environment(self.store, tid_v2))
        self._finish_work(tid_v2, 'wo-dag-dep', sess_v2.session_id, status=statuses.COMPLETED)
        # review_only plan at gen 1 must NOT satisfy has_unplanned_environment!
        self._record_lead_plan(tid_v2, review_only=True)
        self.assertTrue(has_unplanned_environment(self.store, tid_v2))

        # (b) legacy v1 suppresses mid-command phase='running', wakes on identified(material_ready=True),
        #     non-env WO mutations, missing progress events, and unattributed invalidate()
        tid_v1 = 'task-v1-legacy'
        self._seed_task(tid_v1, policy=None)
        self._record_lead_plan(tid_v1)
        _, sess_v1 = self._start_running_work(
            tid_v1, 'wo-v1-dep', 'predeploy_planner', research_stage='lab:environment:planning',
        )
        # Routine begin_change (phase='running') stays suppressed while env WO is running
        self._bump_env_by_work(
            tid_v1, 'wo-v1-dep', expert_id='predeploy_planner', stage='material_identification', status='running',
        )
        self.assertFalse(has_unplanned_environment(self.store, tid_v1))
        # Recording identified(material_access='readable') sets status='running', material_ready=True,
        # and phase='completed' -> MUST wake Lead even if followed by another phase='running' command!
        st_v1 = environment_for(self.store, tid_v1)
        save_environment(
            self.store, self.ids,
            {**st_v1, 'stage': 'material_identification', 'status': 'running',
             'material_ready': True, 'generation': st_v1['generation'] + 1},
            text='readable material identified', phase='completed',
            expert_id='predeploy_planner', work_order_id='wo-v1-dep',
        )
        self.assertTrue(has_unplanned_environment(self.store, tid_v1))
        self._bump_env_by_work(
            tid_v1, 'wo-v1-dep', expert_id='predeploy_planner', stage='material_identification', status='running',
        )
        self.assertTrue(has_unplanned_environment(self.store, tid_v1))
        # After Lead observes material_ready, routine phase='running' bumps suppress again
        self._record_lead_plan(tid_v1)
        self._bump_env_by_work(
            tid_v1, 'wo-v1-dep', expert_id='predeploy_planner', stage='deployment', status='running',
        )
        self.assertFalse(has_unplanned_environment(self.store, tid_v1))
        # Non-environment WO mutating environment in v1 MUST fail-closed (return True)
        self._bump_env_by_work(
            tid_v1, 'wo-v1-static', expert_id='extractor', stage='deployment', status='running',
        )
        self.assertTrue(has_unplanned_environment(self.store, tid_v1))
        # After Lead observes it, missing progress event for state['generation'] MUST fail-closed
        self._record_lead_plan(tid_v1)
        raw_env, rev_env = self.repo.load('lab_environments', tid_v1)
        self.repo.save('lab_environments', tid_v1, {**raw_env, 'generation': raw_env['generation'] + 1}, rev_env)
        self.assertTrue(has_unplanned_environment(self.store, tid_v1))
        # After Lead observes it, unattributed invalidate() followed by running bump MUST wake v1!
        self._record_lead_plan(tid_v1)
        invalidate_environment(self.store, self.ids, tid_v1, 'cleanup_unconfirmed', blocked=True)
        self._bump_env_by_work(
            tid_v1, 'wo-v1-dep', expert_id='predeploy_planner', stage='deployment', status='running',
        )
        self.assertTrue(has_unplanned_environment(self.store, tid_v1))
        self._finish_work(tid_v1, 'wo-v1-dep', sess_v1.session_id, status=statuses.COMPLETED)

        # (c) observed_inputs syncs ('environment', frozen_gen) from plan['planning_inputs']
        tid_sync = 'task-obs-sync'
        self._seed_task(tid_sync, policy=policy_from_config({'research_order': 'adaptive'}))
        pre_inputs = current_inputs(self.store, tid_sync, now=self.clock.now(), interval_s=30.0)
        self.assertIn(('environment', 0), pre_inputs)
        _, sess_sync = self._start_running_work(tid_sync, 'wo-sync', 'deployment_engineer')
        plan_res = self._record_lead_plan(
            tid_sync,
            bump_before_freeze=lambda: self._bump_env_by_work(tid_sync, 'wo-sync'),
        )
        synced = observed_inputs(self.store, tid_sync, plan_res.lead_session_id, pre_inputs)
        self.assertIn(('environment', 1), synced)
        self.assertNotIn(('environment', 0), synced)
        self._finish_work(tid_sync, 'wo-sync', sess_sync.session_id, status=statuses.COMPLETED)

    # ------------------------------------------------------------------
    # 8. E2E Hazard A verification inside _drive_convergence:
    #    static exit_gate_review dispatches, stays RUNNING across loop.py
    #    review_before_plan branch, and settles alongside active deploy
    #    without livelock or premature Lead wakeups
    # ------------------------------------------------------------------
    def test_08_e2e_static_exit_review_alongside_active_deploy_no_livelock(self):
        task_id = 'task-e2e-review-deploy'
        self._seed_task(task_id, policy=policy_from_config({'research_order': 'adaptive'}))
        state_holder = {
            'dep_sess': None, 'rev_sess': None, 'plan_calls': 0,
            'review_dispatched': False, 'review_before_plan_waited': False,
        }

        def on_wait(tick: int):
            if tick == 1:
                # wo-deploy bumps gen 0 -> 2 while wo-static enters exit_gate_review
                self._bump_env_by_work(task_id, 'wo-dep-8', stage='execution', status='running')
                self._bump_env_by_work(task_id, 'wo-dep-8', stage='execution', status='observed')
                stored_st = self.store.load_work_order('wo-st-8')
                self.store.save_work_order(Stored(
                    replace(stored_st.record, status=statuses.WAITING, waiting_for='exit_gate_review'),
                    stored_st.revision,
                ))
                self.store.append_delivery('del-801', {
                    'delivery_id': 'del-801', 'work_order_id': 'wo-st-8',
                    'attempt': 1, 'disposition': 'provisional',
                })
                self.store.create_work_order(WorkOrder(
                    'wo-rev-8', task_id, 'review static', ('c1',), 'review_reanalyst',
                    status=statuses.PENDING, exit_review_for='wo-st-8', research_stage='lab:static',
                ))
            elif tick == 2:
                # While wo-rev-8 is RUNNING, loop.py enters the review_before_plan branch
                # without waking Lead! Bump deploy gen again, then complete wo-rev-8 on tick 3.
                self.assertEqual(self.store.load_work_order('wo-rev-8').record.status, statuses.RUNNING)
                self.assertEqual(state_holder['plan_calls'], 1)
                state_holder['review_before_plan_waited'] = True
                self._bump_env_by_work(task_id, 'wo-dep-8', stage='execution', status='running')
            elif tick == 3:
                # wo-rev-8 completes and settles wo-st-8 -> Lead wakes once on settled result!
                self._finish_work(task_id, 'wo-rev-8', state_holder['rev_sess'], status=statuses.COMPLETED)
                stored_st = self.store.load_work_order('wo-st-8')
                self.store.save_work_order(Stored(
                    replace(stored_st.record, status=statuses.COMPLETED, waiting_for=''),
                    stored_st.revision,
                ))
            elif tick == 4:
                # wo-deploy finishes
                self._finish_work(task_id, 'wo-dep-8', state_holder['dep_sess'], status=statuses.COMPLETED)

        kernel = _StubKernel(self.store, self.clock, on_wait=on_wait)
        conductor = self._build_conductor(kernel)

        def fake_dispatch_batch(tid: str, **_kw):
            # When wo-rev-8 is PENDING and permitted by real dispatch_guard, start it RUNNING!
            stored_rev = self.store.load_work_order('wo-rev-8')
            if (stored_rev is not None and stored_rev.record.status == statuses.PENDING
                    and dispatch_guard(self.store, stored_rev.record, now=self.clock.now())):
                state_holder['review_dispatched'] = True
                self.store.save_work_order(Stored(
                    replace(stored_rev.record, status=statuses.RUNNING), stored_rev.revision,
                ))
                rev_sess_id = self.ids.mint('sess')
                self.store.create_session(Session(
                    rev_sess_id, 'wo-rev-8', tid, 'expert', status=statuses.SESSION_RUNNING,
                    lease_owner=f'session:{rev_sess_id}', lease_expires_at=self.clock.now() + 60.0,
                ))
                state_holder['rev_sess'] = rev_sess_id
                return SimpleNamespace(dispatched=('wo-rev-8',), completed=(), scheduling_wait=False)
            return SimpleNamespace(dispatched=(), completed=(), scheduling_wait=False)

        def fake_plan_round(tid: str):
            state_holder['plan_calls'] += 1
            if state_holder['plan_calls'] == 1:
                _, dep_sess = self._start_running_work(tid, 'wo-dep-8', 'deployment_engineer')
                state_holder['dep_sess'] = dep_sess.session_id
                self.store.create_work_order(WorkOrder(
                    'wo-st-8', tid, 'audit static', ('c1',), 'vuln_sqli',
                    status=statuses.RUNNING, research_stage='lab:static',
                ))
                return self._record_lead_plan(tid, materialized=('wo-dep-8', 'wo-st-8'))
            deliveries = self.store.latest_deliveries_for_task(tid)
            obs = {}
            for wid in ('wo-dep-8', 'wo-st-8', 'wo-rev-8'):
                row = self.store.load_work_order(wid)
                if row is not None and wid in deliveries:
                    obs[wid] = {'status': row.record.status, 'delivery_id': deliveries[wid]['delivery_id']}
            done = self.store.load_work_order('wo-dep-8').record.status == statuses.COMPLETED
            return self._record_lead_plan(tid, stop_recommendation=done, observed_results=obs)

        conductor.plan_round = fake_plan_round
        conductor.dispatch_batch = fake_dispatch_batch

        conductor._drive_convergence(task_id)

        self.assertTrue(state_holder['review_dispatched'])
        self.assertTrue(state_holder['review_before_plan_waited'])
        # Turn 1 (dispatch) + Turn 2 (settled wo-st-8 & wo-rev-8) + Turn 3 (wo-dep-8 done) = 3 turns total!
        self.assertEqual(state_holder['plan_calls'], 3)

    # ------------------------------------------------------------------
    # 9. input_wait_reason defeats suppression & v2 invalidate(blocked=True)
    #    wakes Lead immediately in _drive_convergence
    # ------------------------------------------------------------------
    def test_09_input_wait_and_v2_invalidation_defeat_suppression(self):
        # (a) Unresolved dialogue input (input_wait_reason) defeats suppression
        tid_wait = 'task-input-wait'
        self._seed_task(tid_wait, policy=policy_from_config({'research_order': 'adaptive'}))
        self._record_lead_plan(tid_wait)
        observed = current_inputs(self.store, tid_wait, now=self.clock.now(), interval_s=30.0)
        self._start_running_work(tid_wait, 'wo-wait-dep', 'deployment_engineer')
        self._bump_env_by_work(tid_wait, 'wo-wait-dep', stage='execution', status='running')
        changed = current_inputs(self.store, tid_wait, now=self.clock.now(), interval_s=30.0) - observed
        conductor = self._build_conductor(_StubKernel(self.store, self.clock))
        self.assertTrue(conductor._is_routine_active_environment_delta(tid_wait, changed, observed))
        # Add an unrouted user dialogue input (triggers input_wait_reason without pending_messages)
        self.repo.save('conversation_messages', 'msg-unrouted-1', {
            'message_id': 'msg-unrouted-1', 'task_id': tid_wait, 'role': 'user',
            'agent_id': None, 'text': 'pause and focus on auth', 'routing_state': 'received',
            'status': 'pending', 'created_at': self.clock.now(),
        }, 0)
        self.assertFalse(conductor._is_routine_active_environment_delta(tid_wait, changed, observed))

        # (b) v2 deployment_first invalidate(blocked=True) wakes Lead immediately while wo-deploy runs
        tid_v2 = 'task-v2-inv'
        self._seed_task(tid_v2, policy=policy_from_config({'research_order': 'deployment_first'}))
        holder = {'sess_id': None, 'plan_calls': 0, 'woken_on_inv': False}

        def on_wait(tick: int):
            if tick == 1:
                self._bump_env_by_work(tid_v2, 'wo-v2-inv', stage='deployment', status='running')
            elif tick == 2:
                invalidate_environment(self.store, self.ids, tid_v2, 'cleanup_unconfirmed', blocked=True)
            elif tick >= 3:
                self._bump_env_by_work(tid_v2, 'wo-v2-inv', stage='readiness', status='ready')
                self._finish_work(tid_v2, 'wo-v2-inv', holder['sess_id'], status=statuses.COMPLETED)

        kernel_v2 = _StubKernel(self.store, self.clock, on_wait=on_wait)
        conductor_v2 = self._build_conductor(kernel_v2)

        def fake_plan_v2(tid: str):
            holder['plan_calls'] += 1
            if holder['plan_calls'] == 1:
                _, sess = self._start_running_work(tid, 'wo-v2-inv', 'deployment_engineer')
                holder['sess_id'] = sess.session_id
                return self._record_lead_plan(tid, materialized=('wo-v2-inv',))
            if holder['plan_calls'] == 2:
                self.assertEqual(self.store.load_work_order('wo-v2-inv').record.status, statuses.RUNNING)
                self.assertTrue(environment_for(self.store, tid).get('needs_reverify'))
                holder['woken_on_inv'] = True
                return self._record_lead_plan(tid)
            deliveries = self.store.latest_deliveries_for_task(tid)
            return self._record_lead_plan(
                tid, stop_recommendation=True,
                observed_results={'wo-v2-inv': {'status': statuses.COMPLETED,
                                                'delivery_id': deliveries['wo-v2-inv']['delivery_id']}},
            )

        conductor_v2.plan_round = fake_plan_v2
        conductor_v2.dispatch_batch = lambda _tid, **_kw: SimpleNamespace(
            dispatched=(), completed=(), scheduling_wait=False,
        )
        conductor_v2._drive_convergence(tid_v2)
        self.assertTrue(holder['woken_on_inv'])
        self.assertEqual(holder['plan_calls'], 3)


if __name__ == '__main__':
    unittest.main()
