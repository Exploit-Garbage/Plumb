"""Regression tests for Task-19 root-cause fixes (P0/P1/P2) and fail-closed redlines.

Covers:
  - P0-1: Lead malformed-JSON quoted-stutter clean-thread retry (3x normal / 1x input_ids &
          review_only), preserving fail-closed repair_content_problem rejection, moving
          _lead_retry_budget reset past judge_lead_format, dual-session cleanup_confirmed=True
          check, owner_session_id correction lease release, delivery_formats supersession,
          and malformed_model_output / model_output_fault taxonomy.
  - P0-2: WAITING dynamic_prober retains VERIFYING ownership, maybe_auto_dispatch_dynamic_prober
          excludes active bound keys & links retry replacements, 7-point fail-closed
          ledger-settled micro-batch supersession contract (strictly excluding CONDITION_BLOCKED,
          unconfirmed cleanup, wildcard probers, unaccepted/non-completed settlers), and
          /continue zombie-resurrection & dead-clone prevention.
  - P0-3: Decoupling formal research report freshness from post-report planning_block
          (while preserving PURPOSE_BLOCKED_SNAPSHOT S1/S2 planning_block checks),
          settlement.formal_report delivery_id & stale mapping, and zero_days_exported dict
          finding_count projection.
  - P1-1: EnvironmentService._verify active_verify_work_order_id + exception rollback
          (service_ready=False, needs_reverify=True), ensure_preparation live-session guard
          + crash-orphan reconciliation, and _create_order generation bump.
  - P1-2: Non-disruptive candidate micro-batch priority ahead of lifecycle/restart mutations,
          scoped 1-shot post-recovery recoverable_condition_blocked_keys advisory spine_next
          ordering, with zero hard report_writer gate deadlocks.
  - P2-1: NativeGoalControl.pause_goal eliminating redundant pre-pause get() race, bounded
          slice-budget active-turn drain preserving honest usage without fabrication,
          turn/started replay, and Notification.usage_turn_id nested turn.id fallback.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from plumb.cli.planning_display import planning_text
from plumb.cli.terminal_render import health_summary_lines
from plumb.contracts.budget import Budget
from plumb.contracts.deployment_policy import policy_from_config
from plumb.contracts.executor import CapabilityRequest, FeatureSet, SessionRequest, UsageRecord
from plumb.contracts.host_tools import COLLECTION as GRANT_COLLECTION
from plumb.contracts.io_registry import PortType
from plumb.contracts.plan import ProposedWorkOrder
from plumb.executor.app_server import AppServerPolicy
from plumb.executor.app_server_protocol import Notification
from plumb.executor.base import SessionResult
from plumb.executor.native_goal_runtime import NativeGoalRuntime, replay_terminal_content
from plumb.executor.native_goal_state import NativeGoalState
from plumb.kernel import gates, statuses
from plumb.kernel.ids import IdSequencer
from plumb.kernel.lease import LeaseManager
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.limited_report import (
    PURPOSE_BLOCKED_SNAPSHOT,
    basis_matches,
    source_basis,
)
from plumb.kernel.loop import KernelLoop
from plumb.kernel.port_bus import (
    PACKET_ACCEPTED,
    build_planner_view,
    publish_packet,
)
from plumb.kernel.port_publication import publish_delivery_ports_and_ledger
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.replacement_failures import materialize_operator_research_replacements
from plumb.kernel.report_closure import freeze_report_basis, report_state
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.runtime_prerequisites import (
    RUNTIME_PREREQUISITE_WAIT,
    pending_gap_requests,
    record_gap_request,
)
from plumb.kernel.runtime_recovery import (
    DEDUP_AUTO_VERIFY_REASON,
    recover_startup_failures,
)
from plumb.kernel.store import KernelStore, Stored
from plumb.kernel.vuln_ledger import (
    STATE_CONDITION_BLOCKED,
    STATE_DYNAMIC_EXISTS,
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    VULN_LEDGER,
    VulnLedgerReducer,
)
from plumb.kernel.work_replacement import (
    MICRO_BATCH_SUPERSEDED_EVENT,
    ledger_settled_prober_supersessions,
    reconcile_settled_prober_micro_batches,
    replacements,
)
from plumb.persistence.environment_state import initialize as init_environment, save as save_environment
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import SessionRuntime
from plumb.service.environment import EnvironmentService
from plumb.service.recovery import _requeue_cancelled
from plumb.service.task_health import build_task_observability
from plumb.workflow.conductor import gate
from plumb.workflow.conductor.coverage import coverage_matrix, open_criteria
from plumb.workflow.conductor.goal import build_convergence_audit
from plumb.workflow.conductor.lead_format import blocked_input_review, latest_lead_format
from plumb.workflow.conductor.loop import ConductorLoop
from plumb.workflow.conductor.plan_correction import (
    current_correction,
    record_plan_problem,
)
from plumb.workflow.conductor.planning_status import (
    planning_status,
    record_problem,
    retry_requested,
)
from plumb.workflow.conductor.planning_wait import _new_inputs as planning_wait_new_inputs
from plumb.workflow.constrained_state import blocking_state
from plumb.workflow.dag_engine import (
    ensure_task_port_bus,
    maybe_auto_dispatch_dynamic_prober,
)
from plumb.workflow.environment import ensure_preparation


class _FixedClock:
    def __init__(self, start: float = 1797280000.0):
        self.t = start

    def now(self) -> float:
        self.t += 1.0
        return self.t


class _ScriptedLeadExecutor:
    def __init__(self, outputs):
        self._outputs = list(outputs)
        self.requests = []

    def run(self, request):
        self.requests.append(request)
        if not self._outputs:
            raise AssertionError('Unexpected extra executor call')
        item = self._outputs.pop(0)
        return item(request) if callable(item) else item


def _valid_plan_dict(narrative: str = 'Clean-thread plan recovered.') -> dict:
    return {
        'progress_narrative': narrative,
        'next_work_orders': [],
        'stop_recommendation': False,
        'input_resolutions': [],
        'repair_resolutions': [],
        'gap_assignments': [],
        'environment_responsibilities': [],
        'runtime_gap_resolutions': [],
        'materials_index': None,
    }


def _stuttered_lead_json() -> str:
    """Exact Task-19 lead-590 failure shape: quoted repeated key stutter -> Expecting ',' delimiter."""
    return (
        '{"progress_narrative":"Plan check" "progress_narrative":"Plan check completed",'
        '"next_work_orders":[],"stop_recommendation":false,'
        '"input_resolutions":[],"repair_resolutions":[],"gap_assignments":[],'
        '"environment_responsibilities":[],"runtime_gap_resolutions":[],"materials_index":null}'
    )


class Task19RootCauseFixesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = Repository(self.root / 'state.sqlite')
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()
        self.clock = _FixedClock()
        self.product_dir = self.root / 'product'
        self.product_dir.mkdir(parents=True, exist_ok=True)
        self.sessions_root = self.root / 'sessions'
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        self._task_policies = {}

    def tearDown(self):
        self.tmp.cleanup()

    def _seed_task(self, task_id: str, *, policy=None, status: str = statuses.RUNNING,
                   goal_criteria: tuple[str, ...] = ('Deliver verified RCE',)):
        task = Task(
            task_id=task_id,
            product_id='example-app',
            goal='远程目录: /srv/lab/example-app。目标：研究产出未授权rce0day',
            scope='authorized',
            mode='research',
            status=status,
            read_roots=(str(self.product_dir),),
            goal_criteria=goal_criteria,
        )
        self.store.create_task(task)
        self.store.save_budget(task_id, BudgetLedger().as_dict(), 0)
        bind_research_contract(self.store, task, self.clock.now())
        eff_policy = policy or policy_from_config({'research_order': 'deployment_first'})
        self._task_policies[task_id] = eff_policy
        self.repo.save(GRANT_COLLECTION, task_id, {
            'task_id': task_id,
            'services': [],
            'environment_workflow': False,
            'deployment_policy': eff_policy,
        }, 0)
        return task_id

    def _build_conductor(self, executor):
        profile_dir = self.root / 'profiles' / 'conductor'
        profile_dir.mkdir(parents=True, exist_ok=True)
        (profile_dir / 'AGENTS.md').write_text(
            '---\nexpert_id: "conductor"\n---\n# Conductor Test Profile\n',
            encoding='utf-8',
        )
        (profile_dir / 'MANIFEST.json').write_text('{"must_read": []}\n', encoding='utf-8')
        mount_fn = lambda **_kw: {'experts': [{'expert_id': 'conductor', 'role': 'lead', 'path': str(profile_dir)}]}
        lease = LeaseManager(self.store, self.clock)
        kernel = KernelLoop(
            store=self.store,
            executor=executor,
            lease_manager=lease,
            evidence_store=self.evidence,
            clock=self.clock,
            ids=self.ids,
            mount=mount_fn,
            product_id='example-app',
        )
        conductor = ConductorLoop(
            store=self.store,
            executor=executor,
            kernel_loop=kernel,
            ids=self.ids,
            mount=mount_fn,
            product_id='example-app',
        )
        return conductor, kernel

    def _finish_receipt(self, task_id: str, session_id: str, *, cleanup_confirmed: bool = True):
        SessionRuntime(self.evidence, task_id, session_id).append(
            {'phase': 'finished', 'cleanup_confirmed': cleanup_confirmed, 'exit_code': 0},
        )

    def _seed_env_ready(self, task_id: str, *, container: str = 'example-app-task19'):
        policy = self._task_policies.get(task_id) or policy_from_config({'research_order': 'deployment_first'})
        loaded_grant = self.repo.load(GRANT_COLLECTION, task_id)
        grant_rev = loaded_grant[1] if loaded_grant else 0
        self.repo.save(GRANT_COLLECTION, task_id, {
            'task_id': task_id,
            'services': [],
            'environment_workflow': True,
            'deployment_policy': policy,
            'node': {'host': '127.0.0.1', 'python': 'python3', 'product_dir': '/srv/lab/example-app'},
        }, grant_rev)
        state = init_environment(self.store, self.ids, task_id)
        ready_state = {
            **state,
            'deployment_policy': policy,
            'stage': 'readiness',
            'status': 'ready',
            'generation': state['generation'] + 1,
            'deployment_spec': {
                'mode': 'container',
                'readiness': {'service': {'kind': 'docker', 'name': container}, 'ports': [34222]},
            },
            'verification': {
                'spec': {'service': {'kind': 'docker', 'container': container}},
                'checks': {'ready': True, 'service': {'container': container, 'running': True}},
                'generation': state['generation'] + 1,
                'evidence_ids': ['lab-ready-1'],
            },
            'needs_reverify': False,
            'invalidated_reason': None,
            'deployment_failure': None,
        }
        save_environment(self.store, self.ids, ready_state, text='ready')
        return ready_state

    def _put_blob(self, task_id: str, eid: str, content: bytes) -> dict:
        self.evidence.put(task_id, eid, content, kind='artifact')
        return {
            'artifact_ref': eid,
            'sha256': hashlib.sha256(content).hexdigest(),
            'bytes': len(content),
        }

    def _seed_streaming_prober_setup(self, task_id: str, point_specs: list[tuple[str, str, str]]):
        """Seed RuntimeEnvState + StaticCandidateBundle + VulnLedger entries."""
        self._seed_env_ready(task_id)
        ensure_task_port_bus(self.store, self.evidence, self.ids, task_id)
        env_meta = self._put_blob(
            task_id, f'{task_id}-env-blob',
            json.dumps({'ready': True, 'base_url': 'http://127.0.0.1:8080'}).encode('utf-8'),
        )
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-env-init',
            delivery_id='del-10',
            artifacts=[{'relative_path': 'deployment_result.json', **env_meta}],
            capabilities=('container_up', 'http_reachable', 'app_initialized', 'auth_ready'),
            summary_meta={'ready': True, 'base_url': 'http://127.0.0.1:8080'},
            status=PACKET_ACCEPTED,
        )
        by_expert: dict[str, list[dict]] = {}
        for expert_id, point_id, summary in point_specs:
            pt_meta = self._put_blob(
                task_id, f'{task_id}-pt-{point_id}',
                json.dumps({
                    'point_id': point_id,
                    'entry_point': f'/api/{point_id}',
                    'vuln_class': 'code_exec',
                    'summary': summary,
                }).encode('utf-8'),
            )
            by_expert.setdefault(expert_id, []).append({
                'point_id': point_id,
                'summary': summary,
                'artifact': {'relative_path': f'points/{point_id}/point.json', **pt_meta},
            })
        for idx, (expert_id, items) in enumerate(by_expert.items(), start=1):
            publish_packet(
                self.store, task_id=task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                producer_expert_id=expert_id, work_order_id=f'wo-stat-{idx}',
                delivery_id=f'del-2{idx}',
                artifacts=[it['artifact'] for it in items],
                summary_meta={
                    'candidate_point_count': len(items),
                    'point_ids': [it['point_id'] for it in items],
                },
                status=PACKET_ACCEPTED,
            )
            VulnLedgerReducer.record_static_candidates(
                self.store, task_id=task_id, product_id='example-app',
                source_expert_id=expert_id,
                point_ids=[it['point_id'] for it in items],
                delivery_id=f'del-2{idx}',
            )
            for it in items:
                rec_id = f'{task_id}::{expert_id}::{it["point_id"]}'
                lrow, lrev = self.repo.load(VULN_LEDGER, rec_id)
                self.repo.save(VULN_LEDGER, rec_id, {**lrow, 'summary': it['summary']}, lrev)

    # ------------------------------------------------------------------
    # 1. P0-1: Lead malformed JSON clean-thread retry & fault taxonomy
    # ------------------------------------------------------------------
    def test_01_p0_lead_malformed_json_stutter_retry_recovery_and_exhaustion(self):
        # (A) Task-19 lead-590 stutter -> lead-591 unpreservable deletion (still rejected!) ->
        #     lead-592 automatic clean-thread retry succeeds + releases lead-590 correction lease.
        self._seed_task('task-mal-ok', goal_criteria=())
        # Pre-seed a pending semantic correction so lead-590 claims it and lead-591 must release owner lead-590.
        record_plan_problem(
            self.store, 'task-mal-ok', 'lead-prev', 'prior semantic issue',
            {}, 0, review_only=False,
        )

        def _stutter_turn(req):
            sid = Path(req.session_dir).name
            self._finish_receipt(req.task_id, sid, cleanup_confirmed=True)
            return SessionResult(
                task_id=req.task_id, output=None,
                output_error="Expecting ',' delimiter (line 1, column 36, char 35).",
                final_text=_stuttered_lead_json(),
                usage=UsageRecord(input_tokens=100, output_tokens=50, complete=True),
            )

        def _deleted_repair_turn(req):
            sid = Path(req.session_dir).name
            self._finish_receipt(req.task_id, sid, cleanup_confirmed=True)
            repaired = _valid_plan_dict('Plan check completed')
            return SessionResult(
                task_id=req.task_id, output=repaired,
                final_text=json.dumps(repaired, ensure_ascii=False),
                usage=UsageRecord(input_tokens=60, output_tokens=40, complete=True),
            )

        def _clean_retry_ok(req):
            sid = Path(req.session_dir).name
            self._finish_receipt(req.task_id, sid, cleanup_confirmed=True)
            plan = _valid_plan_dict('Recovered cleanly on fresh thread')
            return SessionResult(
                task_id=req.task_id, output=plan,
                final_text=json.dumps(plan, ensure_ascii=False),
                usage=UsageRecord(input_tokens=80, output_tokens=30, complete=True),
            )

        exec_ok = _ScriptedLeadExecutor([_stutter_turn, _deleted_repair_turn, _clean_retry_ok])
        conductor_ok, _ = self._build_conductor(exec_ok)
        outcome_ok = conductor_ok.plan_round('task-mal-ok')
        self.assertFalse(outcome_ok.plan_rejected, outcome_ok.reason)
        self.assertEqual(outcome_ok.narrative, 'Recovered cleanly on fresh thread')
        self.assertEqual(len(exec_ok.requests), 3)
        self.assertEqual(exec_ok.requests[1].tool_profile, 'format_repair')
        self.assertIn('malformed-output recovery', exec_ok.requests[2].prompt)
        self.assertNotIn('Previous planning output was rejected; correct its format:', exec_ok.requests[2].prompt)
        self.assertNotIn('Plan check" "progress_narrative', exec_ok.requests[2].prompt)
        self.assertIsNone(planning_status(self.store, 'task-mal-ok'))
        self.assertEqual(conductor_ok._lead_retry_budget_load('task-mal-ok'), 0)
        # Verify lead-591's format repair was STILL fail-closed rejected in decisions trail!
        decs = self.store.list_decisions('task-mal-ok')
        self.assertTrue(any('cannot prove preservation' in str(d.get('reason', '')) for d in decs))
        # Verify prior planning_corrections was not stuck in running!
        corr = current_correction(self.store, 'task-mal-ok')
        self.assertTrue(corr is None or corr.get('state') != 'running')

        # (B) Exhaustion bounded at 1 initial + 3 retries (= 4 stutter+repair cycles = 8 calls, NO infinite loop!)
        self._seed_task('task-mal-fail', goal_criteria=())
        exec_fail = _ScriptedLeadExecutor([_stutter_turn, _deleted_repair_turn] * 4)
        conductor_fail, _ = self._build_conductor(exec_fail)
        outcome_fail = conductor_fail.plan_round('task-mal-fail')
        self.assertTrue(outcome_fail.plan_rejected)
        self.assertTrue(outcome_fail.malformed_model_output)
        self.assertEqual(len(exec_fail.requests), 8)
        prob = planning_status(self.store, 'task-mal-fail')
        self.assertIsNotNone(prob)
        self.assertEqual(prob['failure_kind'], 'malformed_model_output')
        self.assertIn('模型格式损坏受阻', planning_text({'planning': prob}))
        blockers = blocking_state(self.store, 'task-mal-fail')['current_blockers']
        ctrl = next(b for b in blockers if b['code'] == 'malformed_model_output')
        self.assertEqual(ctrl['category'], 'executor_runtime')
        self.assertNotIn('宿主修复协议', ctrl['resume_condition'])

        # Health classification must distinguish model_output_fault from internal_fault!
        t_fail = self.store.load_task('task-mal-fail')
        self.store.save_task(Stored(t_fail.record.with_status(statuses.BLOCKED), t_fail.revision))
        obs = build_task_observability(self.store, 'task-mal-fail', current_blockers=blockers)
        self.assertEqual(obs['health']['terminal_classification'], 'model_output_fault')
        self.assertIn('active_malformed_model_output', {w['code'] for w in obs['health']['warnings']})

        # (C) planning_wait._new_inputs auto-resumes malformed_model_output!
        t_fail2 = self.store.load_task('task-mal-fail')
        self.store.save_task(Stored(t_fail2.record.with_status(statuses.RUNNING), t_fail2.revision))
        planning_wait_new_inputs(conductor_fail, 'task-mal-fail', frozenset({('result', 'wo-x', 'completed', 'del-x')}))
        self.assertIsNone(planning_status(self.store, 'task-mal-fail'))
        self.assertTrue(retry_requested(self.store, 'task-mal-fail'))

        # (D) Fail-closed dual cleanup check: source lead-590 cleanup_confirmed=False blocks retry
        #     even when repair lead-591 has cleanup_confirmed=True!
        self._seed_task('task-mal-uncleaned', goal_criteria=())

        def _uncleaned_stutter(req):
            sid = Path(req.session_dir).name
            self._finish_receipt(req.task_id, sid, cleanup_confirmed=False)
            return SessionResult(
                task_id=req.task_id, output=None,
                output_error="Expecting ',' delimiter (line 1, column 36, char 35).",
                final_text=_stuttered_lead_json(),
                usage=UsageRecord(input_tokens=100, output_tokens=50, complete=True),
            )

        exec_uc = _ScriptedLeadExecutor([_uncleaned_stutter, _deleted_repair_turn])
        conductor_uc, _ = self._build_conductor(exec_uc)
        outcome_uc = conductor_uc.plan_round('task-mal-uncleaned')
        self.assertTrue(outcome_uc.plan_rejected)
        self.assertTrue(outcome_uc.malformed_model_output)
        self.assertEqual(len(exec_uc.requests), 2)  # 0 clean-thread retries!
        self.assertEqual(planning_status(self.store, 'task-mal-uncleaned')['failure_kind'], 'malformed_model_output')

        # (E) Format-repair exhausted (syntax fails MAX_REPAIRS+1 times) supersedes delivery_formats
        #     and retries cleanly on a fresh thread (12th call succeeds)!
        from plumb.kernel.format_recovery import MAX_REPAIRS

        self._seed_task('task-mal-exhaust', goal_criteria=())
        exec_exh = _ScriptedLeadExecutor([_stutter_turn] * (MAX_REPAIRS + 1) + [_clean_retry_ok])
        conductor_exh, _ = self._build_conductor(exec_exh)
        outcome_exh = conductor_exh.plan_round('task-mal-exhaust')
        self.assertFalse(outcome_exh.plan_rejected, outcome_exh.reason)
        self.assertEqual(len(exec_exh.requests), MAX_REPAIRS + 2)
        self.assertEqual(self.store.load_task('task-mal-exhaust').record.status, statuses.RUNNING)

        # (E2) Unrecoverable mixed prose + broken JSON (protocol_content_unrecoverable) routes to
        #      bounded clean-thread retry and recovers cleanly!
        self._seed_task('task-mal-unrec', goal_criteria=())

        def _unrecoverable_turn(req):
            sid = Path(req.session_dir).name
            self._finish_receipt(req.task_id, sid, cleanup_confirmed=True)
            return SessionResult(
                task_id=req.task_id, output=None,
                output_error='Unterminated string (line 1, column 12, char 11).',
                final_text='{"progress_narrative": "unterminated prose without closing quote',
                usage=UsageRecord(input_tokens=40, output_tokens=20, complete=True),
            )

        exec_unrec = _ScriptedLeadExecutor([_unrecoverable_turn, _clean_retry_ok])
        conductor_unrec, _ = self._build_conductor(exec_unrec)
        outcome_unrec = conductor_unrec.plan_round('task-mal-unrec')
        self.assertFalse(outcome_unrec.plan_rejected, outcome_unrec.reason)
        self.assertEqual(len(exec_unrec.requests), 2)
        self.assertIn('malformed-output recovery', exec_unrec.requests[1].prompt)

        # (F) review_only=True caps malformed retries at 1, keeps persistent retry budget at 0,
        #     and arms blocked_input_review on exhaustion!
        self._seed_task('task-mal-revonly', goal_criteria=())
        self.store.append_decision(self.ids.mint('op'), {
            'by': 'operator', 'task_id': 'task-mal-revonly', 'disposition': 'note',
            'audience': 'lead', 'input_id': 'inp-m1', 'note': 'Review note',
            'input_status': 'queued', 'simulation': True,
        })
        def _stutter_turn_ro(req):
            sid = Path(req.session_dir).name
            self._finish_receipt(req.task_id, sid, cleanup_confirmed=True)
            stuttered = (
                '{"progress_narrative":"Review" "progress_narrative":"Review ok",'
                '"next_work_orders":[],"stop_recommendation":false,'
                '"input_assessments":[{"input_id":"inp-m1","disposition":"deferred","reason":"ok","next_step":"defer"}],'
                '"input_resolutions":[],"repair_resolutions":[],"gap_assignments":[],'
                '"environment_responsibilities":[],"runtime_gap_resolutions":[],"materials_index":null}'
            )
            return SessionResult(
                task_id=req.task_id, output=None,
                output_error="Expecting ',' delimiter (line 1, column 32, char 31).",
                final_text=stuttered,
                usage=UsageRecord(input_tokens=100, output_tokens=50, complete=True),
            )

        def _deleted_repair_turn_ro(req):
            sid = Path(req.session_dir).name
            self._finish_receipt(req.task_id, sid, cleanup_confirmed=True)
            repaired = {
                **_valid_plan_dict('Review ok'),
                'input_assessments': [{
                    'input_id': 'inp-m1', 'disposition': 'deferred', 'reason': 'ok', 'next_step': 'defer',
                }],
            }
            return SessionResult(
                task_id=req.task_id, output=repaired,
                final_text=json.dumps(repaired, ensure_ascii=False),
                usage=UsageRecord(input_tokens=60, output_tokens=40, complete=True),
            )

        exec_ro = _ScriptedLeadExecutor([
            _stutter_turn_ro, _deleted_repair_turn_ro,
            _stutter_turn_ro, _deleted_repair_turn_ro,
        ])
        conductor_ro, _ = self._build_conductor(exec_ro)
        outcome_ro = conductor_ro.plan_round('task-mal-revonly', review_only=True)
        self.assertTrue(outcome_ro.plan_rejected)
        self.assertTrue(outcome_ro.malformed_model_output)
        self.assertEqual(len(exec_ro.requests), 4)  # 1 initial + 1 retry (each stutter+repair)
        self.assertEqual(conductor_ro._lead_retry_budget_load('task-mal-revonly'), 0)
        self.assertIsNotNone(blocked_input_review(self.store, 'task-mal-revonly'))
        self.assertIn('protocol_blocked: Leader input assessment could not be repaired.', outcome_ro.reason)

        # (G) review_only=True syntax-repair exhaustion (MAX_REPAIRS+1 stutters) supersedes ONLY
        #     the current round's FORMATS row so the 1 authorized clean-thread retry actually executes!
        self._seed_task('task-mal-ro-exh', goal_criteria=())
        self.store.append_decision(self.ids.mint('op'), {
            'by': 'operator', 'task_id': 'task-mal-ro-exh', 'disposition': 'note',
            'audience': 'lead', 'input_id': 'inp-m1', 'note': 'Review note 2',
            'input_status': 'queued', 'simulation': True,
        })
        exec_ro_exh = _ScriptedLeadExecutor([_stutter_turn_ro] * (MAX_REPAIRS + 1) + [_deleted_repair_turn_ro])
        conductor_ro_exh, _ = self._build_conductor(exec_ro_exh)
        outcome_ro_exh = conductor_ro_exh.plan_round('task-mal-ro-exh', review_only=True)
        self.assertFalse(outcome_ro_exh.plan_rejected, outcome_ro_exh.reason)
        self.assertEqual(len(exec_ro_exh.requests), MAX_REPAIRS + 2)
        self.assertIn('malformed-output recovery', exec_ro_exh.requests[-1].prompt)
        self.assertNotIn('Previous planning output was rejected; correct its format:', exec_ro_exh.requests[-1].prompt)

    # ------------------------------------------------------------------
    # 2. P0-2: WAITING retains VERIFYING + 7-point supersession + /continue
    # ------------------------------------------------------------------
    def test_02_p0_auto_verify_waiting_retains_verifying_and_7_point_supersession_contract(self):
        # (A) WAITING dynamic_prober retains VERIFYING ownership & blocks cloning of its 3 keys
        #     while allowing streaming dispatch of unrelated unverified keys.
        task_w = self._seed_task('task-wait-own')
        self._seed_streaming_prober_setup(task_w, [
            ('vuln_code_exec', 'a1-first', 'normal http request'),
            ('vuln_code_exec', 'a2-second', 'normal http request'),
            ('vuln_code_exec', 'a3-third', 'normal http request'),
            ('vuln_code_exec', 'z4-other', 'normal http request'),
        ])
        wo1_id = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_w, now=self.clock.now())
        self.assertIsNotNone(wo1_id)
        s_wo1 = self.store.load_work_order(wo1_id)
        s_wo1 = self.store.save_work_order(Stored(s_wo1.record.with_status(statuses.RUNNING).with_attempt(), s_wo1.revision))
        sess1 = Session('sess-w1', wo1_id, task_w, 'expert', status=statuses.SESSION_RUNNING)
        self.store.create_session(sess1)

        _, kernel = self._build_conductor(_ScriptedLeadExecutor([]))
        self.evidence.put(task_w, 'ev-1', b'gap evidence', kind='observation')
        gap_outcome = gates.GateOutcome(
            gates.PARTIAL,
            'missing_lifecycle_input',
            runtime_prerequisite_gaps=({
                'gap_id': 'g-1', 'condition_kind': 'missing_lifecycle_input',
                'target': '127.0.0.1:8080', 'minimum_condition': 'restart service',
                'evidence_refs': ['ev-1'],
            },),
        )
        res_w1 = SessionResult(
            task_id=task_w, output={'status': 'partial'},
            usage=UsageRecord(input_tokens=10, output_tokens=5, complete=True),
        )
        stored_sess1 = self.store.load_session('sess-w1')
        # Exercise full KernelLoop._record (NOT just _settle_work_order_state) so the early
        # _record rollback guard at kernel/loop.py:632-642 is verified end-to-end!
        with self.store.transaction() as tx:
            kernel._record(tx, s_wo1, stored_sess1, gap_outcome, res_w1, stale=False, artifacts=())

        wo1_after = self.store.load_work_order(wo1_id).record
        self.assertEqual(wo1_after.status, statuses.WAITING)
        for pid in ('a1-first', 'a2-second', 'a3-third'):
            ent = VulnLedgerReducer.get_entry(self.store, task_w, 'vuln_code_exec', pid)
            self.assertEqual(ent.state, STATE_VERIFYING)
            self.assertEqual(ent.verifier_work_order_id, wo1_id)

        # Also seed a WAITING dynamic_prober using 3-part packet-qualified selector for z4-other
        # to prove maybe_auto_dispatch_dynamic_prober normalizes source:pkt-X:point selectors!
        wo_pkt_wait = WorkOrder(
            'wo-pkt-wait', task_w, 'manual pkt probe', ('ok',), 'dynamic_prober',
            status=statuses.WAITING, waiting_for='runtime_prerequisite_gap',
            port_bindings={'unverified_vuln_keys': ['vuln_code_exec:pkt-99:z4-other']},
        )
        self.store.create_work_order(wo_pkt_wait)
        self.assertIsNone(maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_w, now=self.clock.now()))
        # Once wo-pkt-wait completes/blocks out of WAITING, z4-other dispatches (and a1/a2/a3 remain protected!).
        s_pw = self.store.load_work_order('wo-pkt-wait')
        self.store.save_work_order(Stored(s_pw.record.with_status(statuses.CANCELLED), s_pw.revision))

        # Next streaming tick MUST NOT clone a1/a2/a3; it dispatches ONLY z4-other!
        wo2_id = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_w, now=self.clock.now())
        self.assertIsNotNone(wo2_id)
        wo2 = self.store.load_work_order(wo2_id).record
        self.assertEqual(wo2.port_bindings['unverified_vuln_keys'], ['vuln_code_exec:z4-other'])

        # (B) 7-Point Fail-Closed Ledger-Settled Supersession Contract (Task-19 wo-308 vs wo-309)
        task_s = self._seed_task('task-sup-308')
        keys3 = [
            'vuln_code_exec:ce15-appserver',
            'vuln_code_exec:ce15-compute',
            'vuln_code_exec:ce15-proxy',
        ]
        self._seed_streaming_prober_setup(task_s, [
            ('vuln_code_exec', 'ce15-appserver', 'supervisor argv restart'),
            ('vuln_code_exec', 'ce15-compute', 'supervisor argv restart'),
            ('vuln_code_exec', 'ce15-proxy', 'supervisor argv restart'),
        ])
        wo308 = WorkOrder(
            'wo-308', task_s, 'verify 3 points', ('Deliver dynamic_verification_result.json',),
            'dynamic_prober', status=statuses.BLOCKED, attempts=1, operation='research',
            waiting_for='port_inputs_unavailable',
            wait_reason=f'PortBus required inputs are unavailable: unverified_vuln_keys already have settled verdicts: {keys3!r}',
            research_stage='dag:1:auto_verify',
            port_bindings={'unverified_vuln_keys': list(keys3), 'batch_keys_digest': 'abc123456789'},
        )
        wo309 = WorkOrder(
            'wo-309', task_s, 'verify 3 points', ('Deliver dynamic_verification_result.json',),
            'dynamic_prober', status=statuses.COMPLETED, attempts=1, operation='research',
            research_stage='dag:1:auto_verify',
            port_bindings={'unverified_vuln_keys': list(keys3), 'batch_keys_digest': 'abc123456789'},
        )
        self.store.create_work_order(wo308)
        self.store.create_work_order(wo309)
        self.store.create_session(Session('sess-308', 'wo-308', task_s, 'expert', status=statuses.SESSION_BLOCKED))
        self.store.create_session(Session('sess-309', 'wo-309', task_s, 'expert', status=statuses.SESSION_FINISHED))
        # Real Plumb delivery rows join via work_order_id and carry NO task_id field.
        self.repo.save('deliveries', 'del-419', {
            'delivery_id': 'del-419', 'work_order_id': 'wo-308',
            'session_id': 'sess-308', 'attempt': 1, 'disposition': 'partial',
            'reason': 'missing_lifecycle_input',
            'output': {'goal_coverage': [
                {'criterion_id': 'Deliver dynamic_verification_result.json', 'verdict': 'unresolved'},
            ]},
        }, 0)
        self.repo.save('deliveries', 'del-420', {
            'delivery_id': 'del-420', 'work_order_id': 'wo-309',
            'session_id': 'sess-309', 'attempt': 1, 'disposition': 'accepted',
            'reason': 'ok',
            'output': {'goal_coverage': [
                {'criterion_id': 'Deliver dynamic_verification_result.json', 'verdict': 'met'},
            ]},
        }, 0)
        self.repo.save('lab_operations', 'lab-308-1', {
            'operation_id': 'lab-308-1', 'task_id': task_s, 'work_order_id': 'wo-308',
            'status': 'succeeded', 'cleanup_confirmed': True,
        }, 0)
        record_gap_request(
            self.store, self.ids, wo308, 'sess-308', 'del-419',
            gates.GateOutcome(
                gates.PARTIAL, 'missing_lifecycle_input',
                runtime_prerequisite_gaps=({
                    'gap_id': 'g-308', 'condition_kind': 'missing_lifecycle_input',
                    'target': '127.0.0.1:8080', 'minimum_condition': 'restart', 'evidence_refs': ['e1'],
                },),
            ),
        )

        # Negative test 1: 2 DYNAMIC_EXISTS + 1 CONDITION_BLOCKED -> MUST NOT supersede!
        for pid, st in (('ce15-appserver', STATE_DYNAMIC_EXISTS),
                        ('ce15-compute', STATE_DYNAMIC_EXISTS),
                        ('ce15-proxy', STATE_CONDITION_BLOCKED)):
            rec_id = f'{task_s}::vuln_code_exec::{pid}'
            row, rev = self.repo.load(VULN_LEDGER, rec_id)
            self.repo.save(VULN_LEDGER, rec_id, {**row, 'state': st, 'last_delivery_id': 'del-420'}, rev)
        self.assertEqual(ledger_settled_prober_supersessions(self.store, task_s), {})

        # Settle 3rd key to DYNAMIC_EXISTS -> now check Negative test 2: unconfirmed lab cleanup!
        rec3 = f'{task_s}::vuln_code_exec::ce15-proxy'
        row3, rev3 = self.repo.load(VULN_LEDGER, rec3)
        self.repo.save(VULN_LEDGER, rec3, {**row3, 'state': STATE_DYNAMIC_EXISTS, 'last_delivery_id': 'del-420'}, rev3)
        self.repo.save('lab_operations', 'lab-308-unconf', {
            'operation_id': 'lab-308-unconf', 'task_id': task_s, 'work_order_id': 'wo-308',
            'status': 'failed', 'cleanup_confirmed': False,
        }, 0)
        self.assertEqual(ledger_settled_prober_supersessions(self.store, task_s), {})

        # Confirm cleanup -> all 7 invariants satisfied!
        row_u, rev_u = self.repo.load('lab_operations', 'lab-308-unconf')
        self.repo.save('lab_operations', 'lab-308-unconf', {**row_u, 'cleanup_confirmed': True}, rev_u)

        # Negative test 3: Wildcard dynamic_prober (no unverified_vuln_keys) is NEVER superseded.
        self.store.create_work_order(WorkOrder(
            'wo-wild', task_s, 'wildcard probe', ('Deliver result',), 'dynamic_prober',
            status=statuses.BLOCKED, attempts=1, port_bindings={},
        ))
        # Packet-qualified 3-part selector (source:pkt-X:point) resolves when packet producer matches,
        # and fails closed when packet producer mismatches!
        good_pkt = self._put_blob(task_s, 'pkt-good-blob', b'{}')
        pkt_match = publish_packet(
            self.store, task_id=task_s, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_code_exec', work_order_id='wo-stat-good', delivery_id='del-901',
            artifacts=[{'relative_path': 'point.json', **good_pkt}], status=PACKET_ACCEPTED,
        )
        pkt_mismatch = publish_packet(
            self.store, task_id=task_s, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_sqli', work_order_id='wo-stat-bad', delivery_id='del-902',
            artifacts=[{'relative_path': 'point.json', **good_pkt}], status=PACKET_ACCEPTED,
        )
        pkt_match_id = pkt_match['packet_id'] if isinstance(pkt_match, dict) else pkt_match.packet_id
        pkt_mismatch_id = pkt_mismatch['packet_id'] if isinstance(pkt_mismatch, dict) else pkt_mismatch.packet_id
        self.store.create_work_order(WorkOrder(
            'wo-pkt-ok', task_s, '3part ok', ('ok',), 'dynamic_prober',
            status=statuses.BLOCKED, attempts=1,
            port_bindings={'unverified_vuln_keys': [f'vuln_code_exec:{pkt_match_id}:ce15-appserver']},
        ))
        self.store.create_work_order(WorkOrder(
            'wo-pkt-bad', task_s, '3part bad', ('ok',), 'dynamic_prober',
            status=statuses.BLOCKED, attempts=1,
            port_bindings={'unverified_vuln_keys': [f'vuln_code_exec:{pkt_mismatch_id}:ce15-appserver']},
        ))
        sup = ledger_settled_prober_supersessions(self.store, task_s)
        self.assertEqual(sup.get('wo-308'), 'wo-309')
        self.assertEqual(sup.get('wo-pkt-ok'), 'wo-309')
        self.assertNotIn('wo-pkt-bad', sup)
        self.assertNotIn('wo-wild', sup)
        self.assertEqual(replacements(self.store, task_s)['wo-308'], 'wo-309')
        # Settle helper negative-test orders before open_criteria check on wo-308.
        for extra_id, extra_del in (('wo-pkt-ok', 'del-422'), ('wo-pkt-bad', 'del-423')):
            lw = self.store.load_work_order(extra_id)
            self.store.save_work_order(Stored(lw.record.with_status(statuses.COMPLETED), lw.revision))
            self.repo.save('deliveries', extra_del, {
                'delivery_id': extra_del, 'work_order_id': extra_id,
                'session_id': f'sess-{extra_id}', 'attempt': 1, 'disposition': 'accepted',
                'output': {'goal_coverage': [{'criterion_id': 'ok', 'verdict': 'met'}]},
            }, 0)

        # Reconcile emits idempotent event, preserves wo-308 BLOCKED history, clears pending gap & open_criteria!
        reconciled = reconcile_settled_prober_micro_batches(self.store, self.ids, task_s)
        self.assertEqual(reconciled, {'wo-308': 'wo-309'})
        reconcile_settled_prober_micro_batches(self.store, self.ids, task_s)  # idempotent
        sup_events = self.store.list_events(task_s, kinds=(MICRO_BATCH_SUPERSEDED_EVENT,))
        self.assertEqual(len(sup_events), 1)
        self.assertEqual(self.store.load_work_order('wo-308').record.status, statuses.BLOCKED)
        self.assertNotIn('wo-308', pending_gap_requests(self.store, task_s))

        # Settle wo-wild cleanly for convergence/continue assertions on wo-308.
        loaded_wild = self.store.load_work_order('wo-wild')
        self.store.save_work_order(Stored(loaded_wild.record.with_status(statuses.COMPLETED), loaded_wild.revision))
        self.repo.save('deliveries', 'del-421', {
            'delivery_id': 'del-421', 'work_order_id': 'wo-wild',
            'session_id': 'sess-wild', 'attempt': 1, 'disposition': 'accepted',
            'output': {'goal_coverage': [{'criterion_id': 'Deliver result', 'verdict': 'met'}]},
        }, 0)

        self.assertEqual(open_criteria(self.store, task_s), [])
        cov_308 = [r for r in coverage_matrix(self.store, task_s) if r.work_order_id == 'wo-308']
        self.assertEqual(cov_308[0].superseded_by, 'wo-309')
        audit = build_convergence_audit(self.store, task_s)
        self.assertEqual(audit['existing_unclaimable_work'], [])

        # /continue tests: recover_startup_failures does NOT strip wo-308 into unlinked CANCELLED;
        # materialize_operator_research_replacements does NOT mint doomed wo-322;
        # _requeue_cancelled does NOT resurrect superseded or DEDUP_AUTO_VERIFY_REASON orders!
        recover_startup_failures(self.store, self.evidence, task_s, self.clock.now(), explicit_resume=True, ids=self.ids)
        self.assertEqual(self.store.load_work_order('wo-308').record.status, statuses.BLOCKED)
        created_repl = materialize_operator_research_replacements(self.store, self.ids, task_s)
        self.assertEqual(created_repl, ())

        self.store.create_work_order(WorkOrder(
            'wo-dedup-cancelled', task_s, 'dup', ('ok',), 'dynamic_prober',
            status=statuses.CANCELLED, attempts=1, wait_reason=DEDUP_AUTO_VERIFY_REASON,
        ))
        _requeue_cancelled(self.store, task_s, max_attempts=3)
        self.assertEqual(self.store.load_work_order('wo-dedup-cancelled').record.status, statuses.CANCELLED)

    # ------------------------------------------------------------------
    # 3. P0-3: Formal report freshness decoupled from planning_block & task_health
    # ------------------------------------------------------------------
    def test_03_p0_formal_report_freshness_decoupled_from_planning_block_and_task_health_fixes(self):
        task_id = self._seed_task('task-rep-318')
        self._seed_env_ready(task_id)
        wo318 = WorkOrder(
            'wo-318', task_id, 'write report', ('Deliver report',), 'report_writer',
            status=statuses.COMPLETED, attempts=1, research_stage='dag:1:reporting',
        )
        self.store.create_work_order(wo318)
        sess497 = Session('sess-497', 'wo-318', task_id, 'expert', status=statuses.SESSION_FINISHED)
        self.store.create_session(sess497)
        # Freeze basis while planning_status is healthy (planning_block == None).
        freeze_report_basis(self.store, self.ids, wo318, sess497)
        rep_meta = self._put_blob(task_id, 'rep-md', b'# Formal Report')
        self.repo.save('deliveries', 'del-434', {
            'delivery_id': 'del-434', 'task_id': task_id, 'work_order_id': 'wo-318',
            'session_id': 'sess-497', 'attempt': 1, 'disposition': 'accepted',
            'artifacts': [{'relative_path': 'analysis_report.md', 'artifact_ref': 'rep-md'}],
        }, 0)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.PRODUCT_REPORT_BUNDLE,
            producer_expert_id='report_writer', work_order_id='wo-318',
            delivery_id='del-434',
            artifacts=[{'relative_path': 'analysis_report.md', **rep_meta}],
            status=PACKET_ACCEPTED,
        )
        # Independent exit review passed (wo-319 / del-433).
        wo319 = WorkOrder(
            'wo-319', task_id, 'review report', ('Review',), 'report_compliance',
            status=statuses.COMPLETED, attempts=1,
            exit_review_for='wo-318', exit_review_delivery='del-434', exit_review_attempt=1,
        )
        self.store.create_work_order(wo319)
        self.repo.save('deliveries', 'del-433', {
            'delivery_id': 'del-433', 'task_id': task_id, 'work_order_id': 'wo-319',
            'session_id': 'sess-498', 'attempt': 1, 'disposition': 'accepted',
            'reason': 'Independent exit review passed.',
        }, 0)
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'expert_exit_review_settled', 'task_id': task_id,
            'work_order_id': 'wo-318', 'review_work_order_id': 'wo-319',
            'source_delivery_id': 'del-434', 'review_delivery_id': 'del-433',
            'attempt': 1, 'accepted': True, 'outcome': 'accepted', 'simulation': True,
        })

        # Capture blocked-snapshot basis BEFORE planning_block to verify S1 vs S2 stays strict!
        snap_basis_before = source_basis(self.store, task_id)

        # Now a post-report Lead planning fault occurs (lead-591 malformed_model_output)!
        record_problem(
            self.store, self.ids, task_id, 'lead-591',
            'Format repair cannot prove preservation.', self.clock.now(),
            kind='malformed_model_output',
        )
        loaded_t = self.store.load_task(task_id)
        self.store.save_task(Stored(loaded_t.record.with_status(statuses.BLOCKED), loaded_t.revision))

        # 1) Formal research report MUST remain independently_reviewed (NOT stale)!
        rstate = report_state(self.store, task_id)
        self.assertEqual(rstate['status'], 'independently_reviewed')
        self.assertTrue(rstate['reviewed'])
        self.assertTrue(rstate['current'])
        self.assertEqual(rstate['delivery_id'], 'del-434')

        # 2) Blocked snapshot MUST still detect planning_block change (S1 != S2)!
        self.assertFalse(basis_matches(
            self.store, task_id, snap_basis_before, purpose=PURPOSE_BLOCKED_SNAPSHOT,
        ))

        # 3) task_health reports formal_report='reviewed' with delivery_id='del-434',
        #    zero_days_exported=0 (NOT 3 on 3-key dict!), and model_output_fault!
        obs = build_task_observability(
            self.store, task_id,
            zero_day_outputs={'finding_count': 0, 'output_root': '', 'findings': []},
            evidence=self.evidence,
        )
        self.assertEqual(obs['settlement']['formal_report']['status'], 'reviewed')
        self.assertEqual(obs['settlement']['formal_report']['delivery_id'], 'del-434')
        self.assertEqual(obs['progress_axes']['goal']['zero_days_exported'], 0)
        self.assertEqual(obs['health']['terminal_classification'], 'model_output_fault')

        # 4) Genuine new research work order makes formal report stale (and maps to 'stale', NOT 'absent'!)
        self.store.create_work_order(WorkOrder(
            'wo-new-research', task_id, 'new audit', ('audit',), 'vuln_sqli',
            status=statuses.PENDING,
        ))
        obs_stale = build_task_observability(
            self.store, task_id,
            zero_day_outputs={'finding_count': 2, 'output_root': '/var/plumb/0day', 'findings': [{}, {}]},
            evidence=self.evidence,
        )
        self.assertEqual(obs_stale['settlement']['formal_report']['status'], 'stale')
        self.assertEqual(obs_stale['settlement']['formal_report']['delivery_id'], 'del-434')
        self.assertEqual(obs_stale['progress_axes']['goal']['zero_days_exported'], 2)
        rendered = '\n'.join(health_summary_lines({'health': obs_stale['health'],
                                                   'progress_axes': obs_stale['progress_axes'],
                                                   'settlement': obs_stale['settlement']}))
        self.assertIn('已过期（需重新复核） del-434', rendered)
        self.assertIn('上游模型输出异常阻塞', rendered)

    # ------------------------------------------------------------------
    # 4. P1-1 & P1-2: _verify running race + non-disruptive ordering + 1-shot reprobe
    # ------------------------------------------------------------------
    def test_04_p1_verify_running_race_crash_recovery_and_non_disruptive_batch_plus_1shot_reprobe(self):
        # (A) P1-1: Active plumb_lab_verify (status='running' with live SESSION_RUNNING) must NOT
        #     cause ensure_preparation to mint duplicate deployment_engineer (wo-307 / wo-316).
        task_v = self._seed_task('task-verify-race')
        ready = self._seed_env_ready(task_v)
        wo_dep = WorkOrder(
            'wo-298', task_v, 'deploy', ('ready',), 'deployment_engineer',
            status=statuses.COMPLETED, attempts=1, research_stage='lab:environment:deployment',
        )
        wo_probe = WorkOrder(
            'wo-306', task_v, 'probe', ('verify',), 'dynamic_prober',
            status=statuses.RUNNING, attempts=1, research_stage='dag:1:auto_verify',
        )
        self.store.create_work_order(wo_dep)
        self.store.create_work_order(wo_probe)
        self.store.create_session(Session('sess-306', 'wo-306', task_v, 'expert', status=statuses.SESSION_RUNNING))

        # Simulate EnvironmentService._verify writing transient status='running' + active_verify_work_order_id.
        save_environment(self.store, self.ids, {
            **ready, 'stage': 'readiness', 'status': 'running',
            'generation': ready['generation'] + 1, 'verification': None,
            'active_verify_work_order_id': 'wo-306',
        }, text='probing')
        ensure_preparation(self.store, self.ids, task_v)
        env_wos = [r.record for r in self.store.list_work_orders(task_v) if r.record.expert_id == 'deployment_engineer']
        self.assertEqual(len(env_wos), 1)  # NO spurious wo-307 minted!

        # (B) Crash/orphan guard: if sess-306 dies with status='running' left behind (or legacy
        #     active_verify_work_order_id=None with only a Lead / non-env static expert running),
        #     ensure_preparation reconciles status='planned', needs_reverify=True & increments generation!
        s306 = self.store.load_session('sess-306')
        self.store.save_session(Stored(s306.record.with_status(statuses.SESSION_BLOCKED).released(), s306.revision))
        # Seed a running Lead session and running non-env static expert with legacy active_verify_work_order_id=None
        self.store.create_session(Session('lead-live', 'lead-live', task_v, 'lead', status=statuses.SESSION_RUNNING))
        self.store.create_work_order(WorkOrder('wo-stat-live', task_v, 'audit', ('ok',), 'vuln_sqli', status=statuses.RUNNING))
        self.store.create_session(Session('sess-stat-live', 'wo-stat-live', task_v, 'expert', status=statuses.SESSION_RUNNING))
        cur_v, cur_rev = self.repo.load('lab_environments', task_v)
        self.repo.save('lab_environments', task_v, {**cur_v, 'active_verify_work_order_id': None}, cur_rev)
        gen_before = self.repo.load('lab_environments', task_v)[0]['generation']
        ensure_preparation(self.store, self.ids, task_v)
        env_after = self.repo.load('lab_environments', task_v)[0]
        self.assertEqual(env_after['status'], 'planned')
        self.assertTrue(env_after['needs_reverify'])
        self.assertIsNone(env_after['verification'])
        self.assertGreater(env_after['generation'], gen_before)

        # (C) Exception inside lab.run during _verify rolls back out of status='running' cleanly
        #     (planned for non-adaptive; observed for lead_managed/adaptive)!
        task_exc = self._seed_task('task-verify-exc')
        ready_exc = self._seed_env_ready(task_exc)
        wo_ex = WorkOrder('wo-ex', task_exc, 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING)
        self.store.create_work_order(wo_ex)

        class _BoomLab:
            def run(self, *args, **kwargs):
                raise RuntimeError('SSH transport exploded mid-verify')

        env_svc = EnvironmentService(self.store, self.ids, _BoomLab())
        with self.assertRaises(RuntimeError):
            env_svc._verify(
                task_exc, wo_ex, ready_exc['deployment_spec']['readiness'],
                cancelled=lambda: False, on_output=None, context={},
            )
        after_boom = self.repo.load('lab_environments', task_exc)[0]
        self.assertEqual(after_boom['status'], 'planned')
        self.assertTrue(after_boom['needs_reverify'])
        self.assertIsNone(after_boom['verification'])
        self.assertIsNone(after_boom.get('active_verify_work_order_id'))

        # Adaptive (lead_managed) exception rollback uses status='observed' with service_ready=False!
        task_adp = self._seed_task('task-verify-adp', policy=policy_from_config({'research_order': 'adaptive'}))
        ready_adp = self._seed_env_ready(task_adp)
        wo_adp = WorkOrder('wo-adp', task_adp, 'probe', ('ok',), 'dynamic_prober', status=statuses.RUNNING)
        self.store.create_work_order(wo_adp)
        with self.assertRaises(RuntimeError):
            env_svc._verify(
                task_adp, wo_adp, ready_adp['deployment_spec']['readiness'],
                cancelled=lambda: False, on_output=None, context={},
            )
        after_adp = self.repo.load('lab_environments', task_adp)[0]
        self.assertEqual(after_adp['status'], 'observed')
        self.assertTrue(after_adp['needs_reverify'])
        self.assertIsNone(after_adp['verification'])
        self.assertIsNone(after_adp.get('active_verify_work_order_id'))

        # (D) P1-2: Non-disruptive micro-batches run BEFORE lifecycle/restart mutations!
        task_ord = self._seed_task('task-batch-order')
        self._seed_streaming_prober_setup(task_ord, [
            ('vuln_code_exec', 'ce15-supervisor-argv-appserver', 'JVM argv restart'),
            ('vuln_code_exec', 'ce15-supervisor-argv-compute', 'JVM argv restart'),
            ('vuln_code_exec', 'ce15-supervisor-argv-proxy', 'JVM argv restart'),
            ('vuln_code_exec', 'w2_1-log-download', 'HTTP GET diagnostics'),
            ('vuln_code_exec', 'w2_2-formula-compile', 'HTTP GET formula'),
            ('vuln_code_exec', 'w2_2-formula-run', 'HTTP POST formula'),
        ])
        first_wo_id = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, task_ord, now=self.clock.now())
        first_wo = self.store.load_work_order(first_wo_id).record
        self.assertEqual(
            first_wo.port_bindings['unverified_vuln_keys'],
            [
                'vuln_code_exec:w2_1-log-download',
                'vuln_code_exec:w2_2-formula-compile',
                'vuln_code_exec:w2_2-formula-run',
            ],
        )

        # (E) P1-2: Scoped 1-shot post-recovery recoverable_condition_blocked_keys in build_planner_view
        #     (only transient missing_lifecycle_input/missing_listener, NOT permanent disabled features;
        #      drops out immediately after 1 re-probe; never hard-blocks report_writer in gate.py!)
        task_cb = self._seed_task('task-cb-reprobe')
        self._seed_streaming_prober_setup(task_cb, [
            ('vuln_code_exec', 'w2_2-formula-compile', 'HTTP GET formula'),
            ('vuln_route_bypass', 'plugin-disabled', 'Plugins disabled in config'),
        ])
        # Mark both CONDITION_BLOCKED at del-425 (transient) and del-418 (permanent).
        r_f, rev_f = self.repo.load(VULN_LEDGER, f'{task_cb}::vuln_code_exec::w2_2-formula-compile')
        self.repo.save(VULN_LEDGER, f'{task_cb}::vuln_code_exec::w2_2-formula-compile',
                       {**r_f, 'state': STATE_CONDITION_BLOCKED, 'last_delivery_id': 'del-425'}, rev_f)
        r_p, rev_p = self.repo.load(VULN_LEDGER, f'{task_cb}::vuln_route_bypass::plugin-disabled')
        self.repo.save(VULN_LEDGER, f'{task_cb}::vuln_route_bypass::plugin-disabled',
                       {**r_p, 'state': STATE_CONDITION_BLOCKED, 'last_delivery_id': 'del-418'}, rev_p)
        # Real production accepted CONDITION_BLOCKED deliveries store advisory gaps in
        # deliveries[del_id]['checks'] (gate_id='runtime_prerequisite_advisory'), NOT in events!
        self.repo.save('deliveries', 'del-425', {
            'delivery_id': 'del-425', 'work_order_id': 'wo-312',
            'session_id': 'sess-490', 'attempt': 1, 'disposition': 'accepted',
            'checks': [{
                'gate_id': 'runtime_prerequisite_advisory',
                'item_id': 'runtime_gap:g-1',
                'verdict': 'not_applicable',
                'gap': {'gap_id': 'g-1', 'condition_kind': 'missing_lifecycle_input'},
            }],
        }, 0)
        self.repo.save('deliveries', 'del-418', {
            'delivery_id': 'del-418', 'work_order_id': 'wo-306',
            'session_id': 'sess-482', 'attempt': 1, 'disposition': 'accepted',
            'checks': [],
        }, 0)
        # Publish AttackChainSet with total_chains=0 + DynamicVerificationSet.
        # Seed Stage 1-4 spine prerequisites (ExtractedTree + RouteRegistry) + AttackChainSet(0)
        ext_meta = self._put_blob(task_cb, 'ext-loc', b'{"extracted_root":"/var/plumb/ext"}')
        publish_packet(
            self.store, task_id=task_cb, port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-299', delivery_id='del-409',
            artifacts=[{'relative_path': 'extraction_location.json', **ext_meta}],
            summary_meta={'detected_stacks': ['python']}, status=PACKET_ACCEPTED,
        )
        rt_meta = self._put_blob(task_cb, 'rt-loc', b'{"interface_count":10}')
        publish_packet(
            self.store, task_id=task_cb, port_type=PortType.ROUTE_REGISTRY,
            producer_expert_id='api_extractor', work_order_id='wo-301', delivery_id='del-411',
            artifacts=[{'relative_path': 'interface_location.json', **rt_meta}],
            summary_meta={'interface_count': 10}, status=PACKET_ACCEPTED,
        )
        ch_meta = self._put_blob(task_cb, 'ch-empty', b'{"chains":[]}')
        publish_packet(
            self.store, task_id=task_cb, port_type=PortType.ATTACK_CHAIN_SET,
            producer_expert_id='chain_analyst', work_order_id='wo-315', delivery_id='del-429',
            artifacts=[{'relative_path': 'chains.json', **ch_meta}],
            summary_meta={'chain_count': 0}, status=PACKET_ACCEPTED,
        )
        # Seed newer completed deployment_engineer (del-430 > del-425) recovering the runtime!
        self.store.create_work_order(WorkOrder(
            'wo-316', task_cb, 'recover runtime', ('ready',), 'deployment_engineer',
            status=statuses.COMPLETED, attempts=1,
        ))
        self.repo.save('deliveries', 'del-430', {
            'delivery_id': 'del-430', 'task_id': task_cb, 'work_order_id': 'wo-316',
            'disposition': 'accepted', 'attempt': 1,
        }, 0)

        view = build_planner_view(self.store, task_cb)
        self.assertEqual(view.get('recoverable_condition_blocked_keys'), ['vuln_code_exec:w2_2-formula-compile'])
        self.assertEqual(view['spine_next'][0], 'dynamic_prober')
        self.assertIn('report_writer', view['spine_next'])

        # Strict 1-shot bound: once re-probed at del-435 (> del-430), it drops out!
        r_f2, rev_f2 = self.repo.load(VULN_LEDGER, f'{task_cb}::vuln_code_exec::w2_2-formula-compile')
        self.repo.save(VULN_LEDGER, f'{task_cb}::vuln_code_exec::w2_2-formula-compile',
                       {**r_f2, 'last_delivery_id': 'del-435'}, rev_f2)
        view_after = build_planner_view(self.store, task_cb)
        self.assertNotIn('recoverable_condition_blocked_keys', view_after)
        self.assertEqual(view_after['spine_next'][0], 'report_writer')

        # Anti-deadlock check: gate_dependencies NEVER hard-blocks report_writer!
        rw_prop = ProposedWorkOrder(
            profile_id='report_writer', goal='Write formal report', priority=1,
            acceptance=('Deliver report bundle',),
        )
        verdicts = gate.gate_dependencies(
            self.store, task_cb, [gate.ProposalVerdict(rw_prop, gate.ACCEPTED, 'ok')],
        )
        self.assertEqual(verdicts[0].disposition, gate.ACCEPTED)

    # ------------------------------------------------------------------
    # 5. P2-1: NativeGoalControl pause race, bounded slice drain & replay
    # ------------------------------------------------------------------
    def test_05_p2_native_goal_pause_race_slice_drain_and_usage_replay(self):
        # (A) Notification.usage_turn_id falls back to nested ('turn', 'id') when turnId absent!
        n_nested = Notification({
            'method': 'thread/tokenUsage/updated',
            'params': {'threadId': 'th-1', 'turn': {'id': 'turn-nested'}, 'tokenUsage': {'total': {}}},
        })
        self.assertEqual(n_nested.usage_turn_id, 'turn-nested')
        n_direct = Notification({
            'method': 'thread/tokenUsage/updated',
            'params': {'threadId': 'th-1', 'turnId': 'turn-direct', 'turn': {'id': 'turn-nested'}},
        })
        self.assertEqual(n_direct.usage_turn_id, 'turn-direct')

        # (B) replay_terminal_content replays turn/started before thread/tokenUsage/updated!
        req = SessionRequest(
            'task-replay', str(self.root), str(self.root / 'tp.json'), 'prompt',
            role='expert', tool_profile='structured',
            output_schema={'type': 'object', 'properties': {'status': {'type': 'string'}}},
        )
        st = NativeGoalState(req)
        st.select_thread(resumed=False)
        st.thread_id = 'th-r'
        msgs = [
            {'method': 'turn/started', 'params': {'threadId': 'th-r', 'turn': {'id': 'turn-late'}}},
            {'method': 'turn/completed', 'params': {'threadId': 'th-r', 'turn': {'id': 'turn-late', 'status': 'completed', 'items': []}}},
        ]
        replay_terminal_content(msgs, st)
        self.assertIn('turn-late', st.turns)
        st.notification({
            'method': 'thread/tokenUsage/updated',
            'params': {
                'threadId': 'th-r',
                'turn': {'id': 'turn-late'},
                'tokenUsage': {'total': {'inputTokens': 10, 'cachedInputTokens': 0, 'outputTokens': 5}},
            },
        })
        self.assertIn('turn-late', st.usage_turns)

        # (C) NativeGoalControl.pause_goal skips redundant pre-pause get() when goal is already active,
        #     AND _drain_active_turns_before_interrupt lets a finishing turn complete with 0 interrupts!
        cap = CapabilityRequest(features=FeatureSet(
            required=(),
            optional=('goals',),
            parameters=(('native_goal_objective', 'Verify target cleanly'),),
        ))
        ng_req = SessionRequest(
            'task-ng-drain', str(self.root), str(self.root / 'tp.json'), 'prompt',
            role='expert', tool_profile='structured',
            output_schema={'type': 'object', 'properties': {'status': {'type': 'string'}}},
            allowed_read_roots=(str(self.root),),
            capability_request=cap,
        )

        class _DrainingTransport:
            def __init__(self):
                self.calls = []
                self.raw = ''
                self.forced_shutdown = False
                self._goal = {'status': 'active'}
                self._queue = []
                self._id = 0
                self._drain_polls = 0

            def send(self, method, params, *, watch_response=False):
                self._id += 1
                self.calls.append((method, params))
                if method == 'thread/goal/set':
                    self._goal = {'status': params['status']}
                    self._queue.append({'id': self._id, 'result': {'goal': dict(self._goal)}})
                elif method == 'thread/goal/get':
                    self._queue.append({'id': self._id, 'result': {'goal': dict(self._goal)}})
                elif method == 'turn/interrupt':
                    self._queue.append({'id': self._id, 'result': {}})
                return self._id

            def receive(self, timeout=0.05):
                if self._queue:
                    return self._queue.pop(0)
                self._drain_polls += 1
                if self._drain_polls == 1:
                    return {
                        'method': 'thread/tokenUsage/updated',
                        'params': {
                            'threadId': 'th-ng', 'turnId': 'turn-1',
                            'tokenUsage': {'total': {'inputTokens': 50, 'cachedInputTokens': 0, 'outputTokens': 20}},
                        },
                    }
                if self._drain_polls == 2:
                    return {
                        'method': 'turn/completed',
                        'params': {'threadId': 'th-ng', 'turn': {'id': 'turn-1', 'status': 'completed', 'items': []}},
                    }
                return None

            def publish(self, _event):
                pass

            def watch_response_received_at(self, _ident):
                return None

        tr = _DrainingTransport()
        rt = NativeGoalRuntime(tr, ng_req, 'gpt-test', AppServerPolicy(initialize_timeout_s=1.0, rpc_timeout_s=1.0))
        rt.state.select_thread(resumed=False)
        rt.state.thread_id = 'th-ng'
        rt.state.goal = {'status': 'active'}
        rt.goal_control.created = True
        rt.state.notification({'method': 'turn/started', 'params': {'threadId': 'th-ng', 'turn': {'id': 'turn-1'}}})
        self.assertEqual(rt.state.active_turns(), ['turn-1'])

        rt._drain_active_turns_before_interrupt(max_drain_s=1.0)
        # First RPC was thread/goal/set(paused) directly (no redundant pre-pause get()!).
        self.assertEqual(tr.calls[0][0], 'thread/goal/set')
        self.assertEqual(tr.calls[0][1]['status'], 'paused')
        self.assertEqual(tr.calls[1][0], 'thread/goal/get')
        # Turn completed naturally during drain with real usage receipt and ZERO turn/interrupts!
        self.assertEqual(rt.state.active_turns(), [])
        self.assertFalse(any(m == 'turn/interrupt' for m, _ in tr.calls))
        self.assertIn('turn-1', rt.state.usage_turns)
        self.assertTrue(rt.state.usage().complete)


if __name__ == '__main__':
    unittest.main()
