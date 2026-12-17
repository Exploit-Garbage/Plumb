"""Regression tests for Task-18 root-cause fixes (P0/P1/P2) and fail-closed redlines.

Covers:
  - P0-1: deployment_first (version=2 / isolated_planning) static/dynamic/convergence unblock
          while preserving pre-ready deploy-first gating and legacy v1 fail-closed checks.
  - P0-2: Mid-deploy 46x Lead storm suppression, pre-publication race closure, clearing stale
          deployment_failure on plumb_lab_verify ready=True, T=0 bootstrap guard, scoped
          product_dir remote_target narrowing, and runtime-first auto_extract.
  - P0-3: Lead empty 0-byte / {} turn interception before format_repair, bounded fresh-thread
          retry (3x normal / 1x input_ids), cleanup_confirmed fail-closed guard, and
          empty_model_output fault taxonomy.
  - P1-1: work_reuse effective purpose normalization, active singleton spine guard (with
          multi-subsystem code_restorer sharding preserved), safe unclaimable WAITING no-op
          reuse guard (with host_control & transient host waits exempted), and unchanged-basis
          limited_report /continue deduplication.
  - P1-2: Truthful environment_gate vs upstream_work_owner blocker attribution and PortBus
          material_ready / container carrier projection under isolated_planning.
  - P1-3: Fail-closed 7-clause exhaustion_proven predicate and convergence_audit exposure.
  - P1-4: Historical planning fault lifecycle separation, host:limited_report exclusion from
          live results/unresolved, goal.feedback isolation, and 4-way settlement CLI layering.
  - P2-1: Read-only 3D progress, 4-way settlement, role-split usage, and health summary.
  - P2-2: NativeGoalRuntime._finalize_usage replay ordering without weakening honest metering.
"""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from plumb.cli.delivery_display import stage_delivery_text
from plumb.cli.planning_display import planning_text
from plumb.cli.research_summary import summary_lines
from plumb.cli.terminal_render import conversation_reply, report_text, status_text
from plumb.cli.usage_display import usage_text
from plumb.contracts.budget import Budget
from plumb.contracts.deployment_policy import policy_from_config
from plumb.contracts.environment import (
    has_unplanned_environment,
    preparation_pending,
    research_order_reason,
)
from plumb.contracts.io_registry import PortType
from plumb.contracts.plan import Plan, ProposedWorkOrder
from plumb.contracts.research_target import scoped_remote_path
from plumb.contracts.executor import SessionRequest, UsageRecord
from plumb.executor.base import SessionResult
from plumb.executor.native_goal_runtime import NativeGoalRuntime
from plumb.executor.native_goal_state import NativeGoalState
from plumb.executor.usage_diagnostics import usage_diagnostics
from plumb.kernel import statuses
from plumb.kernel.environment_dispatch import dispatch_block_reason
from plumb.kernel.ids import IdSequencer
from plumb.kernel.limited_report import (
    PURPOSE_BLOCKED_SNAPSHOT,
    STAGE as LIMITED_STAGE,
    basis_matches,
    current as limited_current,
    ensure_request as ensure_limited_request,
    finish_request as finish_limited_request,
    _snapshot as limited_snapshot,
)
from plumb.kernel.lease import LeaseManager
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.loop import KernelLoop
from plumb.kernel.port_bus import PACKET_ACCEPTED, publish_packet
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.runtime_prerequisites import (
    ASSIGNED as GAP_ASSIGNED,
    RUNTIME_PREREQUISITE_WAIT,
    record_gap_request,
)
from plumb.kernel.store import KernelStore, Stored
from plumb.kernel.vuln_ledger import (
    STATE_CONDITION_BLOCKED,
    STATE_INDEPENDENTLY_CONFIRMED,
    VULN_LEDGER,
)
from plumb.persistence.environment_state import invalidate as invalidate_environment
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import SessionRuntime
from plumb.service.adaptive_environment import finish_probe as adaptive_finish_probe
from plumb.service.environment import EnvironmentService
from plumb.service.facade import PlumbService, build_service
from plumb.service.public_summary import research_summary
from plumb.service.task_health import build_task_observability, usage_by_role
from plumb.service.tool_runtime import HostTools
from plumb.workflow.constrained_report import materialize as materialize_constrained_report
from plumb.workflow.conductor import gate
from plumb.workflow.conductor.goal import build_convergence_audit
from plumb.workflow.conductor.goal_acceptance import goal_summary
from plumb.workflow.conductor.lead_format import blocked_input_review
from plumb.workflow.conductor.loop import ConductorLoop
from plumb.workflow.conductor.planning_status import (
    blocked_problem,
    clear_problem,
    historical_planning_faults,
    planning_status,
    record_problem,
    retry_requested,
)
from plumb.workflow.conductor.planning_wait import _new_inputs as planning_wait_new_inputs
from plumb.workflow.conductor.work_reuse import active_conflict, gate_reuse
from plumb.workflow.constrained_state import blocking_state
from plumb.workflow.dag_engine import (
    ensure_task_port_bus,
    maybe_auto_dispatch_extractor_after_deploy,
    register_dag_research,
)
from plumb.workflow.environment import proposal_reason


class _FixedClock:
    def __init__(self, start: float = 1797225000.0):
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


class Task18RootCauseFixesTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.repo = Repository(self.root / 'plumb.db')
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()

    def _seed_env(
        self,
        task_id: str,
        *,
        policy: dict | None,
        status: str = 'running',
        material_ready: bool = False,
        generation: int = 1,
        deployment_failure: dict | None = None,
        container: str = '',
    ) -> dict:
        state = {
            'task_id': task_id,
            'stage': 'readiness' if status == 'ready' else 'deployment',
            'status': status,
            'generation': generation,
            'material_generation': generation,
            'material': None,
            'material_ready': material_ready,
            'material_preparation': None,
            'plan': None,
            'plan_work_order_id': None,
            'compatibility': None,
            'deployment_failure': deployment_failure,
            'deployment_spec': {'runtime': 'http', 'readiness': {'container': container or 'app'}},
            'verification': (
                {
                    'spec': {'container': container},
                    'checks': {'ready': True, 'service': {'container': container}},
                    'generation': generation,
                    'evidence_ids': ['lab-1-receipt'],
                }
                if status == 'ready' and container
                else None
            ),
            'blockers': [],
            'evidence_ids': [],
            **({'deployment_policy': policy} if policy is not None else {}),
        }
        loaded = self.repo.load('lab_environments', task_id)
        rev = loaded[1] if loaded else 0
        self.repo.save('lab_environments', task_id, state, rev)
        return state

    def _seed_task(
        self,
        task_id: str,
        *,
        goal: str = '/srv/lab/example-app。目标：研究产出未授权rce0day',
        status: str = statuses.RUNNING,
        read_roots: tuple[str, ...] = (),
        goal_criteria: tuple[str, ...] = ('/srv/lab/example-app。目标：研究产出未授权rce0day',),
        policy: dict | None = None,
        node: dict | None = None,
        lab_observation: dict | None = None,
    ) -> Task:
        task = Task(
            task_id, 'default', goal, 'remote:/srv/lab/example-app',
            'simulation_only', status=status, read_roots=read_roots,
            goal_criteria=goal_criteria, lab_observation=lab_observation,
        )
        self.store.create_task(task)
        self.store.save_budget(task_id, BudgetLedger().as_dict(), 0)
        grant = {
            'task_id': task_id,
            'services': [],
            'environment_workflow': bool(policy is not None or node is not None),
            **({'deployment_policy': policy} if policy is not None else {}),
            **({'node': node} if node is not None else {}),
            **({'lab_observation': lab_observation} if lab_observation is not None else {}),
        }
        self.repo.save('task_capabilities', task_id, grant, 0)
        return task

    # ------------------------------------------------------------------
    # 1. P0-1: deployment_first (v2 / isolated_planning) unblock & redlines
    # ------------------------------------------------------------------
    def test_01_p0_deployment_first_v2_unblocks_static_dynamic_and_convergence(self):
        policy_v2 = policy_from_config({'research_order': 'deployment_first'})
        self.assertEqual(policy_v2['version'], 2)
        self._seed_task('task-v2', policy=policy_v2)

        wo_ext = WorkOrder('wo-ext', 'task-v2', 'extract', ('c1',), 'extractor', research_stage='lab:static')
        wo_boot = WorkOrder('wo-boot', 'task-v2', 'extract', ('c1',), 'extractor', research_stage='dag:1:bootstrap')
        wo_api = WorkOrder('wo-api', 'task-v2', 'routes', ('c1',), 'api_extractor', research_stage='lab:static')
        wo_dyn = WorkOrder('wo-dyn', 'task-v2', 'probe', ('c1',), 'dynamic_prober', research_stage='lab:dynamic')
        for wo in (wo_ext, wo_boot, wo_api, wo_dyn):
            self.store.create_work_order(wo)

        # Pre-ready: deploy-first MUST fail-closed on static, dynamic, AND dag:* bootstrap!
        state_running = self._seed_env('task-v2', policy=policy_v2, status='running', material_ready=False)
        self.assertTrue(preparation_pending(self.store, 'task-v2'))
        self.assertTrue(research_order_reason(state_running, 'static'))
        self.assertTrue(research_order_reason(state_running, '', work=wo_boot))
        self.assertIn('先完成隔离部署', dispatch_block_reason(self.store, wo_ext))
        self.assertIn('先完成隔离部署', dispatch_block_reason(self.store, wo_boot))
        self.assertIn('先完成隔离部署', dispatch_block_reason(self.store, wo_dyn))

        # Post-ready (still material_ready=False, compatibility=None, plan=None — never fabricated!):
        state_ready = self._seed_env(
            'task-v2', policy=policy_v2, status='ready', material_ready=False, container='example-app',
        )
        self.assertFalse(preparation_pending(self.store, 'task-v2'))
        self.assertEqual(dispatch_block_reason(self.store, wo_ext), '')
        self.assertEqual(dispatch_block_reason(self.store, wo_boot), '')
        self.assertEqual(dispatch_block_reason(self.store, wo_api), '')
        self.assertEqual(dispatch_block_reason(self.store, wo_dyn), '')
        # Proposal gate must also admit dynamic_prober in isolated_planning once ready (precedence fix).
        dyn_prop = ProposedWorkOrder('probe', 'dynamic_prober', 0, purpose='dynamic')
        self.assertEqual(proposal_reason(self.store, state_ready, dyn_prop), '')

        # Negative check: legacy v1 (isolated_planning=False, lead_managed=False) keeps material_ready gate
        # for static experts while never self-deadlocking extractor itself.
        self._seed_task('task-v1', policy=None)
        self._seed_env('task-v1', policy=None, status='ready', material_ready=False)
        v1_api = WorkOrder('wo-v1-api', 'task-v1', 'routes', ('c1',), 'api_extractor', research_stage='lab:static')
        v1_ext = WorkOrder('wo-v1-ext', 'task-v1', 'extract', ('c1',), 'extractor', research_stage='lab:static')
        self.store.create_work_order(v1_api)
        self.store.create_work_order(v1_ext)
        self.assertIn('等待材料准备完成', dispatch_block_reason(self.store, v1_api))
        self.assertEqual(dispatch_block_reason(self.store, v1_ext), '')

    # ------------------------------------------------------------------
    # 2. P0-2: Mid-deploy Lead storm, pre-publication race, stale deployment_failure
    # ------------------------------------------------------------------
    def test_02_p0_mid_deploy_lead_storm_suppressed_and_deployment_failure_cleared(self):
        policy_v2 = policy_from_config({'research_order': 'deployment_first'})
        self._seed_task('task-storm', policy=policy_v2)
        wo_dep = WorkOrder(
            'wo-290', 'task-storm', 'deploy', ('ready',), 'deployment_engineer',
            status=statuses.RUNNING, research_stage='lab:environment:deployment',
        )
        self.store.create_work_order(wo_dep)
        self._seed_env('task-storm', policy=policy_v2, status='running', generation=12)

        # Mid-deploy generation bumps MUST NOT trigger has_unplanned_environment!
        self.assertFalse(has_unplanned_environment(self.store, 'task-storm'))

        # Even right after plumb_lab_verify flips status='ready' inside running wo-290, Lead must wait
        # until wo-290 settles its delivery & publishes RuntimeEnvState (closes lead-570 race!).
        self._seed_env('task-storm', policy=policy_v2, status='ready', generation=13, container='example-app')
        self.assertFalse(has_unplanned_environment(self.store, 'task-storm'))

        # Once wo-290 completes, Lead wakes cleanly once for the new ready generation.
        loaded_dep = self.store.load_work_order('wo-290')
        self.store.save_work_order(Stored(replace(loaded_dep.record, status=statuses.COMPLETED), loaded_dep.revision))
        self.assertTrue(has_unplanned_environment(self.store, 'task-storm'))

        # Stale deployment_failure MUST clear when plumb_lab_verify passes ready=True.
        stale_state = {
            'status': 'running', 'generation': 5, 'evidence_ids': [],
            'deployment_failure': {'work_order_id': 'wo-290', 'tool': 'plumb_lab_run'},
            'needs_reverify': True, 'invalidated_reason': 'earlier_failure',
        }
        verified_state, _ = EnvironmentService._verified_state(
            stale_state, wo_dep, {'container': 'example-app'}, {'ready': True}, {'evidence_ids': ['ev-1']},
        )
        self.assertEqual(verified_state['status'], 'ready')
        self.assertIsNone(verified_state['deployment_failure'])
        self.assertFalse(verified_state['needs_reverify'])

        adaptive_verified = adaptive_finish_probe(
            stale_state, {'container': 'example-app'}, {'ready': True}, {'evidence_ids': ['ev-2']}, accepted=True,
        )
        self.assertEqual(adaptive_verified['status'], 'ready')
        self.assertIsNone(adaptive_verified['deployment_failure'])

        # With RuntimeEnvState published and cleared deployment_failure, redundant deployment_engineer is rejected!
        publish_packet(
            self.store, task_id='task-storm', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-290',
            artifacts=[{'relative_path': 'deployment_result.json', 'artifact_ref': 'a1', 'sha256': '0' * 64, 'bytes': 10}],
            capabilities=['container_up', 'http_reachable'], status=PACKET_ACCEPTED, epoch=1,
        )
        self._seed_env('task-storm', policy=policy_v2, status='ready', deployment_failure=None, container='example-app')
        dup_deploy = ProposedWorkOrder('deploy again', 'deployment_engineer', 0, acceptance=('ready',))
        verdicts = gate.gate_dependencies(self.store, 'task-storm', [gate.ProposalVerdict(dup_deploy, gate.ACCEPTED, '')])
        self.assertEqual(verdicts[0].disposition, gate.REJECTED)
        self.assertIn('Redundant deployment_engineer rejected', verdicts[0].reason)

        # Redline check: after environment_state.invalidate(..., blocked=False) sets needs_reverify=True
        # and status!='ready', active RuntimeEnvState MUST NOT block legitimate re-deployment!
        invalidate_environment(self.store, self.ids, 'task-storm', 'operator_pause', blocked=False)
        redeploy_verdicts = gate.gate_dependencies(
            self.store, 'task-storm', [gate.ProposalVerdict(dup_deploy, gate.ACCEPTED, '')],
        )
        self.assertEqual(redeploy_verdicts[0].disposition, gate.ACCEPTED)

    # ------------------------------------------------------------------
    # 3. P0-2b: T=0 bootstrap guard, scoped_remote_path, runtime-first auto_extract
    # ------------------------------------------------------------------
    def test_03_p0_dag_t0_deploy_first_guard_scoped_path_and_auto_extract(self):
        # scoped_remote_path positive, fullwidth punctuation, bracket & relative-escape negative checks
        self.assertEqual(
            scoped_remote_path('/srv/lab/example-app。目标：研究产出未授权rce0day', '/srv/lab'),
            '/srv/lab/example-app',
        )
        self.assertEqual(
            scoped_remote_path('/srv/lab/example-app：研究产出未授权rce0day', '/srv/lab'),
            '/srv/lab/example-app',
        )
        self.assertEqual(
            scoped_remote_path('研究 /srv/lab/example-app（v1.2.3）', '/srv/lab'),
            '/srv/lab/example-app',
        )
        self.assertEqual(
            scoped_remote_path('(/srv/lab/example-app)', '/srv/lab'),
            '/srv/lab/example-app',
        )
        self.assertIsNone(scoped_remote_path('../srv/lab/example-app', '/srv/lab'))
        self.assertIsNone(scoped_remote_path('./srv/lab/example-app', '/srv/lab'))
        self.assertIsNone(scoped_remote_path('~/srv/lab/example-app', '/srv/lab'))
        self.assertIsNone(scoped_remote_path('/etc/passwd。目标：测试', '/srv/lab'))
        self.assertIsNone(scoped_remote_path('/srv/lab/../etc/shadow', '/srv/lab'))
        self.assertIsNone(scoped_remote_path('/srv/lab2/example-app', '/srv/lab'))
        self.assertIsNone(scoped_remote_path('/srv/lab/example-app', '/'))

        # HostTools.bind() end-to-end: preserves verbatim path from original when goal is paraphrased,
        # authorizes clean remote_paths without punctuation pollution, and rejects conflicting paths!
        authorized_calls = []
        fake_node = {
            'node_id': 'lab-1', 'host': '10.0.0.1', 'port': 22,
            'dedicated': True, 'authorized': True, 'allow_setup': True,
            'product_dir': '/srv/lab',
        }
        fake_cfg = SimpleNamespace(
            compute_node_public=lambda: fake_node,
            research={'external_services': [], 'deployment': {'research_order': 'deployment_first'}},
            compute={'nodes': {'lab-1': {'preparation_tools': {}}}},
            workspace=None,
        )
        fake_lab = SimpleNamespace(
            authorize=lambda tid, **kw: authorized_calls.append((tid, kw)),
        )
        tools = HostTools.__new__(HostTools)
        tools.store = self.store
        tools.ids = self.ids
        tools.config = fake_cfg
        tools.lab = fake_lab
        bind_task = Task(
            'task-bind', 'default', '/srv/lab/example-app：研究产出未授权rce0day',
            'scope', 'simulation_only', status=statuses.RUNNING, read_roots=(),
        )
        self.store.create_task(bind_task)
        tools.bind('task-bind', goal='针对 example-app 研究未授权 RCE')
        bound_grant = self.repo.load('task_capabilities', 'task-bind')[0]
        self.assertEqual(bound_grant['remote_target'], {'path': '/srv/lab/example-app'})
        self.assertEqual(authorized_calls[-1][1]['remote_paths'], ('/srv/lab/example-app',))

        conflict_task = Task(
            'task-bind-conflict', 'default', '/srv/lab/example-app：目标',
            'scope', 'simulation_only', status=statuses.RUNNING, read_roots=(),
        )
        self.store.create_task(conflict_task)
        with self.assertRaises(ValueError):
            tools.bind('task-bind-conflict', goal='/srv/lab/other-app')

        # T=0 register_dag_research under isolated_planning + environment_workflow must NOT prematurely
        # mint extractor before deployment readiness even when read_roots is non-empty.
        policy_v2 = policy_from_config({'research_order': 'deployment_first'})
        self._seed_task(
            'task-t0', policy=policy_v2, read_roots=('/var/plumb/local_pkg',),
            node={'node_id': 'lab-1', 'host': '10.0.0.1', 'port': 22, 'allow_setup': True},
        )
        self._seed_env('task-t0', policy=policy_v2, status='planned')
        reg = register_dag_research(
            store=self.store, evidence=self.evidence, ids=self.ids, task_id='task-t0',
            manifest={'name': 'example-app', 'artifacts': [], 'inputs': [], 'simulation': True},
            has_deployment=True, bootstrap=True,
        )
        self.assertEqual(reg['bootstrapped_work_orders'], [])
        self.assertEqual(self.store.list_work_orders('task-t0'), [])

        # Runtime-first auto_extract with read_roots=(), remote_target=None, no ProductPackageSet,
        # but authorized dedicated node + accepted RuntimeEnvState -> auto-mints extractor!
        self._seed_task(
            'task-auto', policy=policy_v2, read_roots=(),
            node={'node_id': 'lab-1', 'host': '10.0.0.1', 'port': 22, 'allow_setup': True},
        )
        ensure_task_port_bus(self.store, self.evidence, self.ids, 'task-auto')
        publish_packet(
            self.store, task_id='task-auto', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-290',
            artifacts=[{'relative_path': 'deployment_result.json', 'artifact_ref': 'a1', 'sha256': '1' * 64, 'bytes': 12}],
            capabilities=['http_reachable'], status=PACKET_ACCEPTED, epoch=1,
        )
        ext_id = maybe_auto_dispatch_extractor_after_deploy(self.store, self.ids, 'task-auto')
        self.assertIsNotNone(ext_id)
        ext_wo = self.store.load_work_order(ext_id).record
        self.assertEqual(ext_wo.expert_id, 'extractor')
        self.assertEqual(ext_wo.research_stage, 'dag:1:auto_extract')

        # Negative fail-closed: restricted lab_observation grant must NOT auto-mint full extractor without material.
        self._seed_task(
            'task-obs', policy=policy_v2, read_roots=(),
            node={'node_id': 'lab-1', 'host': '10.0.0.1', 'port': 22, 'allow_setup': False},
            lab_observation={'node_id': 'lab-1', 'objects': [{'id': 'obj-1'}]},
        )
        ensure_task_port_bus(self.store, self.evidence, self.ids, 'task-obs')
        publish_packet(
            self.store, task_id='task-obs', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-obs-1',
            artifacts=[{'relative_path': 'deployment_result.json', 'artifact_ref': 'a2', 'sha256': '2' * 64, 'bytes': 12}],
            capabilities=['http_reachable'], status=PACKET_ACCEPTED, epoch=1,
        )
        self.assertIsNone(maybe_auto_dispatch_extractor_after_deploy(self.store, self.ids, 'task-obs'))

    # ------------------------------------------------------------------
    # 4. P0-3: Empty 0-byte / {} Lead turn fresh-thread retry & exhaustion
    # ------------------------------------------------------------------
    def _build_conductor(self, executor):
        clock = _FixedClock()
        profile_dir = self.root / 'profiles' / 'conductor'
        profile_dir.mkdir(parents=True, exist_ok=True)
        (profile_dir / 'AGENTS.md').write_text(
            '---\nexpert_id: "conductor"\n---\n# Conductor Test Profile\n',
            encoding='utf-8',
        )
        (profile_dir / 'MANIFEST.json').write_text('{"must_read": []}\n', encoding='utf-8')
        mount_fn = lambda **_kw: {'experts': [{'expert_id': 'conductor', 'role': 'lead', 'path': str(profile_dir)}]}
        kernel = KernelLoop(
            store=self.store, executor=executor, lease_manager=LeaseManager(self.store, clock=clock),
            evidence_store=self.evidence, clock=clock, ids=self.ids,
            mount=mount_fn, product_id='default',
        )
        conductor = ConductorLoop(
            store=self.store, kernel_loop=kernel, executor=executor, ids=self.ids,
            mount=mount_fn, product_id='default',
        )
        return conductor, kernel

    def _valid_plan_result(self, task_id: str) -> SessionResult:
        body = {
            'progress_narrative': 'Ready to continue.',
            'stop_recommendation': True,
            'next_work_orders': [],
            'materials_index': None,
            'input_assessments': [],
            'input_resolutions': [],
            'repair_resolutions': [],
            'gap_assignments': [],
            'environment_responsibilities': [],
            'runtime_gap_resolutions': [],
        }
        return SessionResult(
            task_id=task_id, output=body, final_text=json.dumps(body),
            usage=UsageRecord(input_tokens=10, output_tokens=5, complete=True),
        )

    def test_04_p0_lead_empty_model_output_fresh_thread_retry_and_exhaustion(self):
        # (A) Transient 0-byte Lead turn -> auto-retries on fresh clean thread and recovers!
        self._seed_task('task-empty-ok', goal_criteria=())
        self.repo.save('agents', 'agent-lead-ok', {
            'agent_id': 'agent-lead-ok', 'task_id': 'task-empty-ok', 'expert_id': 'conductor',
            'role': 'lead', 'lane': 'conductor', 'thread_id': 'thread-bloated-47',
            'agent_dir': str(self.root / 'agents' / 'agent-lead-ok'),
        }, 0)

        def _empty_turn(req):
            SessionRuntime(self.evidence, req.task_id, Path(req.session_dir).name).append(
                {'phase': 'finished', 'cleanup_confirmed': True, 'exit_code': 0},
            )
            return SessionResult(
                task_id=req.task_id, output=None, final_text='', stop_reason=None,
                usage=UsageRecord(input_tokens=100, output_tokens=0, complete=True),
            )

        def _good_turn(req):
            SessionRuntime(self.evidence, req.task_id, Path(req.session_dir).name).append(
                {'phase': 'finished', 'cleanup_confirmed': True, 'exit_code': 0},
            )
            return self._valid_plan_result(req.task_id)

        executor = _ScriptedLeadExecutor([_empty_turn, _good_turn])
        conductor, _ = self._build_conductor(executor)
        outcome = conductor.plan_round('task-empty-ok')
        self.assertFalse(outcome.plan_rejected)
        self.assertEqual(len(executor.requests), 2)
        # Second attempt MUST have retired the bloated thread and received empty-output feedback.
        self.assertIsNone(executor.requests[1].thread_id)
        self.assertIn('0-byte/empty output', executor.requests[1].prompt)
        self.assertIsNone(planning_status(self.store, 'task-empty-ok'))
        self.assertEqual(self.repo.list_collection('delivery_formats', task_id='task-empty-ok'), [])
        t_ok = self.store.load_task('task-empty-ok')
        self.store.save_task(Stored(t_ok.record.with_status(statuses.COMPLETED), t_ok.revision))

        # (B) Exhausted empty turns -> records empty_model_output (NOT planning_rejected), truthful blocker!
        self._seed_task('task-empty-fail', goal_criteria=())
        executor_fail = _ScriptedLeadExecutor([_empty_turn] * 4)
        conductor_fail, _ = self._build_conductor(executor_fail)
        outcome_fail = conductor_fail.plan_round('task-empty-fail')
        self.assertTrue(outcome_fail.plan_rejected)
        self.assertTrue(outcome_fail.empty_model_output)
        self.assertEqual(len(executor_fail.requests), 4)  # 1 initial + 3 retries
        prob = planning_status(self.store, 'task-empty-fail')
        self.assertIsNotNone(prob)
        self.assertEqual(prob['failure_kind'], 'empty_model_output')
        self.assertIn('模型空响应受阻', planning_text({'planning': prob}))
        blockers = blocking_state(self.store, 'task-empty-fail')['current_blockers']
        ctrl = next(b for b in blockers if b['code'] == 'empty_model_output')
        self.assertEqual(ctrl['category'], 'executor_runtime')
        self.assertNotIn('宿主修复协议', ctrl['resume_condition'])
        t_fail = self.store.load_task('task-empty-fail')
        self.store.save_task(Stored(t_fail.record.with_status(statuses.BLOCKED), t_fail.revision))

        # (C) input_ids review turn caps empty-output retry at 1 fresh-thread retry (2 total attempts).
        self._seed_task('task-empty-input', goal_criteria=())
        self.store.append_decision(self.ids.mint('op'), {
            'by': 'operator', 'task_id': 'task-empty-input', 'disposition': 'note',
            'audience': 'lead', 'input_id': 'inp-1', 'note': 'Check /api',
            'input_status': 'queued', 'simulation': True,
        })
        executor_inp = _ScriptedLeadExecutor([_empty_turn] * 3)
        conductor_inp, _ = self._build_conductor(executor_inp)
        outcome_inp = conductor_inp.plan_round('task-empty-input')
        self.assertTrue(outcome_inp.plan_rejected)
        self.assertTrue(outcome_inp.empty_model_output)
        self.assertEqual(len(executor_inp.requests), 2)
        self.assertEqual(planning_status(self.store, 'task-empty-input')['failure_kind'], 'empty_model_output')
        t_inp = self.store.load_task('task-empty-input')
        self.store.save_task(Stored(t_inp.record.with_status(statuses.BLOCKED), t_inp.revision))

        # (D) Fail-closed when cleanup_confirmed=False: 0 retries!
        self._seed_task('task-empty-uncleaned', goal_criteria=())

        def _uncleaned_empty(req):
            SessionRuntime(self.evidence, req.task_id, Path(req.session_dir).name).append(
                {'phase': 'finished', 'cleanup_confirmed': False, 'exit_code': 0},
            )
            return SessionResult(
                task_id=req.task_id, output={}, final_text='{}', stop_reason=None,
                usage=UsageRecord(input_tokens=50, output_tokens=0, complete=True),
            )

        executor_uc = _ScriptedLeadExecutor([_uncleaned_empty])
        conductor_uc, _ = self._build_conductor(executor_uc)
        outcome_uc = conductor_uc.plan_round('task-empty-uncleaned')
        self.assertTrue(outcome_uc.plan_rejected)
        self.assertEqual(len(executor_uc.requests), 1)
        self.assertEqual(planning_status(self.store, 'task-empty-uncleaned')['failure_kind'], 'empty_model_output')

        # (E) planning_wait._new_inputs auto-resumes empty_model_output when new settled input arrives!
        planning_wait_new_inputs(conductor_uc, 'task-empty-uncleaned', frozenset({('note', 1)}))
        self.assertIsNone(planning_status(self.store, 'task-empty-uncleaned'))
        self.assertTrue(retry_requested(self.store, 'task-empty-uncleaned'))
        t_uc = self.store.load_task('task-empty-uncleaned')
        self.store.save_task(Stored(t_uc.record.with_status(statuses.BLOCKED), t_uc.revision))

        # (F) review_only=True empty-output exhaustion does NOT pollute persistent retry budget AND arms blocked_input_review!
        self._seed_task('task-empty-revonly', goal_criteria=())
        self.store.append_decision(self.ids.mint('op'), {
            'by': 'operator', 'task_id': 'task-empty-revonly', 'disposition': 'note',
            'audience': 'lead', 'input_id': 'inp-ro', 'note': 'Review note',
            'input_status': 'queued', 'simulation': True,
        })
        executor_ro = _ScriptedLeadExecutor([_empty_turn] * 2)
        conductor_ro, _ = self._build_conductor(executor_ro)
        outcome_ro = conductor_ro.plan_round('task-empty-revonly', review_only=True)
        self.assertTrue(outcome_ro.plan_rejected)
        self.assertTrue(outcome_ro.empty_model_output)
        self.assertEqual(len(executor_ro.requests), 2)
        self.assertEqual(conductor_ro._lead_retry_budget_load('task-empty-revonly'), 0)
        self.assertIsNotNone(blocked_input_review(self.store, 'task-empty-revonly'))
        t_ro = self.store.load_task('task-empty-revonly')
        self.store.save_task(Stored(t_ro.record.with_status(statuses.BLOCKED), t_ro.revision))

        # (G) Non-empty reply clears prior retry budget immediately even when semantically rejected!
        self._seed_task('task-retry-clear', goal_criteria=())
        def _bad_semantic_turn(req):
            SessionRuntime(self.evidence, req.task_id, Path(req.session_dir).name).append(
                {'phase': 'finished', 'cleanup_confirmed': True, 'exit_code': 0},
            )
            bad = {'findings': [{'title': 'smuggled'}]}
            return SessionResult(
                task_id=req.task_id, output=bad, final_text=json.dumps(bad),
                usage=UsageRecord(input_tokens=20, output_tokens=10, complete=True),
            )
        executor_clr = _ScriptedLeadExecutor([_empty_turn, _bad_semantic_turn])
        conductor_clr, _ = self._build_conductor(executor_clr)
        conductor_clr.plan_round('task-retry-clear')
        self.assertEqual(conductor_clr._lead_retry_budget_load('task-retry-clear'), 0)

    # ------------------------------------------------------------------
    # 5. P1-1: work_reuse purpose normalization, singleton guard, host_control exemption
    # ------------------------------------------------------------------
    def test_05_p1_work_reuse_purpose_singleton_guard_and_host_control_exemption(self):
        policy_v2 = policy_from_config({'research_order': 'deployment_first'})
        self._seed_task('task-reuse', policy=policy_v2)
        ensure_task_port_bus(self.store, self.evidence, self.ids, 'task-reuse')
        # Keep v2 pre-ready so wo-292 has an active host gate block reason.
        self._seed_env('task-reuse', policy=policy_v2, status='planned')
        wo_291 = WorkOrder('wo-291', 'task-reuse', 'deploy', ('ready',), 'deployment_engineer', status=statuses.COMPLETED)
        wo_292 = WorkOrder(
            'wo-292', 'task-reuse', 'extract example-app', ('交付 ExtractedTree',), 'extractor',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='等待部署就绪',
            depends_on=('wo-291',), research_stage='lab:static', attempts=0,
        )
        self.store.create_work_order(wo_291)
        self.store.create_work_order(wo_292)

        # (A) Cloning wo-292 with omitted purpose='' MUST be caught by active_conflict!
        clone_prop = ProposedWorkOrder('extract example-app again', 'extractor', 0, acceptance=('交付 ExtractedTree',), purpose='')
        self.assertIn('wo-292', active_conflict(self.store, 'task-reuse', clone_prop, ()))

        # (B) Active singleton spine guard rejects second extractor even with independent_reason;
        #     but parallel code_restorer with distinct targets + independent_reason is NOT blocked!
        indep_ext = ProposedWorkOrder(
            'extract other view', 'extractor', 0, acceptance=('other',), independent_reason='separate pass',
        )
        ext_verdicts = gate.gate_dependencies(self.store, 'task-reuse', [gate.ProposalVerdict(indep_ext, gate.ACCEPTED, '')])
        self.assertEqual(ext_verdicts[0].disposition, gate.REJECTED)
        self.assertIn('Active singleton', ext_verdicts[0].reason)

        wo_cr1 = WorkOrder(
            'wo-cr1', 'task-reuse', 'restore jar A', ('jar A restored',), 'code_restorer',
            targets=('/jarA',), status=statuses.RUNNING, research_stage='lab:static',
        )
        self.store.create_work_order(wo_cr1)
        cr2 = ProposedWorkOrder(
            'restore jar B', 'code_restorer', 0, acceptance=('jar B restored',),
            targets=('/jarB',), independent_reason='parallel shard for jar B',
        )
        cr_verdicts = gate.gate_dependencies(self.store, 'task-reuse', [gate.ProposalVerdict(cr2, gate.ACCEPTED, '')])
        self.assertEqual(cr_verdicts[0].disposition, gate.ACCEPTED)

        # (C) Solo no-op reuse of unclaimable WAITING(dependency) wo-292 is REJECTED;
        #     WAITING(host_control) & WAITING(inflight_static_audit) MUST remain ACCEPTED!
        reuse_292 = ProposedWorkOrder(
            'extract example-app', 'extractor', 0, acceptance=('交付 ExtractedTree',),
            depends_on=('wo-291',), work_order_id='wo-292', purpose='',
        )
        res_292 = gate_reuse(self.store, 'task-reuse', [gate.ProposalVerdict(reuse_292, gate.ACCEPTED, '')])
        self.assertEqual(res_292[0].disposition, gate.REJECTED)
        self.assertIn('no active upstream producer', res_292[0].reason)
        # Must NOT fail with 'Reuse changes existing contract fields: purpose' either!
        self.assertNotIn('Reuse changes existing contract fields', res_292[0].reason)

        wo_hc = WorkOrder(
            'wo-hc', 'task-reuse', 'host wait work', ('c1',), 'surface_mapper',
            status=statuses.WAITING, waiting_for='host_control', wait_reason='refused once',
            research_stage='lab:static',
        )
        wo_inf = WorkOrder(
            'wo-inf', 'task-reuse', 'report wait', ('c1',), 'report_writer',
            status=statuses.WAITING, waiting_for='inflight_static_audit', wait_reason='static running',
            research_stage='lab:static',
        )
        self.store.create_work_order(wo_hc)
        self.store.create_work_order(wo_inf)
        reuse_hc = ProposedWorkOrder('host wait work', 'surface_mapper', 0, acceptance=('c1',), work_order_id='wo-hc', purpose='static')
        reuse_inf = ProposedWorkOrder('report wait', 'report_writer', 0, acceptance=('c1',), work_order_id='wo-inf', purpose='static')
        self.assertEqual(gate_reuse(self.store, 'task-reuse', [gate.ProposalVerdict(reuse_hc, gate.ACCEPTED, '')])[0].disposition, gate.ACCEPTED)
        self.assertEqual(gate_reuse(self.store, 'task-reuse', [gate.ProposalVerdict(reuse_inf, gate.ACCEPTED, '')])[0].disposition, gate.ACCEPTED)

        # (D) WAITING(runtime_prerequisite_gap) with active non-env resolver MUST allow reuse;
        #     gap_id-only runtime_gap_resolutions resolves consumer, while REJECTED gap_assignment cannot bypass!
        wo_dp = WorkOrder(
            'wo-dp-gap', 'task-reuse', 'probe auth', ('c-dp',), 'dynamic_prober',
            status=statuses.WAITING, waiting_for=RUNTIME_PREREQUISITE_WAIT,
            wait_reason='missing creds', research_stage='lab:dynamic', attempts=1,
        )
        wo_res = WorkOrder(
            'wo-cred', 'task-reuse', 'find creds', ('c-cred',), 'cred_config_hunter',
            status=statuses.RUNNING, research_stage='lab:static', attempts=1,
        )
        self.store.create_work_order(wo_dp)
        self.store.create_work_order(wo_res)
        record_gap_request(
            self.store, self.ids, wo_dp, 'sess-dp', 'del-dp-1',
            SimpleNamespace(reason='missing creds', runtime_prerequisite_gaps=[{'gap_id': 'gap-auth-1', 'category': 'credentials'}]),
        )
        self.store.append_event(self.ids.mint('evt'), {
            'kind': GAP_ASSIGNED, 'task_id': 'task-reuse', 'consumer_work_order_id': 'wo-dp-gap',
            'gap_id': 'gap-auth-1', 'resolver_work_order_id': 'wo-cred', 'simulation': True,
        })
        reuse_dp = ProposedWorkOrder('probe auth', 'dynamic_prober', 0, acceptance=('c-dp',), work_order_id='wo-dp-gap', purpose='dynamic')
        self.assertEqual(gate_reuse(self.store, 'task-reuse', [gate.ProposalVerdict(reuse_dp, gate.ACCEPTED, '')])[0].disposition, gate.ACCEPTED)

        # Now finish resolver so wo-dp-gap has NO active resolver:
        loaded_cred = self.store.load_work_order('wo-cred')
        self.store.save_work_order(Stored(replace(loaded_cred.record, status=statuses.COMPLETED), loaded_cred.revision))
        # (1) gap_id-only runtime_gap_resolutions resolves consumer -> ACCEPTED!
        task_rec = self.store.load_task('task-reuse').record
        mount_report = {'experts': [
            {'expert_id': 'dynamic_prober', 'role': 'expert', 'path': str(self.root)},
            {'expert_id': 'cred_config_hunter', 'role': 'expert', 'path': str(self.root)},
        ]}
        plan_with_gap_res = Plan(
            next_work_orders=(reuse_dp,), stop_recommendation=False, progress_narrative='resolve gap',
            runtime_gap_resolutions=({'gap_id': 'gap-auth-1', 'disposition': 'recheck'},),
        )
        v_gap_res = ConductorLoop._proposal_verdicts(self.store, task_rec, plan_with_gap_res, mount_report, ())
        self.assertEqual(v_gap_res[0].disposition, gate.ACCEPTED)
        # (2) REJECTED gap_assignment (unknown profile at index 0) MUST NOT let index 1 reuse bypass gate_reuse!
        bad_new = ProposedWorkOrder('bad', 'nonexistent_expert', 0, acceptance=('x',))
        plan_bad_assign = Plan(
            next_work_orders=(bad_new, reuse_dp), stop_recommendation=False, progress_narrative='bad assign',
            gap_assignments=({'gap_id': 'gap-auth-1', 'consumer_work_order_id': 'wo-dp-gap', 'work_order_index': 0, 'reason': 'bad'},),
        )
        v_bad_assign = ConductorLoop._proposal_verdicts(self.store, task_rec, plan_bad_assign, mount_report, ())
        self.assertEqual(v_bad_assign[0].disposition, gate.REJECTED)
        self.assertEqual(v_bad_assign[1].disposition, gate.REJECTED)

        # (E) _host_gate_waiting_clone_problem exemptions + PAUSED singleton guard:
        #     distinct dynamic_prober port_bindings and runnable proposals without old material_requirements are ACCEPTED!
        pkt_a = publish_packet(
            self.store, task_id='task-reuse', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-291',
            artifacts=[{'relative_path': 'cand_a.json', 'artifact_ref': 'pa', 'sha256': 'a' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'candidate_count': 1, 'point_ids': ['cand-A']}, status=PACKET_ACCEPTED, epoch=1,
        )
        pkt_b = publish_packet(
            self.store, task_id='task-reuse', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_sqli', work_order_id='wo-291',
            artifacts=[{'relative_path': 'cand_b.json', 'artifact_ref': 'pb', 'sha256': 'b' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'candidate_count': 1, 'point_ids': ['cand-B']}, status=PACKET_ACCEPTED, epoch=1,
        )
        wo_dp_w0 = WorkOrder(
            'wo-dp-w0', 'task-reuse', 'probe batch A', ('pA',), 'dynamic_prober',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='wait',
            research_stage='lab:dynamic', attempts=0, port_bindings={'static_candidates': pkt_a['packet_id']},
        )
        self.store.create_work_order(wo_dp_w0)
        dp_batch_b = ProposedWorkOrder(
            'probe batch B', 'dynamic_prober', 0, acceptance=('pB',),
            purpose='dynamic', depends_on=('wo-291',),
            port_bindings={'static_candidates': pkt_b['packet_id']}, independent_reason='separate candidate shard',
        )
        v_dp_b = gate.gate_dependencies(self.store, 'task-reuse', [gate.ProposalVerdict(dp_batch_b, gate.ACCEPTED, '')])
        self.assertEqual(v_dp_b[0].disposition, gate.ACCEPTED)
        # Runnable proposal without old work's private material_requirements is NOT blocked as a host-gate clone!
        self._seed_env('task-reuse', policy=policy_v2, status='ready', container='example-app')
        wo_req_wait = WorkOrder(
            'wo-arch-req', 'task-reuse', 'arch with req', ('a1',), 'surface_mapper',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='missing req',
            research_stage='lab:static', attempts=0,
            material_requirements=({'requirement_id': 'req-1', 'criterion_id': 'a1', 'kind': 'source_tree', 'scope': '/x'},),
        )
        self.store.create_work_order(wo_req_wait)
        arch_runnable = ProposedWorkOrder(
            'arch runnable', 'surface_mapper', 0, acceptance=('a2',),
            purpose='static', independent_reason='direct portbus run without material_requirements',
        )
        self.assertEqual(gate._host_gate_waiting_clone_problem(self.store, 'task-reuse', arch_runnable), '')
        self._seed_env('task-reuse', policy=policy_v2, status='planned')

        wo_paused_api = WorkOrder(
            'wo-api-paused', 'task-reuse', 'api routes', ('r',), 'api_extractor',
            status=statuses.PAUSED, research_stage='lab:static',
        )
        self.store.create_work_order(wo_paused_api)
        dup_api = ProposedWorkOrder('api routes 2', 'api_extractor', 0, acceptance=('r2',), independent_reason='retry')
        v_dup_api = gate.gate_dependencies(self.store, 'task-reuse', [gate.ProposalVerdict(dup_api, gate.ACCEPTED, '')])
        self.assertEqual(v_dup_api[0].disposition, gate.REJECTED)
        self.assertIn('Active singleton', v_dup_api[0].reason)

    # ------------------------------------------------------------------
    # 6. P1-1b & P1-4: limited_report /continue dedup & historical fault isolation
    # ------------------------------------------------------------------
    def test_06_p1_limited_report_recovery_dedup_and_historical_fault_isolation(self):
        task_lr = self._seed_task('task-lr', status=statuses.RUNNING)
        bind_research_contract(self.store, task_lr, 1.0)
        self.store.append_decision(self.ids.mint('dec'), {
            'by': 'operator', 'task_id': 'task-lr', 'disposition': 'approved',
        })
        wo_wait = WorkOrder(
            'wo-292', 'task-lr', 'extract', ('c1',), 'extractor',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='等待门禁', attempts=0,
        )
        self.store.create_work_order(wo_wait)

        req1 = ensure_limited_request(self.store, self.ids, self.evidence, 'task-lr', 'first block')
        self.assertIsNotNone(req1)
        wo_rep = self.store.load_work_order(req1['work_order_id'])
        self.store.save_work_order(Stored(replace(wo_rep.record, status=statuses.COMPLETED, attempts=1), wo_rep.revision))
        self.store.append_delivery('del-1', {
            'delivery_id': 'del-1', 'work_order_id': req1['work_order_id'], 'task_id': 'task-lr',
            'session_id': 'sess-lr-1', 'attempt': 1, 'disposition': 'accepted', 'reason': 'ok',
            'output': {'open_items': ['Historical S1 empty-output English string']}, 'artifacts': [],
        })
        finish_limited_request(self.store, self.ids, req1, 'accepted', delivery_id='del-1')

        # Simulate /continue appending a recovery(resumed=True) event with NO new work/ports/dialogue/env:
        self.store.append_event(self.ids.mint('evt'), {'kind': 'recovery', 'task_id': 'task-lr', 'resumed': True, 'simulation': True})
        self.assertTrue(limited_current(self.store, req1))
        self.assertTrue(basis_matches(self.store, 'task-lr', req1['basis'], version=2, purpose=PURPOSE_BLOCKED_SNAPSHOT))
        # ensure_request MUST return None (skipping redundant wo-296/wo-297 LLM report cycle)!
        self.assertIsNone(ensure_limited_request(self.store, self.ids, self.evidence, 'task-lr', 'second block'))

        # Negative test: changing active planning_block state (S1 lead-571 -> S2 cleared) MUST invalidate basis_matches!
        record_problem(self.store, self.ids, 'task-lr', 'lead-571', '0-byte output', 100.0, kind='empty_model_output')
        self.store.append_decision(self.ids.mint('dec'), {
            'by': 'kernel', 'task_id': 'task-lr', 'session_id': 'lead-571',
            'disposition': 'rejected', 'reason': 'empty_model_output',
        })
        req_s1_fault = ensure_limited_request(self.store, self.ids, self.evidence, 'task-lr', 's1 fault block')
        self.assertIsNotNone(req_s1_fault)
        self.assertIsNotNone(req_s1_fault['basis']['planning_block'])
        wo_f = self.store.load_work_order(req_s1_fault['work_order_id'])
        self.store.save_work_order(Stored(replace(wo_f.record, status=statuses.COMPLETED, attempts=1), wo_f.revision))
        self.store.append_delivery('del-2', {
            'delivery_id': 'del-2', 'work_order_id': req_s1_fault['work_order_id'], 'task_id': 'task-lr',
            'session_id': 'sess-lr-2', 'attempt': 1, 'disposition': 'accepted', 'reason': 'ok',
            'output': {'open_items': []}, 'artifacts': [],
        })
        finish_limited_request(self.store, self.ids, req_s1_fault, 'accepted', delivery_id='del-2')
        # Clearing lead-571 via /continue changes planning_block from active -> None, invalidating S1 snapshot!
        clear_problem(self.store, self.ids, 'task-lr', 200.0, reason='Operator continued.')
        self.assertFalse(basis_matches(self.store, 'task-lr', req_s1_fault['basis'], version=2, purpose=PURPOSE_BLOCKED_SNAPSHOT))
        # task_health marks superseded historical snapshot stale (not current/present) and CLI labels it 已过期!
        obs_stale = build_task_observability(self.store, 'task-lr')
        self.assertEqual(obs_stale['settlement']['blocked_snapshot']['status'], 'stale')
        self.assertFalse(obs_stale['settlement']['blocked_snapshot']['current'])
        self.assertIn('历史快照 del-2（已过期，非研究结论）', status_text({'status': 'blocked', 'work_orders_by_status': {}, **obs_stale}))

        # Negative test: adding a real new work order MUST invalidate basis_matches and create a fresh snapshot!
        self.store.create_work_order(WorkOrder('wo-new', 'task-lr', 'new', ('c2',), 'surface_mapper', status=statuses.WAITING))
        self.assertFalse(basis_matches(self.store, 'task-lr', req1['basis'], version=2, purpose=PURPOSE_BLOCKED_SNAPSHOT))
        req2 = ensure_limited_request(self.store, self.ids, self.evidence, 'task-lr', 'changed block')
        self.assertIsNotNone(req2)

        # Historical planning fault lifecycle + public_summary exclusion of host:limited_report open_items
        self.assertIsNone(planning_status(self.store, 'task-lr'))
        hist = historical_planning_faults(self.store, 'task-lr')
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]['session_id'], 'lead-571')
        self.assertEqual(hist[0]['failure_kind'], 'empty_model_output')
        self.assertEqual(hist[0]['state'], 'resolved')
        self.assertEqual(hist[0]['recorded_at'], 100.0)
        self.assertEqual(hist[0]['resolved_at'], 200.0)

        snap, _ = limited_snapshot(self.store, self.evidence, 'task-lr', 're-block', req2['basis'])
        self.assertIsNone(snap['active_planning_problem'])
        self.assertEqual(snap['planning_failures'], [])
        self.assertEqual(len(snap['historical_planning_failures']), 1)
        self.assertTrue(snap['historical_planning_failures'][0]['resolved'])

        summary = research_summary(self.store, 'task-lr')
        self.assertNotIn('Historical S1 empty-output English string', summary['unresolved'])
        self.assertEqual(len(summary['historical_planning_faults']), 1)

        # constrained_report.materialize resets dedup baseline across recovery(resumed=True)
        loaded_lr = self.store.load_task('task-lr')
        self.store.save_task(Stored(loaded_lr.record.with_status(statuses.BLOCKED), loaded_lr.revision))
        snap_1 = materialize_constrained_report(self.store, self.ids, 'task-lr', {'closure_contract': {}, 'cleanup': {'status': 'unknown'}})
        snap_1_dup = materialize_constrained_report(self.store, self.ids, 'task-lr', {'closure_contract': {}, 'cleanup': {'status': 'unknown'}})
        self.assertEqual(snap_1['report_path'], snap_1_dup['report_path'])
        self.store.append_event(self.ids.mint('evt'), {'kind': 'recovery', 'task_id': 'task-lr', 'resumed': True, 'simulation': True})
        snap_2 = materialize_constrained_report(self.store, self.ids, 'task-lr', {'closure_contract': {}, 'cleanup': {'status': 'unknown'}})
        self.assertNotEqual(snap_1['report_path'], snap_2['report_path'])

    # ------------------------------------------------------------------
    # 7. P1-2 & P1-3: Blocker attribution, environment projection, exhaustion_proven
    # ------------------------------------------------------------------
    def test_07_p1_blocker_attribution_environment_projection_and_exhaustion_proven(self):
        policy_v2 = policy_from_config({'research_order': 'deployment_first'})
        self._seed_task('task-diag', policy=policy_v2, status=statuses.BLOCKED)
        ensure_task_port_bus(self.store, self.evidence, self.ids, 'task-diag')
        self._seed_env('task-diag', policy=policy_v2, status='ready', material_ready=False, container='example-app')

        wo_291 = WorkOrder('wo-291', 'task-diag', 'deploy', ('ready',), 'deployment_engineer', status=statuses.COMPLETED, attempts=1)
        wo_292 = WorkOrder(
            'wo-292', 'task-diag', 'extract', ('c1',), 'extractor',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='等待材料准备完成',
            depends_on=('wo-291',), attempts=0,
        )
        wo_295 = WorkOrder(
            'wo-295', 'task-diag', 'extract', ('c1',), 'extractor',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='等待材料准备完成',
            depends_on=(), attempts=0,
        )
        wo_run = WorkOrder('wo-run', 'task-diag', 'upstream running', ('c',), 'surface_mapper', status=statuses.RUNNING, attempts=1)
        wo_real_dep = WorkOrder(
            'wo-dep', 'task-diag', 'needs arch', ('c',), 'vuln_sqli',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='等待上游 wo-run',
            depends_on=('wo-run',), attempts=0,
        )
        for wo in (wo_291, wo_292, wo_295, wo_run, wo_real_dep):
            self.store.create_work_order(wo)

        blockers = {b['work_order_id']: b for b in blocking_state(self.store, 'task-diag')['current_blockers']}
        self.assertEqual(blockers['wo-292']['code'], 'environment_gate')
        self.assertEqual(blockers['wo-292']['owner'], 'host_coordinator')
        self.assertFalse(blockers['wo-292']['condition_refs']['executed'])
        self.assertEqual(blockers['wo-295']['code'], 'environment_gate')
        self.assertEqual(blockers['wo-295']['owner'], 'host_coordinator')
        # True incomplete upstream dep MUST still attribute to upstream_work_owner!
        self.assertEqual(blockers['wo-dep']['code'], 'dependency')
        self.assertEqual(blockers['wo-dep']['owner'], 'upstream_work_owner')
        self.assertEqual(blockers['wo-dep']['condition_refs']['incomplete_upstream_work_order_ids'], ['wo-run'])

        # Environment projection: service_ready=True alone keeps material_ready=False & infers container;
        # publishing accepted ExtractedTree flips material_ready=True in v2 as well!
        summary_before = research_summary(self.store, 'task-diag')
        self.assertTrue(summary_before['environment']['service_ready'])
        self.assertFalse(summary_before['environment']['material_ready'])
        self.assertEqual(summary_before['environment']['deployment']['selected_carrier'], 'container')
        self.assertFalse(summary_before['convergence_audit']['exhaustion_proven'])

        publish_packet(
            self.store, task_id='task-diag', port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-292',
            artifacts=[{'relative_path': 'extraction_location.json', 'artifact_ref': 'a-ext', 'sha256': '3' * 64, 'bytes': 20}],
            capabilities=['source_readable'], summary_meta={'detected_stacks': ['python']},
            status=PACKET_ACCEPTED, epoch=1,
        )
        summary_after = research_summary(self.store, 'task-diag')
        self.assertTrue(summary_after['environment']['material_ready'])

        # exhaustion_proven bidirectional unconditional PortBus tests:
        # (1) Pipe-delimited gap owner ('surface_mapper|auth_auditor') activates BOTH enrichment experts!
        self._seed_task('task-exh', policy=policy_from_config({'research_order': 'adaptive'}), status=statuses.BLOCKED)
        ensure_task_port_bus(self.store, self.evidence, self.ids, 'task-exh')
        for wid, eid in (('wo-e1', 'extractor'), ('wo-e2', 'api_extractor'), ('wo-e3', 'free_auditor')):
            self.store.create_work_order(WorkOrder(wid, 'task-exh', eid, ('c',), eid, status=statuses.COMPLETED, attempts=1))
        publish_packet(
            self.store, task_id='task-exh', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-e0',
            artifacts=[{'relative_path': 'deployment_result.json', 'artifact_ref': 'e0', 'sha256': '0' * 64, 'bytes': 10}],
            capabilities=['http_reachable'], status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh', port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-e1',
            artifacts=[{'relative_path': 'extraction_location.json', 'artifact_ref': 'e1', 'sha256': '4' * 64, 'bytes': 10}],
            capabilities=['source_readable'], summary_meta={'detected_stacks': ['unknown_stack']},
            status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh', port_type=PortType.ROUTE_REGISTRY,
            producer_expert_id='api_extractor', work_order_id='wo-e2',
            artifacts=[{'relative_path': 'routes.json', 'artifact_ref': 'e2', 'sha256': '5' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'unknown_auth_boundary_count': 2}, status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-e3',
            artifacts=[{'relative_path': 'candidates.json', 'artifact_ref': 'e3', 'sha256': '6' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'candidate_count': 0}, status=PACKET_ACCEPTED, epoch=1,
        )
        audit_pipe = build_convergence_audit(self.store, 'task-exh')
        self.assertNotIn('predeploy_planner', audit_pipe['independently_executable_branches'])
        self.assertIn('surface_mapper', audit_pipe['independently_executable_branches'])
        self.assertIn('auth_auditor', audit_pipe['independently_executable_branches'])
        self.assertFalse(audit_pipe['exhaustion_proven'])

        # (2) Clean PortBus task with superseded BLOCKED source (replacement_of) -> exhaustion_proven=True!
        self._seed_task('task-exh-clean', policy=policy_from_config({'research_order': 'adaptive'}), status=statuses.BLOCKED)
        ensure_task_port_bus(self.store, self.evidence, self.ids, 'task-exh-clean')
        self.store.create_work_order(WorkOrder('wo-old-blocked', 'task-exh-clean', 'old audit', ('c',), 'free_auditor', status=statuses.BLOCKED, attempts=1))
        self.store.create_work_order(WorkOrder('wo-c0', 'task-exh-clean', 'deploy', ('c',), 'deployment_engineer', status=statuses.COMPLETED, attempts=1))
        self.store.create_work_order(WorkOrder('wo-c1', 'task-exh-clean', 'extract', ('c',), 'extractor', status=statuses.COMPLETED, attempts=1))
        self.store.create_work_order(WorkOrder('wo-c2', 'task-exh-clean', 'routes', ('c',), 'api_extractor', status=statuses.COMPLETED, attempts=1))
        self.store.create_work_order(WorkOrder('wo-c3', 'task-exh-clean', 'new audit', ('c',), 'free_auditor', status=statuses.COMPLETED, attempts=1, replacement_of='wo-old-blocked', replacement_reason='replaced'))
        publish_packet(
            self.store, task_id='task-exh-clean', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-c0',
            artifacts=[{'relative_path': 'deployment_result.json', 'artifact_ref': 'c0', 'sha256': '0' * 64, 'bytes': 10}],
            capabilities=['http_reachable'], status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh-clean', port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-c1',
            artifacts=[{'relative_path': 'extraction_location.json', 'artifact_ref': 'c1', 'sha256': '7' * 64, 'bytes': 10}],
            capabilities=['source_readable'], summary_meta={'detected_stacks': ['unknown_stack']},
            status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh-clean', port_type=PortType.ROUTE_REGISTRY,
            producer_expert_id='api_extractor', work_order_id='wo-c2',
            artifacts=[{'relative_path': 'routes.json', 'artifact_ref': 'c2', 'sha256': '8' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'coverage_status': 'complete', 'unknown_auth_boundary_count': 0},
            status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh-clean', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-c3',
            artifacts=[{'relative_path': 'candidates.json', 'artifact_ref': 'c3', 'sha256': '9' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'candidate_count': 0}, status=PACKET_ACCEPTED, epoch=1,
        )
        # Complete all remaining ready discovery experts on this minimal stack so branches truly hit []
        audit_pre = build_convergence_audit(self.store, 'task-exh-clean')
        for idx, rem_eid in enumerate(audit_pre['independently_executable_branches'], start=10):
            self.store.create_work_order(WorkOrder(f'wo-c{idx}', 'task-exh-clean', rem_eid, ('c',), rem_eid, status=statuses.COMPLETED, attempts=1))
        audit_clean = build_convergence_audit(self.store, 'task-exh-clean')
        self.assertEqual(audit_clean['independently_executable_branches'], [])
        self.assertEqual(audit_clean['existing_unclaimable_work'], [])
        self.assertTrue(audit_clean['exhaustion_proven'])

        # (3) Adding valid VulnLedgerEntry in STATE_CONDITION_BLOCKED or POSITIVE_LEDGER_STATES MUST flip
        #     exhaustion_proven to False, while REFUTED flips it cleanly back to True!
        ledger_base = {
            'vuln_key': 'free_auditor:p-1', 'task_id': 'task-exh-clean',
            'source_expert_id': 'free_auditor', 'point_id': 'p-1',
        }
        self.repo.save(VULN_LEDGER, 'task-exh-clean:free_auditor:p-1', {**ledger_base, 'state': STATE_CONDITION_BLOCKED}, 0)
        self.assertFalse(build_convergence_audit(self.store, 'task-exh-clean')['exhaustion_proven'])
        self.repo.save(VULN_LEDGER, 'task-exh-clean:free_auditor:p-1', {**ledger_base, 'state': STATE_INDEPENDENTLY_CONFIRMED}, 1)
        self.assertFalse(build_convergence_audit(self.store, 'task-exh-clean')['exhaustion_proven'])
        self.repo.save(VULN_LEDGER, 'task-exh-clean:free_auditor:p-1', {**ledger_base, 'state': 'REFUTED'}, 2)
        self.assertTrue(build_convergence_audit(self.store, 'task-exh-clean')['exhaustion_proven'])

        # (4) Late upstream RESTORED_SOURCE_TREE published AFTER free_auditor completed (even from an
        #     older-numbered resumed code_restorer work order wo-c1!) MUST re-open free_auditor and
        #     flip exhaustion_proven back to False!
        publish_packet(
            self.store, task_id='task-exh-clean', port_type=PortType.RESTORED_SOURCE_TREE,
            producer_expert_id='code_restorer', work_order_id='wo-c1',
            artifacts=[{'relative_path': 'restoration_manifest.json', 'artifact_ref': 'c-rst', 'sha256': 'e' * 64, 'bytes': 12}],
            capabilities=['source_readable'], summary_meta={'primary_carriers': 1, 'restored_carriers': 1, 'unresolved_carriers': 0},
            status=PACKET_ACCEPTED, epoch=1,
        )
        audit_late_rst = build_convergence_audit(self.store, 'task-exh-clean')
        self.assertIn('free_auditor', audit_late_rst['independently_executable_branches'])
        self.assertFalse(audit_late_rst['exhaustion_proven'])

        # (5) Open structural gap (interface_coverage partial) MUST keep exhaustion_proven=False!
        self._seed_task('task-exh-partial', policy=policy_from_config({'research_order': 'adaptive'}), status=statuses.BLOCKED)
        ensure_task_port_bus(self.store, self.evidence, self.ids, 'task-exh-partial')
        for wid, eid in (('wo-p0', 'deployment_engineer'), ('wo-p1', 'extractor'), ('wo-p2', 'api_extractor'), ('wo-p3', 'free_auditor')):
            self.store.create_work_order(WorkOrder(wid, 'task-exh-partial', eid, ('c',), eid, status=statuses.COMPLETED, attempts=1))
        publish_packet(
            self.store, task_id='task-exh-partial', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-p0',
            artifacts=[{'relative_path': 'deployment_result.json', 'artifact_ref': 'p0', 'sha256': '0' * 64, 'bytes': 10}],
            capabilities=['http_reachable'], status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh-partial', port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-p1',
            artifacts=[{'relative_path': 'extraction_location.json', 'artifact_ref': 'p1', 'sha256': '1' * 64, 'bytes': 10}],
            capabilities=['source_readable'], summary_meta={'detected_stacks': ['unknown_stack']},
            status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh-partial', port_type=PortType.ROUTE_REGISTRY,
            producer_expert_id='api_extractor', work_order_id='wo-p2',
            artifacts=[{'relative_path': 'routes_p.json', 'artifact_ref': 'p2', 'sha256': 'c' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'coverage_state': 'partial', 'open_gap_count': 1, 'unknown_auth_boundary_count': 0},
            status=PACKET_ACCEPTED, epoch=1,
        )
        publish_packet(
            self.store, task_id='task-exh-partial', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-p3',
            artifacts=[{'relative_path': 'candidates.json', 'artifact_ref': 'p3', 'sha256': '2' * 64, 'bytes': 10}],
            capabilities=[], summary_meta={'candidate_count': 0}, status=PACKET_ACCEPTED, epoch=1,
        )
        self.assertFalse(build_convergence_audit(self.store, 'task-exh-partial')['exhaustion_proven'])

        # (6) Non-PortBus baseline exhaustion_proven=True!
        self._seed_task('task-exh-nonbus', status=statuses.BLOCKED)
        self.store.create_work_order(WorkOrder('wo-nb-1', 'task-exh-nonbus', 'audit', ('c',), 'free_auditor', status=statuses.COMPLETED, attempts=1))
        audit_nb = build_convergence_audit(self.store, 'task-exh-nonbus')
        self.assertTrue(audit_nb['exhaustion_proven'])

    # ------------------------------------------------------------------
    # 8. P1-4, P2-1, P2-2: goal.feedback isolation, 3D/4-way CLI & health, _finalize_usage replay
    # ------------------------------------------------------------------
    def test_08_p1_p2_settlement_cli_health_and_native_goal_usage_replay(self):
        # (A) goal.feedback must stay None on control-plane goal_blocked when no Goal verifier ran.
        self._seed_task('task-obs-ui', policy=policy_from_config({'research_order': 'deployment_first'}), status=statuses.RUNNING)
        self._seed_env('task-obs-ui', policy=policy_from_config({'research_order': 'deployment_first'}), status='ready', container='example-app')
        record_problem(self.store, self.ids, 'task-obs-ui', 'lead-6', '0 bytes', 10.0, kind='empty_model_output')
        clear_problem(self.store, self.ids, 'task-obs-ui', 20.0, reason='Continued')
        loaded_t = self.store.load_task('task-obs-ui')
        self.store.save_task(Stored(loaded_t.record.with_status(statuses.BLOCKED), loaded_t.revision))
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'goal_blocked', 'task_id': 'task-obs-ui', 'reason': 'Lead planning cannot continue.', 'simulation': True,
        })
        gs = goal_summary(self.store, 'task-obs-ui')
        self.assertIsNone(gs['feedback'])

        # (B) Seed Task-18-like state (7 Lead sessions, 1 deploy WO with succeeded+failed lab ops,
        #     1 unexecuted WAITING extractor, 1 resolved historical planning fault, 1 limited_report).
        for idx in range(7):
            self.store.create_session(Session(f'lead-{idx}', f'lead-{idx}', 'task-obs-ui', 'lead', status=statuses.SESSION_FINISHED))
        self.store.create_work_order(WorkOrder('wo-d1', 'task-obs-ui', 'deploy', ('r',), 'deployment_engineer', status=statuses.COMPLETED, attempts=1))
        self.store.create_session(Session('sess-d1', 'wo-d1', 'task-obs-ui', 'expert', status=statuses.SESSION_FINISHED))
        self.store.create_work_order(WorkOrder(
            'wo-e1', 'task-obs-ui', 'extract', ('c',), 'extractor',
            status=statuses.WAITING, waiting_for='dependency', wait_reason='等待门禁', attempts=0,
        ))
        self.repo.save('lab_operations', 'lab-1', {
            'operation_id': 'lab-1', 'task_id': 'task-obs-ui', 'work_order_id': 'wo-d1',
            'operation': 'run', 'status': 'succeeded', 'cleanup_confirmed': True, 'created_at': 1.0,
        }, 0)
        self.repo.save('lab_operations', 'lab-2', {
            'operation_id': 'lab-2', 'task_id': 'task-obs-ui', 'work_order_id': 'wo-d1',
            'operation': 'run', 'status': 'failed', 'cleanup_confirmed': True, 'created_at': 2.0,
        }, 0)

        limited_stage_row = {
            'delivery_id': 'del-407', 'title': '有限用途报告', 'directory': '/var/plumb/out',
            'publication_scope': 'limited_report',
            'artifacts': [{'relative_path': 'analysis_report.md', 'path': '/var/plumb/out/analysis_report.md'}],
        }
        summary = research_summary(self.store, 'task-obs-ui')
        obs = build_task_observability(
            self.store, 'task-obs-ui', environment=summary['environment'],
            current_blockers=summary['current_blockers'], convergence_audit=summary.get('convergence_audit'),
            stage_deliveries_rows=[limited_stage_row],
        )
        self.assertEqual(obs['progress_axes']['activity']['lead_sessions'], 7)
        self.assertEqual(obs['progress_axes']['activity']['lab_operations']['succeeded'], 1)
        self.assertEqual(obs['progress_axes']['activity']['lab_operations']['failed'], 1)
        self.assertEqual(obs['progress_axes']['work']['executed_research_work_orders'], 0)
        self.assertEqual(obs['progress_axes']['work']['waiting_unexecuted_work_orders'], ['wo-e1'])
        self.assertEqual(obs['settlement']['blocked_snapshot']['delivery_id'], 'del-407')
        self.assertEqual(obs['settlement']['cleanup']['untracked_remote_applications'], 'unknown')
        warn_codes = {w['code'] for w in obs['health']['warnings']}
        self.assertIn('control_plane_spin', warn_codes)
        self.assertIn('zero_research_execution', warn_codes)
        self.assertIn('historical_planning_fault_resolved', warn_codes)

        # Role-split usage & CLI rendering
        role_usage = usage_by_role(self.store, 'task-obs-ui', {
            'lead-0': UsageRecord(input_tokens=1000, output_tokens=100, complete=True),
            'sess-d1': UsageRecord(input_tokens=200, output_tokens=50, complete=True),
        })
        self.assertEqual(role_usage['lead']['observed_total_tokens'], 1100)
        self.assertEqual(role_usage['expert']['observed_total_tokens'], 250)
        u_txt = usage_text({'total_sessions': 2, 'observed_total_tokens': 1350, 'complete': True, 'by_role': role_usage})
        self.assertIn('角色拆分：Leader 1 个会话', u_txt)

        # CLI four-way settlement separation: limited_report MUST NOT render as 已有阶段成果!
        self.assertIn('受限阻塞快照', stage_delivery_text([limited_stage_row]))
        self.assertNotIn('已有阶段成果', stage_delivery_text([limited_stage_row]))
        ctrl = SimpleNamespace(state={'task_id': 'task-obs-ui', 'status': 'blocked', 'stage_deliveries': [limited_stage_row]}, agents=[], authorization_action=None)
        s_lines = '\n'.join(summary_lines(ctrl))
        self.assertIn('受限阻塞快照', s_lines)
        self.assertNotIn('已有阶段成果', s_lines)

        # Minimal status_text backward compatibility preserved verbatim!
        self.assertEqual(status_text({'status': 'running', 'work_orders_by_status': {}}), '研究中')
        rich_status = status_text({
            'status': 'blocked', 'work_orders_by_status': {'completed': ['wo-d1'], 'waiting': ['wo-e1']},
            **obs,
        })
        self.assertIn('三维进度：', rich_status)
        self.assertIn('四维结算：', rich_status)
        self.assertIn('历史规划故障（已解除）', rich_status)

        conv_txt = conversation_reply({
            'task_id': 'task-obs-ui', 'status': 'blocked', 'stage_deliveries': [limited_stage_row],
            'research_summary': summary, 'goal': gs, **obs,
        })
        self.assertIn('当前尚无已接纳并附证据引用的研究结论。', conv_txt)
        self.assertIn('四维结算：', conv_txt)

        rep_txt = report_text({
            'task_id': 'task-obs-ui', 'status': 'blocked', 'stage_deliveries': [limited_stage_row],
            'research_summary': summary, 'goal': gs, 'usage': {'total_sessions': 2, 'observed_total_tokens': 1350, 'complete': True, 'by_role': role_usage},
            **obs,
        })
        self.assertIn('三维进度：', rep_txt)
        self.assertIn('四维结算：', rep_txt)

        # End-to-end PlumbService.status() & report() additive observability wiring + strict cleanup redline check!
        # Even though lab_operations all have cleanup_confirmed=True, local sessions lack SessionRuntime
        # receipts -> NEITHER status() NOR report() may fabricate cleanup_confirmed=True!
        noop_exec = _ScriptedLeadExecutor([])
        conductor_svc, kernel_svc = self._build_conductor(noop_exec)
        svc = PlumbService(
            store=self.store, conductor=conductor_svc, kernel=kernel_svc,
            ids=self.ids, evidence=self.evidence,
        )
        svc_status = svc.status('task-obs-ui')
        self.assertIn('progress_axes', svc_status)
        self.assertIn('settlement', svc_status)
        self.assertIn('health', svc_status)
        self.assertIn('historical_planning_faults', svc_status)
        self.assertIn('environment', svc_status)
        self.assertEqual(svc_status['progress_axes']['activity']['lead_sessions'], 7)
        self.assertEqual(len(svc_status['historical_planning_faults']), 1)
        svc_report = svc.report('task-obs-ui')
        self.assertIn('progress_axes', svc_report)
        self.assertIn('settlement', svc_report)
        self.assertIn('health', svc_report)
        self.assertIsNone(svc_status['settlement']['cleanup']['cleanup_confirmed'])
        self.assertEqual(svc_status['settlement']['cleanup']['status'], 'unknown')
        self.assertEqual(svc_status['settlement']['cleanup'], svc_report['settlement']['cleanup'])
        self.assertEqual(svc_report['settlement']['cleanup']['untracked_remote_applications'], 'unknown')

        # Once every recorded session has durable cleanup_confirmed=True receipt and none are running -> confirmed;
        # adding an in-flight SESSION_RUNNING session immediately drops cleanup_confirmed back to None!
        for sid in [*(f'lead-{idx}' for idx in range(7)), 'sess-d1']:
            SessionRuntime(self.evidence, 'task-obs-ui', sid).append(
                {'phase': 'finished', 'cleanup_confirmed': True, 'exit_code': 0},
            )
        self.assertTrue(svc.status('task-obs-ui')['settlement']['cleanup']['cleanup_confirmed'])
        self.store.create_session(Session('sess-live', 'wo-e1', 'task-obs-ui', 'expert', status=statuses.SESSION_RUNNING))
        self.assertIsNone(svc.status('task-obs-ui')['settlement']['cleanup']['cleanup_confirmed'])

        # (C) P2-2: NativeGoalRuntime._finalize_usage replays terminal turns BEFORE tokenUsage/updated!
        def _make_ng_runtime(thread_id: str, raw_jsonl: str):
            req = SessionRequest('s-ng', str(self.root), 'p', 'task-obs-ui', role='expert')
            rt_obj = NativeGoalRuntime.__new__(NativeGoalRuntime)
            rt_obj.state = NativeGoalState(req)
            rt_obj.state.thread_id = thread_id
            rt_obj.state.baseline = {'inputTokens': 0, 'cachedInputTokens': 0, 'outputTokens': 0}
            rt_obj.state.baseline_source = 'test'
            rt_obj.state.usage_complete = True
            rt_obj.transport = SimpleNamespace(forced_shutdown=False, raw=raw_jsonl)
            rt_obj._usage_finalized_key = None
            return rt_obj

        late_jsonl = '\n'.join([
            json.dumps({
                'method': 'thread/tokenUsage/updated',
                'params': {
                    'threadId': 'th-1', 'turnId': 'turn-late',
                    'tokenUsage': {'total': {'inputTokens': 500, 'cachedInputTokens': 100, 'outputTokens': 80}},
                },
            }),
            json.dumps({
                'method': 'turn/completed',
                'params': {'threadId': 'th-1', 'turn': {'id': 'turn-late', 'status': 'completed'}},
            }),
        ]) + '\n'
        rt = _make_ng_runtime('th-1', late_jsonl)
        rt._finalize_usage(False)
        self.assertIn('turn-late', rt.state.turns)
        self.assertIn('turn-late', rt.state.usage_turns)
        self.assertTrue(rt.state.usage_complete)
        diag_ok = usage_diagnostics(rt.state, UsageRecord(input_tokens=500, output_tokens=80, complete=True), native_goal=True)
        self.assertEqual(diag_ok['missing_turn_usage_count'], 0)

        # Negative honest-metering check: a turn with genuinely NO tokenUsage notification stays incomplete!
        missing_jsonl = json.dumps({
            'method': 'turn/completed',
            'params': {'threadId': 'th-2', 'turn': {'id': 'turn-missing-usage', 'status': 'completed'}},
        }) + '\n'
        rt2 = _make_ng_runtime('th-2', missing_jsonl)
        rt2._finalize_usage(False)
        self.assertIn('turn-missing-usage', rt2.state.turns)
        self.assertNotIn('turn-missing-usage', rt2.state.usage_turns)
        diag_miss = usage_diagnostics(rt2.state, UsageRecord(complete=False), native_goal=True)
        self.assertEqual(diag_miss['missing_turn_usage_count'], 1)
        self.assertIn('missing_turn_usage', diag_miss['reason_codes'])


if __name__ == '__main__':
    unittest.main()
