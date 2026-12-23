"""Regression tests for Task-25 multi-team root-cause fixes (P0 + P1).

Covers both positive fixes and strict fail-closed architectural redlines using
generic OSS-clean fixtures and tempfile.TemporaryDirectory().
"""

from __future__ import annotations

import fcntl
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import time
import unittest
from unittest.mock import patch

from plumb.adapters import lab_runner
from plumb.adapters.lab_ssh import _result as ssh_lab_result
from plumb.cli.delivery_display import stage_delivery_text
from plumb.cli.expert_transfer import export_record
from plumb.cli.markdown_ft import cell_width, fragments_plain_text
from plumb.cli.research_summary import summary_lines
from plumb.cli.terminal_render import Transcript, conversation_reply
from plumb.cli.view_model import (
    SwarmSlotScheduler,
    build_research_view_model,
    render_hud_compact_line,
    render_hud_expanded_lines,
)
from plumb.contracts.delivery import CoverageItem, Delivery, MET, UNMET
from plumb.contracts.environment import research_order_reason
from plumb.contracts.io_registry import PortType
from plumb.contracts.plan import ProposedWorkOrder
from plumb.executor.base import ExecutorError
from plumb.executor.host_calls import _attach_soft_budget_notice
from plumb.kernel import KernelStore, statuses
from plumb.persistence.evidence_store import EvidenceStore
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.dynamic_verification_validation import bind_dynamic_verification_contract
from plumb.kernel.gates import ACCEPTED, PARTIAL, gate_delivery
from plumb.kernel.ids import IdSequencer
from plumb.kernel.limited_report import (
    CLOSURE_STAGE,
    PURPOSE_CLOSURE_REPORT,
    STAGE as LIMITED_REPORT_STAGE,
    basis_matches,
    source_basis,
)
from plumb.kernel.pause import pause_details
from plumb.kernel.port_bus import (
    CAP_HTTP_REACHABLE,
    PACKET_ACCEPTED,
    PortPacket,
    VULN_LEDGER,
    publish_packet,
)
from plumb.kernel.port_gate import _validate_product_report_bundle
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.runtime_failures import record_failure, settle_failed_session
from plumb.kernel.session_requests import EXPERT_ROLE_BUDGET_DEFAULTS
from plumb.kernel.target_lanes import _closure_priority_yield_reason, resolve_target_instance_id
from plumb.kernel.vuln_ledger import (
    STATE_CONDITION_BLOCKED,
    STATE_DYNAMIC_EXISTS,
    STATE_NOT_REPRODUCED,
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    VulnLedgerReducer,
)
from plumb.kernel.work_replacement import (
    ENV_READINESS_SUPERSEDED_EVENT,
    reconcile_settled_env_work,
    replacement_work,
    replacements,
)
from plumb.persistence.environment_state import invalidate as invalidate_environment
from plumb.persistence.repository import Repository
from plumb.service.cleanup_progress import _owned_cause
from plumb.service.lab import LabService
from plumb.service.public_summary import _constrained_summary
from plumb.service.stage_deliveries import stage_deliveries
from plumb.service.task_health import build_task_observability
from plumb.workflow.conductor.convergence import is_converged
from plumb.workflow.conductor.coverage import open_criteria
from plumb.workflow.conductor.goal_acceptance import (
    _completion_ready,
    _request_ready,
)
from plumb.workflow.constrained_report import materialize as materialize_constrained_report
from plumb.workflow.dag_engine import (
    _has_prober_runtime_env,
    _has_ready_runtime_env,
    register_dag_research,
    should_yield_auto_verify_to_0day_closure,
)


def _new_store(tmp_dir: str):
    root = Path(tmp_dir)
    repo = Repository(root / 'plumb.sqlite3')
    sessions = root / 'sessions'
    sessions.mkdir(parents=True, exist_ok=True)
    store = KernelStore(repo)
    evidence = EvidenceStore(root / 'evidence')
    ids = IdSequencer()
    return repo, store, evidence, ids


def _save_env(store, task_id: str, *, status: str = 'ready', material_ready: bool = True,
              needs_reverify: bool = False, invalidated_reason: str = '', generation: int = 1):
    row = {
        'task_id': task_id,
        'stage': 'readiness',
        'status': status,
        'material_ready': material_ready,
        'needs_reverify': needs_reverify,
        'invalidated_reason': invalidated_reason,
        'generation': generation,
        'evidence_ids': [],
        'deployment_policy': {
            'version': 2,
            'research_order': 'deployment_first',
            'allowed_modes': ['container'],
        },
    }
    prior = store._repo.load('lab_environments', task_id)
    store._repo.save('lab_environments', task_id, row, prior[1] if prior else 0)


class Task25RootCauseFixesTest(unittest.TestCase):
    def test_01_p0_lab_runner_unconfirmed_finish_reconcile_and_strict_non_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = os.path.join(tmp, 'lab-9001.json')
            envelope = {
                'runner_protocol': lab_runner.PROTOCOL,
                'operation_id': 'lab-9001',
                'receipt_path': receipt_path,
                'reconcile': True,
            }
            # Persist a finished receipt with exit_code=0, error=None, cleanup_confirmed=False
            # using a guaranteed-dead PID (never our own pid/pgrp).
            dead_pid = 999999
            with open(receipt_path, 'w', encoding='utf-8') as handle:
                json.dump({
                    'runner_protocol': lab_runner.PROTOCOL,
                    'operation_id': 'lab-9001',
                    'event': 'finished',
                    'pid': dead_pid,
                    'exit_code': 0,
                    'error': None,
                    'cancelled': False,
                    'cleanup_confirmed': False,
                }, handle)

            # Fail-closed 1: while the original runner lock is held, reconcile MUST stay False.
            lock_fd = os.open(receipt_path + '.lock', os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                buf_locked = io.StringIO()
                with patch('sys.stdout', buf_locked):
                    lab_runner.protocol_main(envelope)
                locked_out = json.loads(buf_locked.getvalue().strip().splitlines()[-1])
                self.assertFalse(locked_out['cleanup_confirmed'])
            finally:
                os.close(lock_fd)

            # Once lock is released and process group is gone, reconcile writes a durable confirmed receipt.
            buf_ok = io.StringIO()
            with patch('sys.stdout', buf_ok), patch.object(lab_runner, 'group_exists', return_value=False):
                lab_runner.protocol_main(envelope)
            reconciled = json.loads(buf_ok.getvalue().strip().splitlines()[-1])
            self.assertEqual(reconciled['event'], 'finished')
            self.assertTrue(reconciled['cleanup_confirmed'])
            self.assertTrue(reconciled['reconciled_after_unconfirmed_finish'])
            self.assertTrue(bool(reconciled['error']))

            # Fail-closed 2: SSHLab._result MUST NEVER mark unconfirmed or reconciled_after_unconfirmed_finish
            # as output_complete=True or status='succeeded'.
            res_unconfirmed = ssh_lab_result({
                'decoders': {},
                'receipt': {'event': 'finished', 'exit_code': 0, 'cleanup_confirmed': False},
                'pid': dead_pid, 'stdout': [], 'stderr': [],
            })
            self.assertEqual(res_unconfirmed['status'], 'failed')
            self.assertFalse(res_unconfirmed['output_complete'])

            res_reconciled = ssh_lab_result({
                'decoders': {},
                'receipt': reconciled, 'pid': dead_pid, 'stdout': [], 'stderr': [],
            })
            self.assertEqual(res_reconciled['status'], 'failed')
            self.assertFalse(res_reconciled['output_complete'])
            self.assertTrue(res_reconciled['cleanup_confirmed'])

            # Fail-closed 3: LabService._reconcile_unconfirmed_cleanup downgrades succeeded and forces output_complete=False.
            class _StubTransport:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def reconcile_receipt(self, _path):
                    return reconciled

            svc = object.__new__(LabService)
            svc._open_transport = lambda _node: _StubTransport()
            node = SimpleNamespace(
                host='127.0.0.1', port=22, user='demo', auth=SimpleNamespace(password=None), proxy=None,
            )
            row = {'operation_id': 'lab-9001', 'receipt_path': receipt_path}
            inline = svc._reconcile_unconfirmed_cleanup(
                node, row, {'status': 'succeeded', 'cleanup_confirmed': False, 'error': None, 'output_complete': True}
            )
            self.assertEqual(inline['status'], 'failed')
            self.assertTrue(inline['cleanup_confirmed'])
            self.assertFalse(inline['output_complete'])
            self.assertTrue(bool(inline['error']))

    def test_02_p0_external_lab_cleanup_pause_attribution_and_health_not_healthy(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, store, evidence, ids = _new_store(tmp)
            try:
                task_id = 'task-cleanup'
                store.create_task(Task(task_id, 'demo-prod', 'find unauth rce', 'scope', 'simulation_only',
                                       status=statuses.RUNNING))
                wo = WorkOrder('wo-1', task_id, 'probe batch', ('deliver',), 'dynamic_prober',
                               status=statuses.RUNNING, attempts=1)
                store.create_work_order(wo)
                sess = Session('sess-1', 'wo-1', task_id, 'expert', status=statuses.SESSION_RUNNING)
                store.create_session(sess)
                repo.save('lab_operations', 'lab-1', {
                    'operation_id': 'lab-1',
                    'task_id': task_id,
                    'work_order_id': 'wo-1',
                    'session_id': 'sess-1',
                    'node_id': 'lab',
                    'operation': 'run',
                    'status': 'failed',
                    'cleanup_confirmed': False,
                    'error': 'Output stream remained open after command process-group exit.',
                }, 0)
                err = ExecutorError(
                    'Laboratory execution cleanup is unconfirmed; task remains blocked.',
                    cleanup_confirmed=False,
                    diagnostics={
                        'error_kind': 'lab_cleanup_unconfirmed',
                        'local_process_cleanup_confirmed': True,
                    },
                )
                # P1-1: Historical operator pause ('op-1') at t=500 MUST NOT shadow later kernel
                # lab_cleanup_unconfirmed pause ('dec-N') at t=1000 despite 'op' > 'dec' lexicographically!
                store.append_decision('op-1', {
                    'by': 'operator', 'task_id': task_id, 'disposition': 'paused',
                    'source': 'command_pause', 'created_at': 500.0, 'reason': 'earlier manual pause',
                })
                with store.transaction() as tx:
                    stored_sess = tx.load_session('sess-1')
                    failure = record_failure(tx, stored_sess.record, err, 1000.0)
                    settle_failed_session(tx, stored_sess, err, failure, ids=ids, now=1000.0)

                task = store.load_task(task_id).record
                self.assertEqual(task.status, statuses.PAUSING)
                pd = pause_details(store, task)
                self.assertEqual(pd['source'], 'lab_cleanup_unconfirmed')
                self.assertNotEqual(pd['source'], 'command_pause')
                self.assertNotEqual(pd['source'], 'unrecorded')

                # constrained_state MUST attribute kernel lab_cleanup_unconfirmed pause to host_coordinator
                from plumb.workflow.constrained_state import blocking_state

                bstate = blocking_state(store, task_id)
                tp_blockers = [b for b in bstate['current_blockers'] if b['code'] == 'task_pausing']
                self.assertEqual(len(tp_blockers), 1)
                self.assertEqual(tp_blockers[0]['category'], 'execution_cleanup')
                self.assertEqual(tp_blockers[0]['owner'], 'host_coordinator')

                # cleanup_progress surfaces concrete failed_cleanup reason instead of unrecorded fallback
                facts = [{'state': 'failed_cleanup', 'operation': {'operation_id': 'lab-1'},
                          'reason': '操作 lab-1 的清理尚未确认。'}]
                cause = _owned_cause(store, task, facts, [])
                self.assertEqual(cause['cause'], 'execution_failure')
                self.assertIn('lab-1', cause['reason'])

                # task_health MUST NOT report healthy on cleanup_blocked pausing task
                obs = build_task_observability(
                    store,
                    task_id,
                    execution={
                        'cleanup': {'blocked': True, 'dependency_only': False, 'operations': [{'operation_id': 'lab-1'}]},
                        'failures': [failure],
                    },
                    evidence=evidence,
                )
                self.assertEqual(obs['health']['state'], 'blocked')
                self.assertEqual(obs['health']['terminal_classification'], 'cleanup_blocked')
                self.assertTrue(any(w['code'] == 'cleanup_unconfirmed' for w in obs['health']['warnings']))
            finally:
                repo.close()

    def test_03_p0_env_redline_auto_verify_and_tier0_closure_priority_with_escape_hatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, store, evidence, ids = _new_store(tmp)
            try:
                task_id = 'task-prio'
                store.create_task(Task(task_id, 'demo-prod', 'find unauth rce', 'scope', 'simulation_only',
                                       goal_criteria=('find unauth rce',), status=statuses.RUNNING))
                register_dag_research(store=store, evidence=evidence, ids=ids, task_id=task_id, bootstrap=False)
                # Publish an accepted RuntimeEnvState packet, then invalidate lab_environments
                publish_packet(
                    store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
                    producer_expert_id='deployment_engineer', work_order_id='wo-dep',
                    capabilities=(CAP_HTTP_REACHABLE,), status=PACKET_ACCEPTED,
                )
                _save_env(store, task_id, status='blocked', material_ready=True,
                          needs_reverify=True, invalidated_reason='SSH 执行清理未确认')

                # Redline 4: NEVER infer service_ready from RuntimeEnvState when needs_reverify=True
                self.assertFalse(_has_ready_runtime_env(store, task_id))
                self.assertFalse(_has_prober_runtime_env(store, task_id))

                # Second-stage research_order_reason gates runtime experts with reverify wording
                # while allowing explicit pure-static experts.
                env_state = store._repo.load('lab_environments', task_id)[0]
                wo_poc = WorkOrder('wo-poc', task_id, 'write poc', ('poc',), 'poc_author',
                                   research_stage='dag:1', effective_tags=('runtime_dependent',))
                wo_static = WorkOrder('wo-stat', task_id, 'audit source', ('audit',), 'vuln_code_exec',
                                      research_stage='dag:1', effective_tags=('static_material_dependent',))
                poc_gate_msg = research_order_reason(env_state, '', work=wo_poc)
                self.assertIn('重新核验', poc_gate_msg)
                self.assertNotIn('先完成隔离部署', poc_gate_msg)
                self.assertEqual(research_order_reason(env_state, '', work=wo_static), '')

                # Restore ready environment and publish an active positive AttackChainSet (P2)
                _save_env(store, task_id, status='ready', material_ready=True, needs_reverify=False, generation=2)
                self.assertTrue(_has_ready_runtime_env(store, task_id))
                publish_packet(
                    store, task_id=task_id, port_type=PortType.ATTACK_CHAIN_SET,
                    producer_expert_id='chain_analyst', work_order_id='wo-chain',
                    delivery_id='del-chain-1', summary_meta={'chain_count': 1},
                    status=PACKET_ACCEPTED,
                )
                # P2 triggers: fresh positive chain not yet observed by any non-review_only plan
                self.assertTrue(should_yield_auto_verify_to_0day_closure(store, task_id, now=100.0))

                # P0-3: A review_only=True plan event MUST NOT consume the P2 planning window!
                store.append_event(ids.mint('evt'), {
                    'kind': 'plan', 'task_id': task_id, 'review_only': True,
                    'work_results': {'wo-chain': {'status': 'completed', 'delivery_id': 'del-chain-1'}},
                })
                self.assertTrue(should_yield_auto_verify_to_0day_closure(store, task_id, now=100.5))

                # P0-3: Real non-review_only plan event with work_results clears P2
                store.append_event(ids.mint('evt'), {
                    'kind': 'plan', 'task_id': task_id, 'review_only': False,
                    'work_results': {'wo-chain': {'status': 'completed', 'delivery_id': 'del-chain-1'}},
                })
                self.assertFalse(should_yield_auto_verify_to_0day_closure(store, task_id, now=101.0))

                # Lead creates PENDING poc_author -> P1 triggers
                wo_poc_pending = WorkOrder(
                    'wo-474', task_id, 'build minimal poc', ('poc',), 'poc_author',
                    status=statuses.PENDING, research_stage='dag:1',
                    effective_tags=('runtime_dependent',),
                )
                store.create_work_order(wo_poc_pending)
                self.assertTrue(should_yield_auto_verify_to_0day_closure(store, task_id, now=102.0))

                # target_lanes yields :auto_verify to PENDING poc_author even when dispatch_guard returns False!
                wo_auto = WorkOrder(
                    'wo-472', task_id, 'probe', ('probe',), 'dynamic_prober',
                    status=statuses.PENDING, research_stage='dag:1:auto_verify',
                    effective_tags=('runtime_dependent',),
                )
                store.create_work_order(wo_auto)
                cand_target = resolve_target_instance_id(store, task_id, wo_auto)
                with patch('plumb.workflow.conductor.impact.dispatch_guard', return_value=False):
                    yield_msg = _closure_priority_yield_reason(
                        store, task_id, wo_auto, 'MUTATING_PROBE', cand_target, 'target', now=102.0,
                    )
                self.assertIsNotNone(yield_msg)
                self.assertIn('wo-474', yield_msg)

                # P0-2: Zero 1.0s busy-wait deadlock when inflight=0 and only :auto_verify has dispatch_guard=True
                from plumb.kernel.session_admission import admission_problem
                from plumb.workflow.conductor.goal import _reformed_ready
                from plumb.workflow.conductor.loop import ConductorLoop

                stub_conductor = SimpleNamespace(
                    _kernel=SimpleNamespace(_clock=SimpleNamespace(now=lambda: 102.0), scheduling=SimpleNamespace(max_parallel_experts=4), _evidence=evidence),
                    _is_kernel_auto_work=ConductorLoop._is_kernel_auto_work,
                )
                with patch('plumb.workflow.conductor.goal.dispatch_guard', side_effect=lambda _s, w, **_kw: w.work_order_id == 'wo-472'), \
                     patch('plumb.workflow.conductor.impact.dispatch_guard', side_effect=lambda _s, w, **_kw: w.work_order_id == 'wo-472'):
                    self.assertFalse(_reformed_ready(stub_conductor, store, task_id))
                with patch('plumb.kernel.session_admission.capacity_reason', return_value=yield_msg), \
                     patch('plumb.kernel.session_admission.research_wait_refusal', return_value=None):
                    adm = admission_problem(stub_conductor._kernel, store, task_id, work=wo_auto)
                self.assertIsNotNone(adm)
                self.assertFalse(adm.automatic_wait)

                # Escape hatch: once poc_author enters BLOCKED or WAITING, P1 clears immediately!
                stored_poc = store.load_work_order('wo-474')
                store.save_work_order(SimpleNamespace(
                    record=WorkOrder(**{**stored_poc.record.as_dict(), 'status': statuses.BLOCKED}),
                    revision=stored_poc.revision,
                ))
                self.assertFalse(should_yield_auto_verify_to_0day_closure(store, task_id, now=103.0))

                # Lead explicit replacement strips :auto_verify suffix
                proposal = ProposedWorkOrder(
                    goal='probe', profile_id='dynamic_prober', acceptance=('probe',),
                    priority=1, replacement_of='wo-472', replacement_reason='retry after fix',
                )
                rep = replacement_work(store, WorkOrder('wo-475', task_id, 'probe', ('probe',), 'dynamic_prober'), proposal)
                self.assertFalse(rep.research_stage.endswith(':auto_verify'))
                self.assertEqual(rep.research_stage, 'dag:1')
            finally:
                repo.close()

    def test_04_p0_wall_clock_budget_api_extractor_and_dynamic_prober_partial_usable(self):
        # 1. api_extractor budget aligns with 35m soft / 50m hard KB guidance
        self.assertEqual(EXPERT_ROLE_BUDGET_DEFAULTS['api_extractor']['soft_timeout_s'], 2100.0)
        self.assertEqual(EXPERT_ROLE_BUDGET_DEFAULTS['api_extractor']['timeout_s'], 3000.0)

        # 2. wall_clock_s soft budget notices fire at 75% and 90%
        now = time.monotonic()
        runtime = SimpleNamespace(
            finalizing=False,
            tool_calls_count=10,
            lab_op_calls=5,
            soft_timeout_s=1000.0,
            started_at=now - 760.0,
            _budget_warn_stages={},
        )
        req = SimpleNamespace(role='expert', finalization_only=False, max_tool_calls=200, max_lab_ops=100)
        view75 = _attach_soft_budget_notice(runtime, req, {'ok': True}, counted_tool_call=True, counted_lab_op=True)
        self.assertIn('wall_clock_s', view75.get('_budget_notice', ''))
        runtime.started_at = now - 920.0
        view90 = _attach_soft_budget_notice(runtime, req, {'ok': True}, counted_tool_call=True, counted_lab_op=True)
        self.assertIn('URGENT budget notice', view90.get('_budget_notice', ''))
        self.assertIn('emit_dynamic_result.py', view90.get('_budget_notice', ''))

        # 3. dynamic_prober_partial_usable preserves reproduced positive finding & rolls unlisted back to STATIC_CANDIDATE
        with tempfile.TemporaryDirectory() as tmp:
            repo, store, evidence, ids = _new_store(tmp)
            try:
                task_id = 'task-dp'
                store.create_task(Task(task_id, 'demo-prod', 'find rce', 'scope', 'simulation_only', status=statuses.RUNNING))
                register_dag_research(store=store, evidence=evidence, ids=ids, task_id=task_id, bootstrap=False)
                evidence.put(task_id, 'host-observation-1', b'real non-status marker proof', kind='tool_observation')

                # Seed 3 static candidates in VERIFYING state for this micro-batch
                VulnLedgerReducer.record_static_candidates(
                    store, task_id=task_id, source_expert_id='vuln_code_exec',
                    point_ids=('pt-1', 'pt-2', 'pt-3'), product_id='demo-prod', delivery_id='del-static',
                )
                VulnLedgerReducer.mark_verifying(
                    store, task_id,
                    ('vuln_code_exec:pt-1', 'vuln_code_exec:pt-2', 'vuln_code_exec:pt-3'),
                    work_order_id='wo-dp-1',
                )

                checker_src = 'def check(ctx):\n    return []\n'
                wo = bind_dynamic_verification_contract(
                    WorkOrder(
                        'wo-dp-1', task_id, 'probe batch',
                        ('Deliver truthful dynamic_verification_result.json for the assigned candidate micro-batch.',),
                        'dynamic_prober', status=statuses.RUNNING, attempts=1,
                        expert_exit_gate={
                            'id': 'gate-dynamic_prober',
                            'items': [
                                {'id': 'g1', 'assert': 'cover denominator', 'check_kind': 'schema', 'semantic_review_required': False},
                                {'id': 'g4', 'assert': 'non-status marker', 'check_kind': 'evidence_ref', 'semantic_review_required': False},
                                {'id': 'gz', 'assert': 'run emit script', 'check_kind': 'manual', 'semantic_review_required': False},
                            ],
                        },
                        port_bindings={'unverified_vuln_keys': ['vuln_code_exec:pt-1', 'vuln_code_exec:pt-2', 'vuln_code_exec:pt-3']},
                    ),
                    checker_source=checker_src,
                )
                store.create_work_order(wo)

                pos_payload = json.dumps({
                    'schema': 'dynamic-verifier/v2',
                    'target_ref': 'http://127.0.0.1:9900',
                    'environment_fingerprint': {'instance_id': 'inst-1'},
                    'verified_vulnerabilities': [{
                        'source_expert_id': 'vuln_code_exec',
                        'point_id': 'pt-1',
                        'repro_script_path': '/work/out/repro/pt-1.py',
                        'exploitation_conditions': [],
                        'marker': 'rce-marker-demo-1',
                        'evidence_refs': ['host-observation-1'],
                        'summary': 'Reproduced live code execution with non-status marker.',
                    }],
                    'condition_blocked_vulnerabilities': [{
                        'source_expert_id': 'vuln_code_exec',
                        'point_id': 'pt-2',
                        'blocking_condition': 'optional module not mounted',
                        'required_environment': 'enable module',
                    }],
                    'message': 'reproduced 1 audited vulnerability',
                }).encode('utf-8')
                evidence.put(task_id, 'art-dp-pos', pos_payload, kind='artifact')
                pos_artifacts = ({
                    'relative_path': 'dynamic_verification_result.json',
                    'artifact_ref': 'art-dp-pos',
                    'evidence_refs': ['host-observation-1'],
                },)

                cov = (CoverageItem(
                    criterion_id='Deliver truthful dynamic_verification_result.json for the assigned candidate micro-batch.',
                    verdict=UNMET, reason='slice ended before pt-3', evidence_ref=('host-observation-1',),
                ),)
                gate_rows_g1_gz = (
                    {'gate_id': 'gate-dynamic_prober', 'item_id': 'g1', 'verdict': UNMET,
                     'reason': 'pt-3 untested on slice end', 'evidence_refs': ['host-observation-1'],
                     'artifact_paths': ['dynamic_verification_result.json']},
                    {'gate_id': 'gate-dynamic_prober', 'item_id': 'g4', 'verdict': MET,
                     'reason': 'marker proven', 'evidence_refs': ['host-observation-1'],
                     'artifact_paths': ['dynamic_verification_result.json']},
                    {'gate_id': 'gate-dynamic_prober', 'item_id': 'gz', 'verdict': UNMET,
                     'reason': 'finalizing blocked lab_run', 'evidence_refs': ['host-observation-1'],
                     'artifact_paths': ['dynamic_verification_result.json']},
                )

                # Positive path: status='partial' + >=1 positive + L0 pass + g1/gz only -> ACCEPTED with accepted_with_gaps=True
                deliv_partial = Delivery(
                    work_order_id='wo-dp-1', status='partial', goal_coverage=cov,
                    open_items=('pt-3 untested due to slice budget',),
                    exit_gate_coverage=gate_rows_g1_gz,
                )
                outcome_ok = gate_delivery(
                    deliv_partial, wo.acceptance, evidence, task_id, BudgetLedger(),
                    expected_work_order_id='wo-dp-1', work_order=wo, artifacts=pos_artifacts, store=store,
                )
                self.assertEqual(outcome_ok.disposition, ACCEPTED, outcome_ok.reason)
                self.assertTrue(outcome_ok.accepted_with_gaps)

                # Ledger ingestion MUST mark pt-1 DYNAMIC_EXISTS, pt-2 CONDITION_BLOCKED,
                # and unlisted pt-3 STATIC_CANDIDATE (NEVER NOT_REPRODUCED!).
                store.append_delivery('del-dp-1', {
                    'delivery_id': 'del-dp-1', 'work_order_id': 'wo-dp-1', 'attempt': 1,
                    'disposition': ACCEPTED, 'reason': outcome_ok.reason,
                    'accepted_with_gaps': True,
                    'output': {'status': 'partial', 'open_items': ['pt-3 untested due to slice budget'],
                               'goal_coverage': [{'criterion_id': wo.acceptance[0], 'verdict': 'unmet'}]},
                    'artifacts': list(pos_artifacts),
                })
                VulnLedgerReducer.ingest_delivery(
                    store, evidence, task_id=task_id, expert_id='dynamic_prober',
                    delivery_id='del-dp-1', artifacts=pos_artifacts, product_id='demo-prod',
                )
                entries = {e.point_id: e.state for e in VulnLedgerReducer.list_entries(store, task_id)}
                self.assertEqual(entries['pt-1'], STATE_DYNAMIC_EXISTS)
                self.assertEqual(entries['pt-2'], STATE_CONDITION_BLOCKED)
                self.assertEqual(entries['pt-3'], STATE_STATIC_CANDIDATE)
                self.assertNotEqual(entries['pt-3'], STATE_NOT_REPRODUCED)

                # Fail-closed 1: status='blocked' MUST NEVER be promoted!
                deliv_blocked = Delivery(
                    work_order_id='wo-dp-1', status='blocked', goal_coverage=cov,
                    open_items=('blocked',), exit_gate_coverage=gate_rows_g1_gz,
                )
                out_blocked = gate_delivery(
                    deliv_blocked, wo.acceptance, evidence, task_id, BudgetLedger(),
                    expected_work_order_id='wo-dp-1', work_order=wo, artifacts=pos_artifacts, store=store,
                )
                self.assertEqual(out_blocked.disposition, PARTIAL)

                # Fail-closed 2: g4 unmet MUST NEVER be promoted!
                deliv_bad_g4 = Delivery(
                    work_order_id='wo-dp-1', status='partial', goal_coverage=cov,
                    open_items=('pt-3 untested',),
                    exit_gate_coverage=(
                        {'gate_id': 'gate-dynamic_prober', 'item_id': 'g1', 'verdict': MET,
                         'reason': 'ok', 'evidence_refs': ['host-observation-1'],
                         'artifact_paths': ['dynamic_verification_result.json']},
                        {'gate_id': 'gate-dynamic_prober', 'item_id': 'g4', 'verdict': UNMET,
                         'reason': 'no marker', 'evidence_refs': ['host-observation-1'],
                         'artifact_paths': ['dynamic_verification_result.json']},
                        {'gate_id': 'gate-dynamic_prober', 'item_id': 'gz', 'verdict': MET,
                         'reason': 'ok', 'evidence_refs': ['host-observation-1'],
                         'artifact_paths': ['dynamic_verification_result.json']},
                    ),
                )
                out_g4 = gate_delivery(
                    deliv_bad_g4, wo.acceptance, evidence, task_id, BudgetLedger(),
                    expected_work_order_id='wo-dp-1', work_order=wo, artifacts=pos_artifacts, store=store,
                )
                self.assertEqual(out_g4.disposition, PARTIAL)

                # Fail-closed 4 (P2-1): g1 unmet with empty reason MUST NEVER be promoted!
                deliv_dishonest_g1 = Delivery(
                    work_order_id='wo-dp-1', status='partial', goal_coverage=cov,
                    open_items=('pt-3 untested',),
                    exit_gate_coverage=(
                        {'gate_id': 'gate-dynamic_prober', 'item_id': 'g1', 'verdict': UNMET,
                         'reason': '   ', 'evidence_refs': [], 'artifact_paths': []},
                        {'gate_id': 'gate-dynamic_prober', 'item_id': 'g4', 'verdict': MET,
                         'reason': 'ok', 'evidence_refs': ['host-observation-1'],
                         'artifact_paths': ['dynamic_verification_result.json']},
                        {'gate_id': 'gate-dynamic_prober', 'item_id': 'gz', 'verdict': MET,
                         'reason': 'ok', 'evidence_refs': ['host-observation-1'],
                         'artifact_paths': ['dynamic_verification_result.json']},
                    ),
                )
                out_dishonest = gate_delivery(
                    deliv_dishonest_g1, wo.acceptance, evidence, task_id, BudgetLedger(),
                    expected_work_order_id='wo-dp-1', work_order=wo, artifacts=pos_artifacts, store=store,
                )
                self.assertEqual(out_dishonest.disposition, PARTIAL)

                # Fail-closed 3: zero positive findings MUST NEVER be promoted via accepted_with_gaps!
                zero_payload = json.dumps({
                    'schema': 'dynamic-verifier/v2',
                    'target_ref': 'http://127.0.0.1:9900',
                    'environment_fingerprint': {'instance_id': 'inst-1'},
                    'verified_vulnerabilities': [],
                    'message': 'no dynamically reproduced audited vulnerability',
                }).encode('utf-8')
                evidence.put(task_id, 'art-dp-zero', zero_payload, kind='artifact')
                out_zero = gate_delivery(
                    deliv_partial, wo.acceptance, evidence, task_id, BudgetLedger(),
                    expected_work_order_id='wo-dp-1', work_order=wo,
                    artifacts=({
                        'relative_path': 'dynamic_verification_result.json',
                        'artifact_ref': 'art-dp-zero',
                        'evidence_refs': ['host-observation-1'],
                    },),
                    store=store,
                )
                self.assertEqual(out_zero.disposition, PARTIAL)
            finally:
                repo.close()

    def test_05_p0_orphan_deploy_supersession_and_goal_acceptance_unlock(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, store, evidence, ids = _new_store(tmp)
            try:
                task_id = 'task-tail'
                store.create_task(Task(task_id, 'demo-prod', 'find unauth rce', 'scope', 'simulation_only',
                                       goal_criteria=('find unauth rce',), status=statuses.RUNNING))
                register_dag_research(store=store, evidence=evidence, ids=ids, task_id=task_id, bootstrap=False)
                _save_env(store, task_id, status='ready', material_ready=True, needs_reverify=False, generation=2)

                # Old orphan PENDING deployment_engineer (wo-1, targets=('lab-node',))
                # + newer COMPLETED accepted deployment_engineer (wo-2, targets=() asymmetric P1-2)
                wo_old = WorkOrder('wo-1', task_id, 'deploy target', ('service ready',), 'deployment_engineer',
                                   targets=('lab-node',), status=statuses.PENDING, attempts=1)
                wo_new = WorkOrder('wo-2', task_id, 'restore ssh & deploy', ('service ready',), 'deployment_engineer',
                                   targets=(), status=statuses.COMPLETED, attempts=1)
                store.create_work_order(wo_old)
                store.create_work_order(wo_new)
                store.append_delivery('del-1', {'delivery_id': 'del-1', 'work_order_id': 'wo-1', 'attempt': 1,
                                                'disposition': PARTIAL, 'output': {'goal_coverage': []}})
                store.append_delivery('del-2', {'delivery_id': 'del-2', 'work_order_id': 'wo-2', 'attempt': 1,
                                                'disposition': ACCEPTED,
                                                'output': {'goal_coverage': [{'criterion_id': 'service ready', 'verdict': 'met'}]}})

                rec = reconcile_settled_env_work(store, ids, task_id)
                self.assertEqual(rec, {'wo-1': 'wo-2'})
                self.assertEqual(store.load_work_order('wo-1').record.status, statuses.CANCELLED)
                self.assertEqual(replacements(store, task_id)['wo-1'], 'wo-2')
                self.assertEqual(open_criteria(store, task_id), [])

                # Monotonicity: even if environment later invalidates, historical supersession event persists
                invalidate_environment(store, ids, task_id, 'later cleanup unconfirmed', blocked=True)
                self.assertEqual(replacements(store, task_id)['wo-1'], 'wo-2')
                obs = build_task_observability(store, task_id, evidence=evidence)
                self.assertNotIn('wo-1', obs['progress_axes']['work']['abnormal_cancelled_work_orders'])

                # Goal acceptance chicken-and-egg unlock:
                # 1 completed research WO + 1 WAITING(dependency, attempts=0) dynamic_prober + Lead stop_recommendation=True
                wo_res = WorkOrder('wo-3', task_id, 'chain rce', ('chain',), 'chain_analyst',
                                   status=statuses.COMPLETED, attempts=1)
                wo_wait_dep = WorkOrder('wo-4', task_id, 'probe other', ('probe',), 'dynamic_prober',
                                        status=statuses.WAITING, waiting_for='dependency', attempts=0)
                store.create_work_order(wo_res)
                store.create_work_order(wo_wait_dep)
                store.append_delivery('del-3', {'delivery_id': 'del-3', 'work_order_id': 'wo-3', 'attempt': 1,
                                                'disposition': ACCEPTED,
                                                'output': {'goal_coverage': [{'criterion_id': 'chain', 'verdict': 'met'}]}})
                store.append_event(ids.mint('evt'), {
                    'kind': 'plan', 'task_id': task_id, 'stop_recommendation': True,
                    'environment_generation': store._repo.load('lab_environments', task_id)[0]['generation'],
                })

                # Pre-report _request_ready returns True (unblocks _report_ready -> host:closure_report)!
                self.assertTrue(_request_ready(store, task_id, evidence=evidence))
                # Fail-closed: _completion_ready MUST stay False without a formally reviewed report!
                self.assertFalse(_completion_ready(store, task_id, evidence, protocol='goal-verification/v2'))

                # limited_report.basis_matches accepts atomic closure of WAITING(dependency) exploratory order
                frozen = source_basis(store, task_id)
                close_reason = 'Exploratory dependency wait closed on goal verified.'
                stored_w4 = store.load_work_order('wo-4')
                store.save_work_order(SimpleNamespace(
                    record=WorkOrder(**{**stored_w4.record.as_dict(), 'status': statuses.CANCELLED,
                                        'waiting_for': '', 'wait_reason': close_reason}),
                    revision=stored_w4.revision,
                ))
                store.append_event(ids.mint('evt'), {
                    'kind': 'exploratory_wait_closed_on_goal_verified',
                    'task_id': task_id,
                    'work_order_id': 'wo-4',
                    'reason': close_reason,
                })
                self.assertTrue(basis_matches(store, task_id, frozen, version=2, purpose=PURPOSE_CLOSURE_REPORT))

                # Convergence fail-closed: no-goal task with unreplaced BLOCKED research order MUST NOT converge!
                task_ng = 'task-nogoal'
                store.create_task(Task(task_ng, 'demo-prod', 'explore', 'scope', 'simulation_only', status=statuses.RUNNING))
                store.create_work_order(WorkOrder('wo-ng-1', task_ng, 'audit', ('c1',), 'vuln_code_exec',
                                                  status=statuses.BLOCKED, attempts=1))
                store.append_event(ids.mint('evt'), {'kind': 'plan', 'task_id': task_ng, 'stop_recommendation': True})
                self.assertFalse(is_converged(store, task_ng))

                # P0-1: Same-plan duplicate deployment_engineer check uses ProposalVerdict (no AttributeError)
                # and allows independent_reason when targets are empty on one side.
                from plumb.contracts.plan import Plan
                from plumb.workflow.conductor.loop import ConductorLoop

                task_dup = 'task-dup-dep'
                store.create_task(Task(task_dup, 'demo-prod', 'deploy', 'scope', 'simulation_only', status=statuses.RUNNING))
                store.save_budget(task_dup, BudgetLedger().as_dict(), 0)
                store.create_work_order(WorkOrder(
                    'wo-d1', task_dup, 'restore ssh', ('ready',), 'deployment_engineer',
                    targets=(), status=statuses.WAITING, waiting_for='external_input', attempts=1,
                ))
                stub_loop = object.__new__(ConductorLoop)
                stub_loop._store = store
                stub_loop._ids = ids
                stub_loop._experts = {'deployment_engineer': SimpleNamespace(expert_id='deployment_engineer')}
                stub_loop._kernel = SimpleNamespace(_evidence=evidence)
                plan_dup = Plan(
                    next_work_orders=(
                        ProposedWorkOrder(
                            goal='restore ssh again', profile_id='deployment_engineer',
                            acceptance=('ready again',), priority=0, targets=(),
                        ),
                        ProposedWorkOrder(
                            goal='deploy helper node', profile_id='deployment_engineer',
                            acceptance=('helper ready',), priority=1, targets=('helper-node',),
                            independent_reason='separate auxiliary container for callback listener',
                        ),
                    ),
                    stop_recommendation=False,
                    progress_narrative='resume deploy',
                    input_resolutions=({'work_order_id': 'wo-d1', 'request_id': 'req-1', 'input_ids': ['msg-1'], 'reason': 'ssh restored'},),
                )
                with patch('plumb.workflow.conductor.loop.gate_reuse', side_effect=lambda _s, _t, v, **_kw: v), \
                     patch('plumb.workflow.conductor.loop.gate.gate_dependencies', side_effect=lambda _s, _t, v, **_kw: v), \
                     patch('plumb.workflow.conductor.loop.gate_environment', side_effect=lambda _s, _t, v: v), \
                     patch('plumb.workflow.conductor.loop.goal_mode.distinct_proposals', side_effect=lambda _s, _t, v, **_kw: v), \
                     patch('plumb.workflow.conductor.loop.gate.gate_plan', return_value=[
                         SimpleNamespace(proposal=plan_dup.next_work_orders[0], disposition='accepted', reason='ok'),
                         SimpleNamespace(proposal=plan_dup.next_work_orders[1], disposition='accepted', reason='ok'),
                     ]):
                    verdicts = stub_loop._proposal_verdicts(store, store.load_task(task_dup).record, plan_dup, {}, ())
                self.assertEqual(verdicts[0].disposition, 'rejected')
                self.assertIn('wo-d1', verdicts[0].reason)
                self.assertEqual(verdicts[1].disposition, 'accepted')
            finally:
                repo.close()

    def test_06_p1_pausing_snapshot_stage_deliveries_report_json_and_tui_funnel(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, store, evidence, ids = _new_store(tmp)
            try:
                task_id = 'task-tui'
                store.create_task(Task(task_id, 'demo-prod', 'find unauth rce', 'scope', 'simulation_only',
                                       goal_criteria=('find unauth rce',), status=statuses.PAUSING))
                register_dag_research(store=store, evidence=evidence, ids=ids, task_id=task_id, bootstrap=False)

                # Seed active accepted chain_analyst delivery
                wo_chain = WorkOrder('wo-10', task_id, 'build chain', ('chain',), 'chain_analyst',
                                     status=statuses.COMPLETED, attempts=1)
                store.create_work_order(wo_chain)
                chain_csv = b'chain_id,auth_mode,chain_status,final_effect\nchain-demo-rce,unauth_rce,complete,code_exec\n'
                evidence.put(task_id, 'art-chain-csv', chain_csv, kind='artifact')
                evidence.put(task_id, 'art-chain-py', b'print("demo")\n', kind='artifact')
                chain_dir = store.sessions_root / 'demo-prod' / task_id / 'sess-10' / 'out-sess-10' / 'chains' / 'chain-demo-rce'
                chain_dir.mkdir(parents=True, exist_ok=True)
                (chain_dir / 'exploit.py').write_text('print("demo")\n', encoding='utf-8')
                store.append_delivery('del-10', {
                    'delivery_id': 'del-10', 'session_id': 'sess-10', 'work_order_id': 'wo-10', 'attempt': 1,
                    'disposition': ACCEPTED, 'reason': 'ok', 'output': {'goal_coverage': []},
                    'artifacts': [
                        {'relative_path': 'chain_index.csv', 'artifact_ref': 'art-chain-csv'},
                        {'relative_path': 'chains/chain-demo-rce/exploit.py', 'artifact_ref': 'art-chain-py'},
                    ],
                })
                publish_packet(
                    store, task_id=task_id, port_type=PortType.ATTACK_CHAIN_SET,
                    producer_expert_id='chain_analyst', work_order_id='wo-10',
                    delivery_id='del-10', summary_meta={'chain_count': 1}, status=PACKET_ACCEPTED,
                )

                # 1. port_gate validates report.json accepted_attack_chains (accepts valid, rejects fabricated/solidified)
                valid_rep = json.dumps({
                    'findings': [],
                    'accepted_attack_chains': [{'chain_id': 'chain-demo-rce', 'poc_solidified': False}],
                }).encode('utf-8')
                self.assertEqual(
                    _validate_product_report_bundle(
                        'report_bundle', {'report.json': valid_rep},
                        store=store, evidence=evidence, task_id=task_id,
                        work=SimpleNamespace(research_stage=LIMITED_REPORT_STAGE),
                    ),
                    [],
                )
                fake_rep = json.dumps({
                    'findings': [],
                    'accepted_attack_chains': [{'chain_id': 'nonexistent-chain', 'poc_solidified': False}],
                }).encode('utf-8')
                errs_fake = _validate_product_report_bundle(
                    'report_bundle', {'report.json': fake_rep},
                    store=store, evidence=evidence, task_id=task_id,
                    work=SimpleNamespace(research_stage=LIMITED_REPORT_STAGE),
                )
                self.assertTrue(any('nonexistent-chain' in e for e in errs_fake))

                bad_solidified = json.dumps({
                    'findings': [],
                    'accepted_attack_chains': [{'chain_id': 'chain-demo-rce', 'poc_solidified': True}],
                }).encode('utf-8')
                errs_solid = _validate_product_report_bundle(
                    'report_bundle', {'report.json': bad_solidified},
                    store=store, evidence=evidence, task_id=task_id,
                    work=SimpleNamespace(research_stage=LIMITED_REPORT_STAGE),
                )
                self.assertTrue(any('poc_solidified' in e for e in errs_solid))

                # 2. stage_deliveries includes chain_analyst under distinct scope & non-certified label
                srows = stage_deliveries(store, task_id)
                self.assertEqual(len(srows), 1)
                self.assertEqual(srows[0]['publication_scope'], 'accepted_stage_chain_unverified_poc')
                self.assertIn('攻击链验证材料', srows[0]['title'])
                stxt = stage_delivery_text(srows)
                self.assertIn('已跑通攻击链材料', stxt)
                self.assertNotIn('已有阶段成果', stxt)

                # 3. pausing status generates constrained_report snapshot with acceptance_effect='none'
                mat = materialize_constrained_report(
                    store, ids, task_id,
                    {'status': statuses.PAUSING, 'open_criteria': [], 'coverage': [], 'goal': {'verified': False}},
                )
                self.assertIsNotNone(mat)
                self.assertTrue(Path(mat['report_path']).exists())
                csum = _constrained_summary(store, task_id, store.load_task(task_id).record, {'current_blockers': []})
                self.assertIsNotNone(csum)
                self.assertEqual(csum['acceptance_effect'], 'none')

                # 4. TUI ViewModel & HUD on task-25-shaped pausing state (0 active sessions, 5 waiting/blocked)
                state = {
                    'task_id': task_id,
                    'status': 'pausing',
                    'cleanup_pending': {
                        'blocked': True, 'dependency_only': False, 'reason': 'lab-99 清理未确认',
                        'operations': [{'operation_id': 'lab-99'}],
                    },
                    'environment': {'service_ready': False, 'needs_reverify': True, 'status': 'blocked'},
                    'progress_axes': {
                        'activity': {'active_sessions': 0, 'lead_sessions': 10, 'research_sessions': 20},
                        'work': {'spine_stage': 'chained', 'executed_research_work_orders': 12},
                        'goal': {
                            'verified': False,
                            'static_candidates': 18,
                            'pending_candidates': 8,
                            'excluded_candidates': 5,
                            'condition_blocked_candidates': 3,
                            'dynamic_confirmed': 2,
                            'attack_chains': 1,
                            'verified_pocs': 0,
                            'zero_days_exported': 0,
                        },
                    },
                    'settlement': {
                        'original_goal': {'verified': False},
                        'formal_report': {'status': 'absent'},
                        'blocked_snapshot': {'status': 'stale', 'delivery_id': 'del-old', 'current': False},
                        'cleanup': {'status': 'unconfirmed', 'untracked_remote_applications': 'unknown'},
                    },
                    'stage_deliveries': srows,
                }
                agents = [
                    {'agent_id': f'ag-{i}', 'expert_id': 'dynamic_prober', 'label': f'动态验证·{i}',
                     'role': 'expert', 'status': 'cleanup_pending', 'current_work_id': f'wo-{460+i}',
                     'work_orders': [{'work_order_id': f'wo-{460+i}', 'status': 'waiting', 'attempts': 0}]}
                    for i in range(4)
                ] + [{
                    'agent_id': 'ag-poc', 'expert_id': 'poc_author', 'label': 'PoC 固化',
                    'role': 'expert', 'status': 'cleanup_pending', 'current_work_id': 'wo-474',
                    'work_orders': [{'work_order_id': 'wo-474', 'status': 'waiting', 'attempts': 0}],
                }]
                controller = SimpleNamespace(
                    task_id=task_id, state=state, agents=agents, working=False, exiting=False,
                    transcript=Transcript(), conversation={'messages': []}, state_since=10.0,
                    dialogue=SimpleNamespace(reply_state_text=''), queued_messages=lambda: [],
                )
                vm = build_research_view_model(controller, scheduler=SwarmSlotScheduler(), now=20.0)
                self.assertEqual(vm.active_count, 0)
                self.assertIn('/continue', vm.mode_label)
                # Closure expert poc_author MUST be prioritized into the 4 visible slots!
                self.assertIn('ag-poc', [s.agent_id for s in vm.slots])
                pill_map = {p.key: p for p in vm.settlement_pills}
                self.assertEqual(pill_map['report'].label, '正式报告未生成')
                self.assertEqual(pill_map['cleanup'].label, '远端清理未确认')

                compact = render_hud_compact_line(vm, width=80)
                compact_plain = ''.join(t for _s, t in compact)
                self.assertLessEqual(cell_width(compact_plain), 80)
                self.assertIn('原语2', compact_plain)
                self.assertIn('链1', compact_plain)
                self.assertIn('0day0', compact_plain)
                self.assertIn('挂起5(0活跃)', compact_plain)

                expanded = render_hud_expanded_lines(vm, width=120)
                expanded_plain = fragments_plain_text(expanded)
                self.assertEqual(len(expanded), 6)
                self.assertIn('研究已挂起', expanded_plain)
                self.assertIn('利用链已跑通', expanded_plain)
                self.assertIn('正式报告未生成', expanded_plain)
                self.assertIn('远端清理未确认', expanded_plain)

                # 5. conversation_reply anti-truncation & /continue guidance + export_record filename preservation
                rep = {
                    'status': 'pausing',
                    'stop_reason': 'cleanup unconfirmed',
                    'stage_deliveries': srows,
                    'cleanup_pending': {
                        'reason': '操作 lab-99 的清理尚未确认。',
                        'recovery': '核对清理。', 'operations': [], 'session_ids': [], 'ownership_note': '',
                    },
                    'goal': {'verified': False},
                    'research_summary': {
                        'results': [
                            {'work_order_id': f'wo-pre-{i}', 'expert_id': 'extractor',
                             'findings': [f'extracted file batch {i}'], 'evidence_ids': ['ev-1']}
                            for i in range(6)
                        ] + [{
                            'work_order_id': 'wo-10', 'expert_id': 'chain_analyst',
                            'findings': ['Verified unauth RCE chain demo-rce'], 'evidence_ids': ['ev-rce'],
                        }],
                        'unresolved': [f'gap-{i}' for i in range(12)],
                        'outstanding': [
                            {'work_order_id': f'wo-rep-{i}', 'expert_id': 'dynamic_prober', 'stage': 'research',
                             'status': 'blocked', 'phase': 'replaced', 'superseded_by': 'wo-10', 'wait_reason': 'replaced'}
                            for i in range(6)
                        ] + [{
                            'work_order_id': 'wo-474', 'expert_id': 'poc_author', 'stage': 'research',
                            'status': 'waiting', 'phase': 'pausing', 'wait_reason': 'waiting for cleanup',
                        }],
                        'constrained_report': csum,
                    },
                    'progress_axes': state['progress_axes'],
                    'settlement': state['settlement'],
                }
                reply_txt = conversation_reply(rep)
                self.assertIn('Verified unauth RCE chain demo-rce', reply_txt)
                self.assertIn('wo-474', reply_txt)
                self.assertIn('/continue', reply_txt)
                self.assertIn('攻击链 1', reply_txt)
                self.assertIn('已折叠', reply_txt)

                s_lines = summary_lines(controller)
                self.assertTrue(any('已跑通攻击链材料' in l for l in s_lines))

                exported = export_record('print("ok")\n', tmp, suggested_name='del-10-exploit.py')
                self.assertTrue(exported.name.startswith('del-10-exploit-'))
                self.assertTrue(exported.name.endswith('.py'))
            finally:
                repo.close()


if __name__ == '__main__':
    unittest.main()
