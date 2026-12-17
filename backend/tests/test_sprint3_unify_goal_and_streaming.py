"""Sprint 3 Track 3B regression suite:
1. Goal terminal acceptance gate (no premature wo-2 on deployment_engineer, delivery/v3 artifact_refs,
   DAG terminal bundle / Lead stop gating, classic simple goal backward compatibility, dialogue start).
2. Returning ``review_attack_validator`` to ``task_dispatchable_roster`` in goal_mode.
3. ``:auto_verify`` / ``:auto_extract`` zero-Lead-latency admission in ``dispatch_guard`` and
   ``research_admission``, plus static work exemption from environment generation / unrelated peer churn.
4. ``VERIFYING`` automatic rollback on ``PARTIAL`` / ``BLOCKED`` / ``CANCELLED`` / ``ExecutorError`` and
   orphan recovery + non-blocking streaming ``maybe_auto_dispatch_dynamic_prober`` (wo-11 + wo-17).
5. Bounded wall-clock timeout for Lead sessions in ``kernel/session_requests.py``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plumb.contracts.executor import SessionResult, UsageRecord
from plumb.contracts.io_registry import PortType
from plumb.contracts.research_experts import dispatchable_experts, task_dispatchable_roster
from plumb.executor.base import ExecutorError
from plumb.kernel import IdSequencer, KernelLoop, KernelStore, LeaseManager, statuses
from plumb.kernel.clock import ManualClock
from plumb.kernel.gates import ACCEPTED, BLOCKED, PARTIAL, GateOutcome
from plumb.kernel.port_bus import (
    PACKET_ACCEPTED,
    PACKET_PROVISIONAL,
    list_packets,
    publish_packet,
)
from plumb.kernel.port_publication import has_port_bus
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.report_closure import freeze_report_basis
from plumb.kernel.research_admission import research_wait_refusal
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.session_requests import (
    DEFAULT_LEAD_TIMEOUT_S,
    _request_timeout,
)
from plumb.kernel.static_audit_shared import (
    STATIC_AUDIT_LIGHT_REQUEST_TIMEOUT_S,
    STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION,
)
from plumb.kernel.store import Stored
from plumb.kernel.vuln_ledger import (
    STATE_DYNAMIC_EXISTS,
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    VulnLedgerReducer,
)
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.dialogue_action_start import _start as dialogue_action_start_impl
from plumb.workflow.conductor import goal as goal_mode
from plumb.workflow.conductor.impact import dispatch_guard
from plumb.workflow.dag_engine import (
    DAG_EPOCH_COLLECTION,
    maybe_auto_dispatch_dynamic_prober,
    registration,
)


def _new_env(tmp: Path, *, task_id: str = 'task-s3', goal_criteria: tuple[str, ...] = (),
             mode: str = 'authorized_lab') -> tuple[KernelStore, EvidenceStore, IdSequencer, Task]:
    store = KernelStore(Repository(tmp / 'plumb.sqlite3'))
    evidence = EvidenceStore(tmp / 'evidence')
    ids = IdSequencer()
    ids.seed('wo', 100)
    ids.seed('evt', 100)
    ids.seed('dec', 100)
    ids.seed('del', 100)
    ids.seed('plan', 100)
    task = Task(
        task_id=task_id,
        product_id='demo_app',
        goal='Find and verify unauth_rce in demo product',
        scope='authorized',
        mode=mode,
        status=statuses.RUNNING,
        read_roots=(str(tmp),),
        goal_criteria=goal_criteria,
    )
    store.create_task(task)
    store.save_budget(task_id, {'rounds': 0, 'tokens': 0, 'wall_clock_s': 0.0, 'cost_usd': 0.0}, 0)
    return store, evidence, ids, task


def _put_blob(evidence: EvidenceStore, task_id: str, ref: str, text: str) -> dict:
    raw = text.encode('utf-8')
    evidence.put(task_id, ref, raw, kind='artifact')
    return {'relative_path': ref, 'artifact_ref': ref, 'bytes': len(raw)}


def _publish_reviewed_report(store: KernelStore, ids: IdSequencer, task_id: str) -> None:
    wo = WorkOrder(
        'wo-report', task_id, 'Write formal report', ('report complete',), 'report_writer',
        status=statuses.COMPLETED, attempts=1, research_stage='dag:1:report',
    )
    store.create_work_order(wo)
    sess = Session('s-report', 'wo-report', task_id, 'expert', statuses.COMPLETED)
    store.create_session(sess)
    freeze_report_basis(store, ids, wo, sess)
    delivery_id = 'del-990'
    review_delivery_id = 'del-991'
    store.append_delivery(delivery_id, {
        'delivery_id': delivery_id, 'work_order_id': 'wo-report', 'session_id': 's-report', 'attempt': 1,
        'disposition': ACCEPTED, 'reason': 'ok',
        'output': {'artifact_refs': ['art-report-md'], 'goal_coverage': []},
        'artifacts': [{'relative_path': 'analysis_report.md', 'artifact_ref': 'art-report-md'}],
    })
    publish_packet(
        store, task_id=task_id, port_type=PortType.PRODUCT_REPORT_BUNDLE,
        producer_expert_id='report_writer', work_order_id='wo-report',
        delivery_id=delivery_id, session_id='s-report',
        artifacts=[{'relative_path': 'analysis_report.md', 'artifact_ref': 'art-report-md'}],
        status=PACKET_ACCEPTED,
    )
    review_wo = WorkOrder(
        'wo-report-rev', task_id, 'Review formal report', ('review complete',), 'report_compliance',
        status=statuses.COMPLETED, attempts=1, exit_review_for='wo-report',
        exit_review_delivery=delivery_id, exit_review_attempt=1,
    )
    store.create_work_order(review_wo)
    store.append_delivery(review_delivery_id, {
        'delivery_id': review_delivery_id, 'work_order_id': 'wo-report-rev', 'session_id': 's-report-rev',
        'attempt': 1, 'disposition': ACCEPTED, 'reason': 'Independent exit review passed.',
        'output': {'goal_coverage': []}, 'artifacts': [],
    })
    store.append_event(ids.mint('evt'), {
        'kind': 'expert_exit_review_settled', 'task_id': task_id,
        'work_order_id': 'wo-report', 'source_delivery_id': delivery_id, 'attempt': 1,
        'review_work_order_id': 'wo-report-rev', 'review_delivery_id': review_delivery_id,
        'accepted': True, 'disposition': ACCEPTED, 'reason': 'Independent exit review passed.',
    })


class Sprint3GoalAndRosterTests(unittest.TestCase):
    def test_deployment_completion_before_lead_plan_never_triggers_wo2_or_leaks_raw_inputs(self):
        report = {'experts': [{'expert_id': 'deployment_engineer'}, {'expert_id': goal_mode.REVIEWER}]}
        for adaptive in (True, False):
            with self.subTest(adaptive=adaptive), tempfile.TemporaryDirectory() as td:
                store, _ev, ids, _task = _new_env(
                    Path(td),
                    task_id='task-deploy-only',
                    goal_criteria=('produce verified unauth_rce',),
                )
                if adaptive:
                    store._repo.save('lab_environments', 'task-deploy-only', {
                        'task_id': 'task-deploy-only',
                        'status': 'ready',
                        'generation': 1,
                        'material_ready': True,
                        'deployment_policy': {'mode': 'lead_managed'},
                    }, 0)
                else:
                    store._repo.save('lab_environments', 'task-deploy-only', {
                        'task_id': 'task-deploy-only',
                        'status': 'ready',
                        'generation': 1,
                        'material_ready': True,
                        'compatibility': {'status': 'compatible'},
                        'plan': {'steps': ['start']},
                    }, 0)

                store.append_event(ids.mint('evt'), {
                    'task_id': 'task-deploy-only',
                    'kind': 'host_tool',
                    'tool': 'plumb_lab_run',
                    'evidence_id': 'obs-ssh-deploy-1',
                })
                wo1 = WorkOrder(
                    work_order_id='wo-1',
                    task_id='task-deploy-only',
                    goal='Deploy product on ECS',
                    acceptance=('Service ready',),
                    expert_id='deployment_engineer',
                    status=statuses.COMPLETED,
                    research_stage='lab:environment:deployment',
                )
                store.create_work_order(wo1)
                store.append_delivery('del-1', {
                    'delivery_id': 'del-1',
                    'work_order_id': 'wo-1',
                    'session_id': 'sess-1',
                    'attempt': 1,
                    'disposition': ACCEPTED,
                    'reason': 'Deployment verified',
                    'output': {
                        'status': 'complete',
                        'evidence_produced': [{'evidence_id': 'ev-deploy-log'}],
                        'artifact_refs': ['art-deploy-result'],
                        'goal_coverage': [{
                            'criterion_id': 'Service ready',
                            'verdict': 'met',
                            'evidence_ref': ['obs-ssh-deploy-1', 'ev-deploy-log', 'art-deploy-result'],
                        }],
                    },
                    'artifacts': [{'relative_path': 'deployment_result.json', 'artifact_ref': 'art-deploy-result'}],
                })

                # Deployment SSH logs and deployment_result.json MUST NEVER appear in raw_inputs.
                self.assertEqual(goal_mode.raw_inputs(store, 'task-deploy-only'), ())
                # Without a Lead plan (and with only environment work), request_verification MUST NOT fire!
                self.assertFalse(goal_mode.request_verification(store, ids, 'task-deploy-only', report))
                self.assertEqual(len(store.list_work_orders('task-deploy-only')), 1)

    def test_dag_goal_waits_for_stop_or_terminal_bundle_and_includes_v3_artifacts(self):
        report = {
            'experts': [
                {'expert_id': 'deployment_engineer'},
                {'expert_id': 'extractor'},
                {'expert_id': 'poc_author'},
                {'expert_id': goal_mode.REVIEWER},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            store, _ev, ids, _task = _new_env(
                Path(td),
                task_id='task-dag-goal',
                goal_criteria=('produce verified unauth_rce',),
            )
            # Wave 0/1: deployment_engineer + extractor completed, Lead planned extractor (stop=False).
            store.create_work_order(WorkOrder(
                'wo-1', 'task-dag-goal', 'deploy', ('ready',), 'deployment_engineer',
                status=statuses.COMPLETED, research_stage='dag:1:bootstrap',
            ))
            store.append_delivery('del-1', {
                'delivery_id': 'del-1', 'work_order_id': 'wo-1', 'session_id': 's-1', 'attempt': 1,
                'disposition': ACCEPTED, 'reason': 'ok',
                'output': {'artifact_refs': ['art-deploy-only'], 'goal_coverage': []},
                'artifacts': [{'relative_path': 'deployment_result.json', 'artifact_ref': 'art-deploy-only'}],
            })
            store.append_event(ids.mint('plan'), {
                'kind': 'plan', 'task_id': 'task-dag-goal', 'lead_session_id': 'lead-1',
                'stop_recommendation': False, 'review_only': False, 'rejected': 0,
            })
            store.create_work_order(WorkOrder(
                'wo-2', 'task-dag-goal', 'extract', ('manifest',), 'extractor',
                status=statuses.COMPLETED, research_stage='dag:1:auto_extract',
            ))
            store.append_delivery('del-2', {
                'delivery_id': 'del-2', 'work_order_id': 'wo-2', 'session_id': 's-2', 'attempt': 1,
                'disposition': ACCEPTED, 'reason': 'ok',
                'output': {
                    'artifact_refs': ['art-manifest'],
                    'goal_coverage': [{'criterion_id': 'manifest', 'verdict': 'met', 'evidence_ref': ['art-manifest']}],
                },
                'artifacts': [{'relative_path': 'manifest.json', 'artifact_ref': 'art-manifest'}],
            })

            # raw_inputs sees extractor's v3 artifact_ref, NOT deployment_engineer's artifact.
            self.assertEqual(goal_mode.raw_inputs(store, 'task-dag-goal'), ('art-manifest',))
            # Intermediate DAG stage (no stop_recommendation and no terminal bundle) MUST NOT trigger acceptance!
            self.assertFalse(goal_mode.request_verification(store, ids, 'task-dag-goal', report))

            # Now poc_author completes and publishes VerifiedExploitSet onto PortBus!
            store.create_work_order(WorkOrder(
                'wo-3', 'task-dag-goal', 'author poc', ('poc ready',), 'poc_author',
                status=statuses.COMPLETED, research_stage='dag:1:exploit',
            ))
            store.append_delivery('del-3', {
                'delivery_id': 'del-3', 'work_order_id': 'wo-3', 'session_id': 's-3', 'attempt': 1,
                'disposition': ACCEPTED, 'reason': 'ok',
                'output': {
                    'artifact_refs': ['art-poc-py'],
                    'goal_coverage': [{'criterion_id': 'poc ready', 'verdict': 'met', 'evidence_ref': ['art-poc-py']}],
                },
                'artifacts': [{'relative_path': 'poc.py', 'artifact_ref': 'art-poc-py'}],
            })
            publish_packet(
                store, task_id='task-dag-goal', port_type=PortType.VERIFIED_EXPLOIT_SET,
                producer_expert_id='poc_author', work_order_id='wo-3',
                artifacts=[{'relative_path': 'poc.py', 'artifact_ref': 'art-poc-py'}],
                status=PACKET_ACCEPTED,
            )
            _publish_reviewed_report(store, ids, 'task-dag-goal')

            self.assertTrue(goal_mode.request_verification(store, ids, 'task-dag-goal', report))
            req_events = [ev for ev in store.list_events('task-dag-goal') if ev.get('kind') == goal_mode.REQUESTED]
            self.assertEqual(len(req_events), 1)
            self.assertIn('art-poc-py', req_events[0]['inputs'])
            self.assertNotIn('art-deploy-only', req_events[0]['inputs'])

    def test_dag_goal_triggers_on_lead_stop_and_pre_plan_gate_lets_lead_chain_new_waves(self):
        report = {
            'experts': [
                {'expert_id': 'extractor'},
                {'expert_id': 'chain_analyst'},
                {'expert_id': goal_mode.REVIEWER},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            store, _ev, ids, _task = _new_env(
                Path(td),
                task_id='task-dag-stop',
                goal_criteria=('produce verified unauth_rce',),
            )
            # Before any plan: _should_check_verification_before_plan is False
            self.assertFalse(goal_mode._should_check_verification_before_plan(store, 'task-dag-stop'))

            # Lead planned extractor (stop=False); then chain_analyst completes with AttackChainSet,
            # NOT yet observed by Lead -> pre-plan check yields to Lead so Lead can chain poc_author!
            store.append_event(ids.mint('plan'), {
                'kind': 'plan', 'task_id': 'task-dag-stop', 'lead_session_id': 'lead-1',
                'stop_recommendation': False, 'review_only': False, 'rejected': 0,
                'work_results': {},
            })
            store.create_work_order(WorkOrder(
                'wo-chain', 'task-dag-stop', 'chain', ('chains',), 'chain_analyst',
                status=statuses.COMPLETED, research_stage='dag:1:chain',
            ))
            store.append_delivery('del-101', {
                'delivery_id': 'del-101', 'work_order_id': 'wo-chain', 'session_id': 's-chain',
                'attempt': 1, 'disposition': ACCEPTED, 'reason': 'ok',
                'output': {'artifact_refs': ['art-chain'], 'goal_coverage': []},
                'artifacts': [{'relative_path': 'chains.json', 'artifact_ref': 'art-chain'}],
            })
            publish_packet(
                store, task_id='task-dag-stop', port_type=PortType.ATTACK_CHAIN_SET,
                producer_expert_id='chain_analyst', work_order_id='wo-chain',
                artifacts=[{'relative_path': 'chains.json', 'artifact_ref': 'art-chain'}],
                status=PACKET_ACCEPTED,
            )
            self.assertFalse(goal_mode._should_check_verification_before_plan(store, 'task-dag-stop'))

            # Once Lead observes results and recommends stop_recommendation=True, terminal gate fires!
            _publish_reviewed_report(store, ids, 'task-dag-stop')
            store.append_event(ids.mint('plan'), {
                'kind': 'plan', 'task_id': 'task-dag-stop', 'lead_session_id': 'lead-2',
                'stop_recommendation': True, 'review_only': False, 'rejected': 0,
                'work_results': {'wo-chain': {'status': statuses.COMPLETED, 'delivery_id': 'del-101'}},
            })
            self.assertTrue(goal_mode._should_check_verification_before_plan(store, 'task-dag-stop'))
            self.assertTrue(goal_mode.request_verification(store, ids, 'task-dag-stop', report))

    def test_classic_simple_goal_task_remains_compatible(self):
        report = {'experts': [{'expert_id': 'custom_analyst'}, {'expert_id': goal_mode.REVIEWER}]}
        with tempfile.TemporaryDirectory() as td:
            store, _ev, ids, _task = _new_env(
                Path(td),
                task_id='task-classic-goal',
                goal_criteria=('confirm banner',),
                mode='simulation_only',
            )
            store.append_event(ids.mint('plan'), {
                'kind': 'plan', 'task_id': 'task-classic-goal', 'lead_session_id': 'lead-1',
                'stop_recommendation': False, 'review_only': False, 'rejected': 0,
            })
            store.create_work_order(WorkOrder(
                'wo-1', 'task-classic-goal', 'check banner', ('confirm banner',), 'custom_analyst',
                status=statuses.COMPLETED,
            ))
            store.append_delivery('del-1', {
                'delivery_id': 'del-1', 'work_order_id': 'wo-1', 'session_id': 's-1', 'attempt': 1,
                'disposition': ACCEPTED, 'reason': 'ok',
                'output': {
                    'evidence_produced': [{'evidence_id': 'ev-banner-1'}],
                    'goal_coverage': [{
                        'criterion_id': 'confirm banner', 'verdict': 'met', 'evidence_ref': ['ev-banner-1'],
                    }],
                },
                'artifacts': [],
            })

            self.assertEqual(goal_mode.raw_inputs(store, 'task-classic-goal'), ('ev-banner-1',))
            self.assertTrue(goal_mode.request_verification(store, ids, 'task-classic-goal', report))

    def test_task_dispatchable_roster_retains_review_attack_validator_in_goal_mode(self):
        report = {
            'experts': [
                {'expert_id': 'conductor'},
                {'expert_id': 'extractor'},
                {'expert_id': 'poc_author'},
                {'expert_id': goal_mode.REVIEWER},
                {'expert_id': 'report_writer'},
                {'expert_id': 'review_falsifier'},
            ],
        }
        goal_roster = task_dispatchable_roster(
            report,
            goal='Audit demo app and verify unauth_rce',
            goal_criteria=('produce verified unauth_rce',),
            goal_reviewer=goal_mode.REVIEWER,
        )
        self.assertIn(goal_mode.REVIEWER, goal_roster)
        self.assertIn('poc_author', goal_roster)
        self.assertIn('report_writer', goal_roster)
        self.assertNotIn('conductor', goal_roster)

        direct = dispatchable_experts(report, goal_mode=True, goal_reviewer=goal_mode.REVIEWER)
        self.assertIn(goal_mode.REVIEWER, direct)

    def test_dialogue_action_start_initializes_dag_epochs_and_port_bus(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = KernelStore(Repository(tmp / 'plumb.sqlite3'))
            evidence = EvidenceStore(tmp / 'evidence')
            ids = IdSequencer()

            class _FakeService:
                def __init__(self):
                    self._store = store
                    self._evidence = evidence
                    self._ids = ids

                def start_goal(self, *, scope, goal, read_roots=(), acceptance=(), _task_id=None, **_kw):
                    tid = _task_id or ids.mint('task')
                    store.create_task(Task(
                        tid, 'demo', goal, scope, 'simulation_only', status=statuses.RUNNING,
                        read_roots=tuple(read_roots), goal_criteria=tuple(acceptance),
                    ))
                    return {'task_id': tid, 'status': statuses.RUNNING}

                def start(self, *, scope, goal, read_roots=(), _task_id=None, **_kw):
                    tid = _task_id or ids.mint('task')
                    store.create_task(Task(
                        tid, 'demo', goal, scope, 'simulation_only', status=statuses.RUNNING,
                        read_roots=tuple(read_roots),
                    ))
                    return {'task_id': tid, 'status': statuses.RUNNING}

            svc = _FakeService()
            for use_goal, tid in ((True, 'task-dlg-goal'), (False, 'task-dlg-start')):
                claim = {
                    'text': 'Audit target',
                    'created_task_id': tid,
                    'goal_mode': use_goal,
                    'goal_criteria': ['verify rce'] if use_goal else [],
                    'proposal': {'goal': 'Audit target', 'goal_mode': use_goal},
                }
                settings = {'scope': 'authorized', 'read_roots': [str(tmp)]}
                res = dialogue_action_start_impl(svc, claim, settings)
                self.assertEqual(res['task_id'], tid)
                epoch_row = store._repo.load(DAG_EPOCH_COLLECTION, tid)
                self.assertIsNotNone(epoch_row)
                self.assertEqual(epoch_row[0]['epoch'], 1)
                self.assertTrue(has_port_bus(store, tid))
                self.assertIsNone(registration(store, tid))
                pkts = list_packets(store, tid, port_type=PortType.PRODUCT_PACKAGE_SET)
                self.assertEqual(len(pkts), 1)
                self.assertEqual(pkts[0].producer_expert_id, 'host_import')


class Sprint3AutoFastLaneAndImpactTests(unittest.TestCase):
    def test_auto_verify_and_auto_extract_bypass_pending_inputs_but_respect_hard_wait(self):
        with tempfile.TemporaryDirectory() as td:
            store, _ev, ids, task = _new_env(Path(td), task_id='task-fast-lane')
            bind_research_contract(store, task, now=10.0)
            store.append_decision('op-approve', {'by': 'operator', 'task_id': 'task-fast-lane', 'disposition': 'approved'})
            store.append_event(ids.mint('plan'), {
                'kind': 'plan', 'task_id': 'task-fast-lane', 'lead_session_id': 'lead-1',
                'planning_inputs': [], 'operator_note_count': 0, 'review_only': False,
            })

            # wo-17 just completed -> pending_inputs is non-empty!
            wo17 = WorkOrder(
                'wo-17', 'task-fast-lane', 'audit code exec', ('deliver bundle',), 'vuln_code_exec',
                status=statuses.COMPLETED, research_stage='lab:static',
            )
            store.create_work_order(wo17)
            store.append_delivery('del-17', {
                'delivery_id': 'del-17', 'work_order_id': 'wo-17', 'session_id': 's-17',
                'attempt': 1, 'disposition': ACCEPTED, 'reason': 'ok', 'output': {}, 'artifacts': [],
            })
            store._repo.save('lab_environments', 'task-fast-lane', {
                'task_id': 'task-fast-lane', 'status': 'ready', 'generation': 2, 'material_ready': True,
            }, 0)

            wo_auto_verify = WorkOrder(
                'wo-auto-v', 'task-fast-lane', 'auto delta verify', ('verify',), 'dynamic_prober',
                status=statuses.PENDING, research_stage='dag:1:auto_verify',
            )
            wo_auto_extract = WorkOrder(
                'wo-auto-e', 'task-fast-lane', 'auto extract', ('extract',), 'extractor',
                status=statuses.PENDING, research_stage='dag:1:auto_extract',
            )
            wo_static_peer = WorkOrder(
                'wo-static', 'task-fast-lane', 'audit sqli', ('sqli',), 'api_extractor',
                status=statuses.PENDING, research_stage='lab:static',
            )
            wo_static_dep = WorkOrder(
                'wo-static-dep', 'task-fast-lane', 'depends on wo-17', ('followup',), 'api_extractor',
                status=statuses.PENDING, research_stage='lab:static', depends_on=('wo-17',),
            )
            wo_runtime_manual = WorkOrder(
                'wo-runtime', 'task-fast-lane', 'surface map', ('map',), 'surface_mapper',
                status=statuses.PENDING, research_stage='lab:dynamic',
            )
            for w in (wo_auto_verify, wo_auto_extract, wo_static_peer, wo_static_dep, wo_runtime_manual):
                store.create_work_order(w)

            # :auto_verify and :auto_extract MUST pass dispatch_guard and research_wait_refusal immediately!
            self.assertTrue(dispatch_guard(store, wo_auto_verify, now=20.0))
            self.assertIsNone(research_wait_refusal(store, wo_auto_verify, now=20.0))
            self.assertTrue(dispatch_guard(store, wo_auto_extract, now=20.0))
            self.assertIsNone(research_wait_refusal(store, wo_auto_extract, now=20.0))

            # Unrelated pure static work is NOT frozen by environment generation or unrelated peer wo-17.
            self.assertTrue(dispatch_guard(store, wo_static_peer, now=20.0))
            self.assertIsNone(research_wait_refusal(store, wo_static_peer, now=20.0))

            # Static work that explicitly depends_on wo-17 STILL waits for Lead impact/planning.
            self.assertFalse(dispatch_guard(store, wo_static_dep, now=20.0))
            self.assertEqual(research_wait_refusal(store, wo_static_dep, now=20.0)['code'], 'planning_input_pending')

            # Manual runtime-sensitive work STILL waits for Lead impact/planning.
            self.assertFalse(dispatch_guard(store, wo_runtime_manual, now=20.0))
            self.assertEqual(research_wait_refusal(store, wo_runtime_manual, now=20.0)['code'], 'planning_input_pending')

            # Once a genuine hard_wait arrives (new user operator note), even :auto_verify MUST pause!
            store.append_decision('op-note', {
                'by': 'operator', 'task_id': 'task-fast-lane', 'disposition': 'note', 'note': 'Stop and focus on /admin',
            })
            self.assertFalse(dispatch_guard(store, wo_auto_verify, now=21.0))
            self.assertEqual(research_wait_refusal(store, wo_auto_verify, now=21.0)['code'], 'planning_input_pending')


class Sprint3VerifyingRollbackAndStreamingRecoveryTests(unittest.TestCase):
    def _seed_runtime_and_candidates(self, store, evidence, task_id: str, *, provisional_env: bool = False):
        dep_blob = _put_blob(
            evidence, task_id, 'ev-env',
            json.dumps({'server_address': 'http://127.0.0.1:8080/', 'installation_completed': True}),
        )
        publish_packet(
            store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-1',
            artifacts=[{**dep_blob, 'relative_path': 'deployment_result.json'}],
            capabilities=['http_reachable'] if provisional_env else ['container_up', 'http_reachable', 'env_ready'],
            status=PACKET_PROVISIONAL if provisional_env else PACKET_ACCEPTED,
        )
        p11_blob = _put_blob(
            evidence, task_id, 'ev-p11',
            json.dumps({'point_id': 'p11', 'entry_point': '/api/cmd', 'vuln_class': 'rce'}),
        )
        publish_packet(
            store, task_id=task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-11',
            artifacts=[{**p11_blob, 'relative_path': 'points/p11/point.json'}],
            summary_meta={'candidate_point_count': 1, 'point_ids': ['p11']},
            status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.record_static_candidates(
            store, task_id=task_id, product_id='demo_app',
            source_expert_id='free_auditor', point_ids=['p11'], delivery_id='del-11',
        )

    def test_partial_blocked_cancelled_and_executor_error_rollback_verifying_and_redispatch_wo11_plus_wo17(self):
        for failure_mode in ('partial_blocked', 'cancelled', 'executor_error'):
            with self.subTest(failure_mode=failure_mode), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                store, evidence, ids, _task = _new_env(tmp, task_id='task-rb')
                self._seed_runtime_and_candidates(store, evidence, 'task-rb')

                # 1. Streaming prober mints wo-12 for wo-11 (free_auditor:p11 -> VERIFYING)
                wo12_id = maybe_auto_dispatch_dynamic_prober(store, ids, 'task-rb')
                self.assertIsNotNone(wo12_id)
                e11 = VulnLedgerReducer.get_entry(store, 'task-rb', 'free_auditor', 'p11')
                self.assertEqual(e11.state, STATE_VERIFYING)
                self.assertEqual(e11.verifier_work_order_id, wo12_id)

                # Simulate wo-12 running
                stored_12 = store.load_work_order(wo12_id)
                running_12 = stored_12.record.with_status(statuses.RUNNING).with_attempt()
                stored_12 = store.save_work_order(Stored(running_12, stored_12.revision))
                sess_12 = Session(
                    'sess-12', wo12_id, 'task-rb', 'expert', status=statuses.SESSION_RUNNING,
                )
                store.create_session(sess_12)
                stored_sess_12 = store.load_session('sess-12')

                # Build a minimal KernelLoop for settlement calls
                clock = ManualClock(100.0)
                kernel = KernelLoop(
                    store=store,
                    executor=SimpleNamespace(),
                    lease_manager=LeaseManager(store, clock),
                    evidence_store=evidence,
                    clock=clock,
                    ids=ids,
                    mount=lambda product_id: {'experts': []},
                    product_id='demo_app',
                )

                # 2. Simulate wo-12 failing to publish ACCEPTED dynamic_verification_result.json
                if failure_mode == 'partial_blocked':
                    res = SessionResult(
                        'task-rb',
                        {'status': 'blocked', 'open_items': ['target reset needed']},
                        UsageRecord(),
                    )
                    outcome = GateOutcome(PARTIAL, 'incomplete dynamic verification')
                    with store.transaction() as tx:
                        kernel._record(tx, stored_12, stored_sess_12, outcome, res, stale=False, artifacts=())
                    self.assertEqual(store.load_work_order(wo12_id).record.status, statuses.BLOCKED)
                elif failure_mode == 'cancelled':
                    res = SessionResult('task-rb', None, UsageRecord(), stop_reason='cancelled')
                    outcome = GateOutcome(BLOCKED, 'cancelled')
                    with store.transaction() as tx:
                        kernel._record(tx, stored_12, stored_sess_12, outcome, res, stale=False, artifacts=())
                    # Mark wo-12 cancelled as operator/timeout cancellation would
                    cur12 = store.load_work_order(wo12_id)
                    store.save_work_order(Stored(cur12.record.with_status(statuses.CANCELLED), cur12.revision))
                else:
                    err = ExecutorError('stream closed unexpectedly', cleanup_confirmed=True)
                    kernel._record_executor_error('task-rb', 'sess-12', err, 5.0)
                    self.assertEqual(store.load_work_order(wo12_id).record.status, statuses.BLOCKED)

                # 3. Verify wo-11 rolled back cleanly to STATIC_CANDIDATE with empty verifier_work_order_id + history trace!
                rolled = VulnLedgerReducer.get_entry(store, 'task-rb', 'free_auditor', 'p11')
                self.assertEqual(rolled.state, STATE_STATIC_CANDIDATE)
                self.assertEqual(rolled.verifier_work_order_id, '')
                self.assertEqual(rolled.history[-1]['from_state'], STATE_VERIFYING)
                self.assertEqual(rolled.history[-1]['to_state'], STATE_STATIC_CANDIDATE)
                self.assertTrue(rolled.history[-1].get('reason'))

                # 4. Now wo-17 (vuln_code_exec) finishes with candidate ce17 AND a manual dynamic_prober is WAITING!
                p17_blob = _put_blob(
                    evidence, 'task-rb', 'ev-p17',
                    json.dumps({'point_id': 'ce17', 'entry_point': '/api/eval', 'vuln_class': 'code_exec'}),
                )
                publish_packet(
                    store, task_id='task-rb', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                    producer_expert_id='vuln_code_exec', work_order_id='wo-17',
                    artifacts=[{**p17_blob, 'relative_path': 'points/ce17/point.json'}],
                    summary_meta={'candidate_point_count': 1, 'point_ids': ['ce17']},
                    status=PACKET_ACCEPTED,
                )
                VulnLedgerReducer.record_static_candidates(
                    store, task_id='task-rb', product_id='demo_app',
                    source_expert_id='vuln_code_exec', point_ids=['ce17'], delivery_id='del-17',
                )
                # Manual WAITING dynamic_prober must NOT block streaming auto_verify!
                store.create_work_order(WorkOrder(
                    'wo-manual-wait', 'task-rb', 'manual probe', ('verify',), 'dynamic_prober',
                    status=statuses.WAITING, waiting_for='host_control', research_stage='lab:dynamic',
                ))

                # 5. Next streaming tick immediately dispatches a new micro-batch covering BOTH p11 AND ce17!
                wo_next_id = maybe_auto_dispatch_dynamic_prober(store, ids, 'task-rb')
                self.assertIsNotNone(wo_next_id)
                self.assertNotEqual(wo_next_id, wo12_id)
                wo_next = store.load_work_order(wo_next_id).record
                self.assertEqual(
                    wo_next.port_bindings.get('unverified_vuln_keys'),
                    ['free_auditor:p11', 'vuln_code_exec:ce17'],
                )
                self.assertEqual(
                    VulnLedgerReducer.get_entry(store, 'task-rb', 'free_auditor', 'p11').verifier_work_order_id,
                    wo_next_id,
                )
                self.assertEqual(
                    VulnLedgerReducer.get_entry(store, 'task-rb', 'vuln_code_exec', 'ce17').verifier_work_order_id,
                    wo_next_id,
                )

    def test_rollback_orphaned_verifying_and_provisional_http_reachable_env(self):
        with tempfile.TemporaryDirectory() as td:
            store, evidence, ids, _task = _new_env(Path(td), task_id='task-orphan')
            # Provisional (non-stale) RuntimeEnvState with http_reachable MUST still enable auto_verify!
            self._seed_runtime_and_candidates(store, evidence, 'task-orphan', provisional_env=True)
            VulnLedgerReducer.record_static_candidates(
                store, task_id='task-orphan', product_id='demo_app',
                source_expert_id='vuln_sqli', point_ids=['sq1'], delivery_id='del-sq1',
            )
            # Bind p11 to a terminal COMPLETED work order that failed to settle p11, and sq1 to a missing WO!
            store.create_work_order(WorkOrder(
                'wo-dead', 'task-orphan', 'dead prober', ('verify',), 'dynamic_prober',
                status=statuses.COMPLETED,
            ))
            VulnLedgerReducer.mark_verifying(store, 'task-orphan', ['free_auditor:p11'], work_order_id='wo-dead')
            VulnLedgerReducer.mark_verifying(store, 'task-orphan', ['vuln_sqli:sq1'], work_order_id='wo-missing')

            # maybe_auto_dispatch_dynamic_prober auto-recovers both orphans and dispatches them!
            wo_id = maybe_auto_dispatch_dynamic_prober(store, ids, 'task-orphan')
            self.assertIsNotNone(wo_id)
            wo = store.load_work_order(wo_id).record
            self.assertEqual(
                wo.port_bindings.get('unverified_vuln_keys'),
                ['free_auditor:p11', 'vuln_sqli:sq1'],
            )
            # While the new :auto_verify is PENDING, a second call waits cleanly.
            self.assertIsNone(maybe_auto_dispatch_dynamic_prober(store, ids, 'task-orphan'))

            # Verify a positive ledger entry is never rolled back.
            VulnLedgerReducer.record_dynamic_verdict(
                store, task_id='task-orphan', source_expert_id='free_auditor',
                point_id='p11', verdict='exists',
            )
            self.assertEqual(
                VulnLedgerReducer.rollback_verifying(store, 'task-orphan', wo_id),
                [VulnLedgerReducer.get_entry(store, 'task-orphan', 'vuln_sqli', 'sq1')],
            )
            self.assertEqual(
                VulnLedgerReducer.get_entry(store, 'task-orphan', 'free_auditor', 'p11').state,
                STATE_DYNAMIC_EXISTS,
            )


class Sprint3LeadTimeoutTests(unittest.TestCase):
    def test_lead_session_receives_bounded_default_env_and_config_timeouts(self):
        with tempfile.TemporaryDirectory() as td:
            store, _ev, _ids, _task = _new_env(Path(td), task_id='task-timeout')
            # Lead session has work_order_id == session_id (no work_orders row)
            store.create_session(Session('lead-1', 'lead-1', 'task-timeout', 'lead', status=statuses.SESSION_RUNNING))
            # Regular expert session
            store.create_work_order(WorkOrder(
                'wo-exp', 'task-timeout', 'audit', ('done',), 'free_auditor',
            ))
            store.create_session(Session('sess-exp', 'wo-exp', 'task-timeout', 'expert', status=statuses.SESSION_RUNNING))
            # Light catalog static review session
            store.create_work_order(WorkOrder(
                'wo-light', 'task-timeout', 'review', ('done',), 'conductor',
                exit_review_for='wo-exp', production_kind=STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION,
            ))
            store.create_session(Session('sess-light', 'wo-light', 'task-timeout', 'lead', status=statuses.SESSION_RUNNING))

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('PLUMB_LEAD_TIMEOUT_S', None)
                lead_timeout = _request_timeout(store, 'lead-1')
                self.assertIsNotNone(lead_timeout)
                self.assertEqual(lead_timeout, DEFAULT_LEAD_TIMEOUT_S)
                self.assertEqual(lead_timeout, 480.0)
                # Expert remains unbounded; catalog static review keeps its specific timeout
                self.assertIsNone(_request_timeout(store, 'sess-exp'))
                self.assertEqual(_request_timeout(store, 'sess-light'), STATIC_AUDIT_LIGHT_REQUEST_TIMEOUT_S)

            # Env var override works
            with patch.dict(os.environ, {'PLUMB_LEAD_TIMEOUT_S': '180'}, clear=False):
                self.assertEqual(_request_timeout(store, 'lead-1'), 180.0)

            # Invalid env var safely falls back to DEFAULT_LEAD_TIMEOUT_S
            with patch.dict(os.environ, {'PLUMB_LEAD_TIMEOUT_S': 'not-a-number'}, clear=False):
                self.assertEqual(_request_timeout(store, 'lead-1'), DEFAULT_LEAD_TIMEOUT_S)

            # Explicit config override takes precedence over env var
            cfg = SimpleNamespace(research={'lead_timeout_s': 240}, scheduling={}, environ=None)
            with patch.dict(os.environ, {'PLUMB_LEAD_TIMEOUT_S': '180'}, clear=False):
                self.assertEqual(_request_timeout(store, 'lead-1', config=cfg), 240.0)


if __name__ == '__main__':
    unittest.main()
