"""Sprint 2 verification suite: Strict Deploy-First Gate, Streaming Auto-Dispatch
of delta ``dynamic_prober`` micro-batches, 3-state ``target_lane`` concurrency lock,
Lead truth blackboard (``verified_vuln_board`` + ``verification_queue``), and Codex
strict-mode JSON Schema invariant on ``PLAN_OUTPUT_SCHEMA``.
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from plumb.contracts.authorization import Authorization, SIMULATION_ONLY
from plumb.contracts.budget import Budget
from plumb.contracts.io_registry import PortType
from plumb.contracts.plan import PLAN_OUTPUT_SCHEMA, Plan, ProposedWorkOrder, plan_wire_defaults
from plumb.contracts.schema_validation import schema_problems
from plumb.kernel import IdSequencer, KernelStore, statuses
from plumb.kernel.admission import capacity_reason
from plumb.kernel.port_bus import (
    PACKET_ACCEPTED,
    build_planner_view,
    build_vuln_blackboard_boards,
    publish_packet,
)
from plumb.kernel.port_mounter import mount_port_inputs
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.target_lanes import (
    LANE_EXCLUSIVE_RESET,
    LANE_MUTATING_PROBE,
    LANE_NONE,
    LANE_SHARED_READ,
    expert_target_lane_mode,
    target_lane_reason,
)
from plumb.kernel.vuln_ledger import (
    STATE_DYNAMIC_EXISTS,
    STATE_EXPORTED_0DAY,
    STATE_INDEPENDENTLY_CONFIRMED,
    STATE_NOT_REPRODUCED,
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    VulnLedgerReducer,
)
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.dialogue_context import _port_blackboard_summary
from plumb.workflow.conductor.work_reuse import active_conflict
from plumb.workflow.dag_engine import (
    maybe_auto_dispatch_dynamic_prober,
    maybe_auto_dispatch_extractor_after_deploy,
    register_dag_research,
)


def _new_store(tmp: Path, *, mode: str = 'authorized_lab', task_id: str = 'task-s2') -> tuple[KernelStore, EvidenceStore, IdSequencer, Task]:
    repo = Repository(tmp / 'plumb.sqlite3')
    store = KernelStore(repo)
    evidence = EvidenceStore(tmp / 'evidence')
    ids = IdSequencer()
    task = Task(
        task_id=task_id,
        product_id='demo_app',
        goal='Find and verify unauth_rce in demo product',
        scope='product',
        mode=mode,
        status=statuses.RUNNING,
        read_roots=(str(tmp),),
        budget=None,
    )
    store.create_task(task)
    return store, evidence, ids, task


def _put_blob(evidence: EvidenceStore, task_id: str, ref: str, text: str) -> dict:
    raw = text.encode('utf-8')
    evidence.put(task_id, ref, raw, kind='artifact')
    return {
        'relative_path': ref,
        'artifact_ref': ref,
        'bytes': len(raw),
    }


def _assert_codex_strict_schema(test_case: unittest.TestCase, node, path='$') -> None:
    """Codex --output-schema strict mode requires every object to have additionalProperties=False
    and (except legacy optional material_requirements fields normalized on wire) list every
    property in required."""
    if isinstance(node, dict):
        if node.get('type') == 'object':
            test_case.assertIs(
                node.get('additionalProperties'),
                False,
                f'{path}: strict schema object must declare additionalProperties=False',
            )
            props = set(node.get('properties') or {})
            req = set(node.get('required') or ())
            if not path.endswith('.material_requirements.items'):
                test_case.assertEqual(
                    req,
                    props,
                    f'{path}: strict schema object required must match properties exactly '
                    f'(missing={sorted(props - req)}, extra={sorted(req - props)})',
                )
        for key, value in node.items():
            if key in ('properties', '$defs', 'definitions') and isinstance(value, dict):
                for sub_k, sub_v in value.items():
                    _assert_codex_strict_schema(test_case, sub_v, f'{path}.{key}.{sub_k}')
            elif key in ('items', 'additionalProperties') and isinstance(value, dict):
                _assert_codex_strict_schema(test_case, value, f'{path}.{key}')
            elif key in ('anyOf', 'oneOf', 'allOf') and isinstance(value, list):
                for idx, branch in enumerate(value):
                    _assert_codex_strict_schema(test_case, branch, f'{path}.{key}[{idx}]')


class Sprint2StreamingProberAndBlackboardTests(unittest.TestCase):
    def test_strict_deploy_first_gate_holds_extractor_until_runtime_ready(self):
        with tempfile.TemporaryDirectory() as td:
            store, evidence, ids, _task = _new_store(Path(td), mode='authorized_lab', task_id='task-deploy-first')
            reg = register_dag_research(
                store=store,
                evidence=evidence,
                ids=ids,
                task_id='task-deploy-first',
                has_deployment=True,
                bootstrap=True,
            )
            orders = [row.record for row in store.list_work_orders('task-deploy-first')]
            self.assertEqual([w.expert_id for w in orders], ['deployment_engineer'])
            self.assertEqual(len(reg['bootstrapped_work_orders']), 1)

            # Before RuntimeEnvState exists, extractor MUST NOT be dispatched.
            self.assertIsNone(
                maybe_auto_dispatch_extractor_after_deploy(store, ids, 'task-deploy-first')
            )

            # Publish verified RuntimeEnvState -> extractor auto-dispatches once!
            dep_blob = _put_blob(
                evidence,
                'task-deploy-first',
                'ev-deploy-1',
                json.dumps({
                    'server_address': 'http://127.0.0.1:8080/',
                    'username': 'admin',
                    'password': 'secret',
                    'has_installation_flow': True,
                    'installation_completed': True,
                    'login_verified': True,
                    'login_page_is_install_state': False,
                    'pages_after_login_accessible': True,
                }),
            )
            publish_packet(
                store,
                task_id='task-deploy-first',
                port_type=PortType.RUNTIME_ENV_STATE,
                producer_expert_id='deployment_engineer',
                work_order_id=orders[0].work_order_id,
                artifacts=[{**dep_blob, 'relative_path': 'deployment_result.json'}],
                capabilities=['container_up', 'http_reachable', 'app_initialized', 'auth_ready'],
                summary_meta={'server_address': 'http://127.0.0.1:8080/', 'instance_id': 'inst-a'},
                status=PACKET_ACCEPTED,
            )
            ext_wo_id = maybe_auto_dispatch_extractor_after_deploy(store, ids, 'task-deploy-first')
            self.assertIsNotNone(ext_wo_id)
            # Idempotent second call must not duplicate extractor.
            self.assertIsNone(
                maybe_auto_dispatch_extractor_after_deploy(store, ids, 'task-deploy-first')
            )
            orders_after = [row.record for row in store.list_work_orders('task-deploy-first')]
            self.assertEqual(
                sorted(w.expert_id for w in orders_after),
                ['deployment_engineer', 'extractor'],
            )

    def test_offline_no_deployment_still_bootstraps_extractor(self):
        with tempfile.TemporaryDirectory() as td:
            store, evidence, ids, _task = _new_store(Path(td), mode=SIMULATION_ONLY, task_id='task-offline')
            register_dag_research(
                store=store,
                evidence=evidence,
                ids=ids,
                task_id='task-offline',
                has_deployment=False,
                bootstrap=True,
            )
            orders = [row.record for row in store.list_work_orders('task-offline')]
            self.assertEqual([w.expert_id for w in orders], ['extractor'])

    def test_streaming_auto_dispatch_delta_microbatches_and_port_mounter_delta(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store, evidence, ids, _task = _new_store(tmp, mode='authorized_lab', task_id='task-stream')

            # 1. Seed ready RuntimeEnvState
            dep_ref = _put_blob(
                evidence,
                'task-stream',
                'ev-env',
                json.dumps({
                    'server_address': 'http://127.0.0.1:8080/',
                    'username': 'admin',
                    'password': 'secret',
                    'has_installation_flow': False,
                    'installation_completed': True,
                    'login_verified': True,
                    'login_page_is_install_state': False,
                    'pages_after_login_accessible': True,
                }),
            )
            publish_packet(
                store,
                task_id='task-stream',
                port_type=PortType.RUNTIME_ENV_STATE,
                producer_expert_id='deployment_engineer',
                work_order_id='wo-dep',
                artifacts=[{**dep_ref, 'relative_path': 'deployment_result.json'}],
                capabilities=['container_up', 'http_reachable', 'auth_ready'],
                summary_meta={'instance_id': 'inst-stream-1', 'server_address': 'http://127.0.0.1:8080/'},
                status=PACKET_ACCEPTED,
            )

            # 2. Audit expert A (free_auditor) emits p1 and p2
            p1_ref = _put_blob(
                evidence,
                'task-stream',
                'ev-fa-p1',
                json.dumps({
                    'point_id': 'p1',
                    'entry_point': '/api/eval',
                    'vuln_class': 'rce',
                    'auth_precondition': 'anonymous',
                    'evidence_refs': ['obs-1'],
                }),
            )
            p2_ref = _put_blob(
                evidence,
                'task-stream',
                'ev-fa-p2',
                json.dumps({
                    'point_id': 'p2',
                    'entry_point': '/api/ping',
                    'vuln_class': 'rce',
                    'auth_precondition': 'anonymous',
                    'evidence_refs': ['obs-1'],
                }),
            )
            pkt_a = publish_packet(
                store,
                task_id='task-stream',
                port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                producer_expert_id='free_auditor',
                work_order_id='wo-fa',
                artifacts=[
                    {**p1_ref, 'relative_path': 'points/p1/point.json'},
                    {**p2_ref, 'relative_path': 'points/p2/point.json'},
                ],
                summary_meta={'candidate_point_count': 2, 'point_ids': ['p1', 'p2']},
                status=PACKET_ACCEPTED,
            )
            VulnLedgerReducer.record_static_candidates(
                store,
                task_id='task-stream',
                product_id='demo_app',
                source_expert_id='free_auditor',
                point_ids=['p1', 'p2'],
                delivery_id='del-fa',
            )

            # Immediately auto-dispatches batch #1 without Lead intervention!
            wo_dp1_id = maybe_auto_dispatch_dynamic_prober(store, ids, 'task-stream')
            self.assertIsNotNone(wo_dp1_id)
            wo_dp1 = store.load_work_order(wo_dp1_id).record
            self.assertEqual(wo_dp1.expert_id, 'dynamic_prober')
            self.assertEqual(
                wo_dp1.port_bindings.get('unverified_vuln_keys'),
                ['free_auditor:p1', 'free_auditor:p2'],
            )
            self.assertEqual(
                VulnLedgerReducer.get_entry(store, 'task-stream', 'free_auditor', 'p1').state,
                STATE_VERIFYING,
            )

            # 3. While wo_dp1 is still PENDING/RUNNING, expert B (vuln_code_exec) delivers ce1
            ce1_ref = _put_blob(
                evidence,
                'task-stream',
                'ev-ce-1',
                json.dumps({
                    'point_id': 'ce1',
                    'entry_point': '/admin/exec',
                    'vuln_class': 'code_exec',
                    'auth_precondition': 'admin',
                    'evidence_refs': ['obs-2'],
                }),
            )
            pkt_b = publish_packet(
                store,
                task_id='task-stream',
                port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                producer_expert_id='vuln_code_exec',
                work_order_id='wo-ce',
                artifacts=[{**ce1_ref, 'relative_path': 'points/ce1/point.json'}],
                summary_meta={'candidate_point_count': 1, 'point_ids': ['ce1']},
                status=PACKET_ACCEPTED,
            )
            VulnLedgerReducer.record_static_candidates(
                store,
                task_id='task-stream',
                product_id='demo_app',
                source_expert_id='vuln_code_exec',
                point_ids=['ce1'],
                delivery_id='del-ce',
            )

            # Must NOT launch concurrent second dynamic_prober while batch #1 is inflight
            self.assertIsNone(maybe_auto_dispatch_dynamic_prober(store, ids, 'task-stream'))
            self.assertEqual(
                VulnLedgerReducer.get_entry(store, 'task-stream', 'vuln_code_exec', 'ce1').state,
                STATE_STATIC_CANDIDATE,
            )

            # 4. Batch #1 settles: p1 DYNAMIC_EXISTS (with repro + conditions + related), p2 NOT_REPRODUCED
            dyn_blob = _put_blob(
                evidence,
                'task-stream',
                'ev-dyn-1',
                json.dumps({
                    'schema': 'dynamic-verifier/v2',
                    'target_ref': 'http://127.0.0.1:8080/',
                    'environment_fingerprint': {'instance_id': 'inst-stream-1'},
                    'verified_vulnerabilities': [
                        {
                            'source_expert_id': 'free_auditor',
                            'point_id': 'p1',
                            'repro_script_path': '/lab/out/repro/p1.py',
                            'exploitation_conditions': ['network_scope: external_reachable'],
                            'marker': 'UID_0_PROOF',
                            'evidence_refs': ['obs-dyn-1'],
                            'summary': 'Unauth SpEL RCE verified.',
                            'related_vulns': [{'vuln_key': 'vuln_code_exec:ce1', 'relation': 'enables'}],
                        }
                    ],
                    'not_reproduced_vulnerabilities': [
                        {'source_expert_id': 'free_auditor', 'point_id': 'p2', 'reason': 'sanitized'}
                    ],
                    'message': 'reproduced 1 audited vulnerability',
                }),
            )
            VulnLedgerReducer.ingest_delivery(
                store,
                evidence,
                task_id='task-stream',
                product_id='demo_app',
                expert_id='dynamic_prober',
                delivery_id='del-dp1',
                artifacts=[{**dyn_blob, 'relative_path': 'dynamic_verification_result.json'}],
            )
            stored_dp1 = store.load_work_order(wo_dp1_id)
            store.save_work_order(stored_dp1.__class__(wo_dp1.with_status(statuses.COMPLETED), stored_dp1.revision))

            self.assertEqual(
                VulnLedgerReducer.get_entry(store, 'task-stream', 'free_auditor', 'p1').state,
                STATE_DYNAMIC_EXISTS,
            )
            self.assertEqual(
                VulnLedgerReducer.get_entry(store, 'task-stream', 'free_auditor', 'p2').state,
                STATE_NOT_REPRODUCED,
            )

            # 5. Next tick immediately auto-dispatches delta batch #2 containing ONLY ce1!
            wo_dp2_id = maybe_auto_dispatch_dynamic_prober(store, ids, 'task-stream')
            self.assertIsNotNone(wo_dp2_id)
            self.assertNotEqual(wo_dp2_id, wo_dp1_id)
            wo_dp2 = store.load_work_order(wo_dp2_id).record
            self.assertEqual(wo_dp2.port_bindings.get('unverified_vuln_keys'), ['vuln_code_exec:ce1'])
            self.assertEqual(wo_dp2.port_bindings.get('static_candidates'), [pkt_b['packet_id']])

            # 6. PortMounter mounts ONLY delta ce1 in _unverified_delta_points.json and exposes p1 in _verified_context.json!
            sess_dir = tmp / 'sess-dp2'
            sess_dir.mkdir(parents=True, exist_ok=True)
            mount_port_inputs(
                store,
                evidence,
                task_id='task-stream',
                expert_id='dynamic_prober',
                session_dir=sess_dir,
                port_bindings=wo_dp2.port_bindings,
            )
            delta_file = sess_dir / 'inputs' / 'static_candidates' / '_unverified_delta_points.json'
            self.assertTrue(delta_file.is_file())
            delta_rows = json.loads(delta_file.read_text(encoding='utf-8'))
            self.assertEqual(
                [(r['source_expert_id'], r['point_id']) for r in delta_rows],
                [('vuln_code_exec', 'ce1')],
            )
            ctx_file = sess_dir / 'inputs' / '_verified_context.json'
            self.assertTrue(ctx_file.is_file())
            ctx_doc = json.loads(ctx_file.read_text(encoding='utf-8'))
            self.assertEqual(ctx_doc['verified_count'], 1)
            self.assertEqual(ctx_doc['verified_vulnerabilities'][0]['vuln_key'], 'free_auditor:p1')
            self.assertEqual(ctx_doc['verified_vulnerabilities'][0]['repro_script_path'], '/lab/out/repro/p1.py')
            self.assertNotEqual(pkt_a['packet_id'], pkt_b['packet_id'])

    def test_target_lane_three_state_concurrency_lock(self):
        with tempfile.TemporaryDirectory() as td:
            store, _ev, ids, _task = _new_store(Path(td), mode='authorized_lab', task_id='task-lanes')
            self.assertEqual(expert_target_lane_mode('free_auditor'), LANE_NONE)
            self.assertEqual(expert_target_lane_mode('surface_mapper'), LANE_SHARED_READ)
            self.assertEqual(expert_target_lane_mode('dynamic_prober'), LANE_MUTATING_PROBE)
            self.assertEqual(expert_target_lane_mode('chain_analyst'), LANE_MUTATING_PROBE)
            self.assertEqual(expert_target_lane_mode('review_attack_validator'), LANE_EXCLUSIVE_RESET)

            def _mk_wo(wo_id: str, expert_id: str, target_inst: str = 'inst-1') -> WorkOrder:
                wo = WorkOrder(
                    work_order_id=wo_id,
                    task_id='task-lanes',
                    goal=f'run {expert_id}',
                    acceptance=('done',),
                    expert_id=expert_id,
                    status=statuses.RUNNING,
                    port_bindings={'target_instance_id': target_inst},
                )
                store.create_work_order(wo)
                return wo

            def _mk_inflight(sess_id: str, wo: WorkOrder) -> Session:
                sess = Session(
                    session_id=sess_id,
                    task_id='task-lanes',
                    work_order_id=wo.work_order_id,
                    role='expert',
                    status=statuses.RUNNING,
                )
                store.create_session(sess)
                return sess

            wo_dp = _mk_wo('wo-dp', 'dynamic_prober', 'inst-1')
            wo_chain_same = _mk_wo('wo-chain-1', 'chain_analyst', 'inst-1')
            wo_chain_other = _mk_wo('wo-chain-2', 'chain_analyst', 'inst-2')
            wo_static = _mk_wo('wo-fa', 'free_auditor', 'inst-1')
            wo_validator = _mk_wo('wo-val', 'review_attack_validator', 'inst-1')
            wo_surf_1 = _mk_wo('wo-s1', 'surface_mapper', 'inst-1')
            wo_surf_2 = _mk_wo('wo-s2', 'surface_mapper', 'inst-1')
            wo_surf_3 = _mk_wo('wo-s3', 'surface_mapper', 'inst-1')

            sess_dp = _mk_inflight('sess-dp', wo_dp)
            # Active MUTATING_PROBE on inst-1 blocks another MUTATING_PROBE and EXCLUSIVE_RESET on inst-1
            self.assertIsNotNone(target_lane_reason(store, 'task-lanes', wo_chain_same))
            self.assertIsNotNone(target_lane_reason(store, 'task-lanes', wo_validator))
            # Different target instance inst-2 and static experts are NOT blocked!
            self.assertIsNone(target_lane_reason(store, 'task-lanes', wo_chain_other))
            self.assertIsNone(target_lane_reason(store, 'task-lanes', wo_static))
            # Integrated capacity_reason enforces target_lane too
            policy = SimpleNamespace(
                max_inflight=10,
                max_inflight_per_task=10,
                provider_max_inflight=10,
                provider_id='default',
                reserved_lead_slots=0,
            )
            self.assertIn('target_lane', capacity_reason(store, 'task-lanes', policy, work=wo_chain_same) or '')

            # Finish dynamic_prober -> start exclusive review_attack_validator
            s_row = store.load_session(sess_dp.session_id)
            store.save_session(s_row.__class__(sess_dp.with_status(statuses.COMPLETED), s_row.revision))
            sess_val = _mk_inflight('sess-val', wo_validator)
            # Exclusive lock blocks both SHARED_READ and MUTATING_PROBE on inst-1
            self.assertIsNotNone(target_lane_reason(store, 'task-lanes', wo_surf_1))
            self.assertIsNotNone(target_lane_reason(store, 'task-lanes', wo_chain_same))
            self.assertIsNone(target_lane_reason(store, 'task-lanes', wo_static))

            # Finish validator -> SHARED_READ allows 2 concurrent, blocks 3rd
            v_row = store.load_session(sess_val.session_id)
            store.save_session(v_row.__class__(sess_val.with_status(statuses.COMPLETED), v_row.revision))
            _mk_inflight('sess-s1', wo_surf_1)
            self.assertIsNone(target_lane_reason(store, 'task-lanes', wo_surf_2))
            _mk_inflight('sess-s2', wo_surf_2)
            self.assertIsNotNone(target_lane_reason(store, 'task-lanes', wo_surf_3))
            # And EXCLUSIVE_RESET waits for active SHARED_READ
            self.assertIsNotNone(target_lane_reason(store, 'task-lanes', wo_validator))
            _ = ids

    def test_lead_verified_vuln_board_and_full_ledger_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            store, evidence, _ids, _task = _new_store(Path(td), mode='authorized_lab', task_id='task-board')

            # Static candidates
            VulnLedgerReducer.record_static_candidates(
                store,
                task_id='task-board',
                product_id='demo_app',
                source_expert_id='free_auditor',
                point_ids=['p1', 'p2'],
                delivery_id='del-s1',
            )
            VulnLedgerReducer.mark_verifying(store, 'task-board', ['free_auditor:p1'], work_order_id='wo-dp1')
            # Dynamic verdict
            dyn_ref = _put_blob(
                evidence,
                'task-board',
                'ev-b-dyn',
                json.dumps({
                    'schema': 'dynamic-verifier/v2',
                    'target_ref': 'http://127.0.0.1:8080/',
                    'environment_fingerprint': {'instance_id': 'inst-b'},
                    'verified_vulnerabilities': [{
                        'source_expert_id': 'free_auditor',
                        'point_id': 'p1',
                        'repro_script_path': '/lab/repro/p1.py',
                        'exploitation_conditions': ['unauth'],
                        'marker': 'RCE_OK',
                        'evidence_refs': ['obs-1'],
                        'summary': 'Unauth command exec',
                        'related_vulns': [{'vuln_key': 'vuln_route_bypass:mf01', 'relation': 'chained_with'}],
                    }],
                    'message': 'reproduced 1 audited vulnerability',
                }),
            )
            VulnLedgerReducer.ingest_delivery(
                store, evidence, task_id='task-board', product_id='demo_app',
                expert_id='dynamic_prober', delivery_id='del-dp',
                artifacts=[{**dyn_ref, 'relative_path': 'dynamic_verification_result.json'}],
            )
            # Blind replay confirms INDEPENDENTLY_CONFIRMED
            replay_ref = _put_blob(
                evidence,
                'task-board',
                'ev-b-val',
                'source_expert_id,point_id,trigger_result,marker,evidence_ref\n'
                'free_auditor,p1,yes_on_target,RCE_OK,obs-val\n',
            )
            VulnLedgerReducer.ingest_delivery(
                store, evidence, task_id='task-board', product_id='demo_app',
                expert_id='review_attack_validator', delivery_id='del-val',
                artifacts=[{**replay_ref, 'relative_path': 'trigger_verdicts.csv'}],
            )
            entry = VulnLedgerReducer.get_entry(store, 'task-board', 'free_auditor', 'p1')
            self.assertEqual(entry.state, STATE_INDEPENDENTLY_CONFIRMED)
            self.assertEqual(entry.verification_level, 'independent_replay')

            # Chain, PoC, Report, and 0day Export update ledger cleanly
            chain_ref = _put_blob(
                evidence,
                'task-board',
                'ev-b-chain',
                'chain_id,family_id,secondary_families,auth_mode,chain_status,entry_point,prerequisites,'
                'materials_collected,material_usages,final_effect,owner_experts,step_scripts,evidence_refs,'
                'runtime_binding_refs,missing_capability,missing_reason,notes\n'
                'chain-01,rce,,unauth_rce,complete,/api/eval,http_reachable,none,none,remote_code_execution,'
                'free_auditor,chains/chain-01/exploit.py,obs-c1,inst-b,,,uses free_auditor:p1\n',
            )
            VulnLedgerReducer.ingest_delivery(
                store, evidence, task_id='task-board', product_id='demo_app',
                expert_id='chain_analyst', delivery_id='del-ch',
                artifacts=[{**chain_ref, 'relative_path': 'chain_index.csv'}],
            )
            poc_ref = _put_blob(
                evidence,
                'task-board',
                'ev-b-poc',
                'poc_id,chain_id,auth_mode,status,stability_result,script_path,script_sha256\n'
                'poc-01,chain-01,unauth_rce,stable_artifact,3_of_3,poc/unauth_rce/chain-01/poc.py,abc\n',
            )
            VulnLedgerReducer.ingest_delivery(
                store, evidence, task_id='task-board', product_id='demo_app',
                expert_id='poc_author', delivery_id='del-poc',
                artifacts=[{**poc_ref, 'relative_path': 'poc_index.csv'}],
            )
            rep_ref = _put_blob(
                evidence,
                'task-board',
                'ev-b-rep',
                json.dumps({'findings': [{'poc_id': 'poc-01', 'chain_id': 'chain-01', 'auth_mode': 'unauth_rce'}]}),
            )
            VulnLedgerReducer.ingest_delivery(
                store, evidence, task_id='task-board', product_id='demo_app',
                expert_id='report_writer', delivery_id='del-rep',
                artifacts=[{**rep_ref, 'relative_path': 'report.json'}],
            )
            VulnLedgerReducer.mark_exported_0day(
                store,
                'task-board',
                ['free_auditor:p1'],
                exported_path='/tmp/0day/demo_app/1.0/unauth-rce-eval__poc-01',
            )
            final_entry = VulnLedgerReducer.get_entry(store, 'task-board', 'free_auditor', 'p1')
            self.assertEqual(final_entry.state, STATE_EXPORTED_0DAY)
            self.assertIn('chain-01', final_entry.chain_ids)
            self.assertEqual(final_entry.poc_id, 'poc-01')
            self.assertTrue(final_entry.report_ready)
            self.assertTrue(final_entry.exported_0day_path.endswith('unauth-rce-eval__poc-01'))

            # Planner view & dialogue blackboard expose compact verified_vuln_board + verification_queue (< 12 KiB)
            board, queue = build_vuln_blackboard_boards(store, 'task-board')
            self.assertEqual(len(board), 1)
            self.assertEqual(board[0]['key'], 'free_auditor:p1')
            self.assertEqual(board[0]['state'], STATE_EXPORTED_0DAY)
            self.assertEqual(board[0]['v_lvl'], 'independent_replay')
            self.assertEqual(board[0]['poc_id'], 'poc-01')
            self.assertTrue(board[0]['report_ready'])
            self.assertEqual([q['key'] for q in queue], ['free_auditor:p2'])

            view = build_planner_view(store, 'task-board')
            self.assertLessEqual(len(json.dumps(view, ensure_ascii=False).encode('utf-8')), 12288)
            self.assertEqual(view['verified_vuln_board'][0]['key'], 'free_auditor:p1')
            self.assertEqual(view['verification_queue'][0]['key'], 'free_auditor:p2')

            dlg = _port_blackboard_summary(store, 'task-board')
            self.assertIsNotNone(dlg)
            self.assertEqual(dlg['verified_vuln_board'][0]['key'], 'free_auditor:p1')

    def test_plan_output_schema_is_codex_strict_compliant_and_port_bindings_work(self):
        # 1. Recursive strict-mode invariant across EVERY object in PLAN_OUTPUT_SCHEMA
        _assert_codex_strict_schema(self, PLAN_OUTPUT_SCHEMA)

        # 2. Wire defaults & schema validation work for omitted, list-form, and dict-form port_bindings
        base_plan = {
            'stop_recommendation': False,
            'progress_narrative': 'Dispatch incremental dynamic prober.',
            'input_assessments': [],
            'input_resolutions': [],
            'repair_resolutions': [],
            'gap_assignments': [],
            'materials_index': None,
            'environment_responsibilities': [],
            'runtime_gap_resolutions': [],
        }
        for raw_bindings, expected_dict in (
            (None, {}),
            ([], {}),
            ([{'slot': 'static_candidates', 'selector': ['pkt-9']}], {'static_candidates': ['pkt-9']}),
            ({'static_candidates': ['pkt-9']}, {'static_candidates': ['pkt-9']}),
        ):
            proposal = {
                'goal': 'Verify delta candidates',
                'profile_id': 'dynamic_prober',
                'priority': 1,
                'acceptance': ['Deliver dynamic_verification_result.json'],
            }
            if raw_bindings is not None:
                proposal['port_bindings'] = raw_bindings
            wire = plan_wire_defaults({**base_plan, 'next_work_orders': [proposal]})
            self.assertEqual(schema_problems(wire, PLAN_OUTPUT_SCHEMA), [])
            parsed = Plan.from_dict(wire)
            self.assertEqual(parsed.next_work_orders[0].port_bindings, expected_dict)

        # 3. work_reuse allows distinct port_bindings on dynamic_prober without false active_conflict
        with tempfile.TemporaryDirectory() as td:
            store, _ev, _ids, _task = _new_store(Path(td), mode='authorized_lab', task_id='task-reuse')
            active_dp = WorkOrder(
                work_order_id='wo-dp-active',
                task_id='task-reuse',
                goal='Verify delta batch 1',
                acceptance=('Deliver dynamic_verification_result.json',),
                expert_id='dynamic_prober',
                status=statuses.RUNNING,
                operation='research',
                port_bindings={'static_candidates': ['pkt-1']},
            )
            store.create_work_order(active_dp)
            new_prop = ProposedWorkOrder(
                goal='Verify delta batch 2',
                profile_id='dynamic_prober',
                priority=1,
                acceptance=('Deliver dynamic_verification_result.json',),
                operation='research',
                port_bindings={'static_candidates': ['pkt-2']},
            )
            self.assertEqual(active_conflict(store, 'task-reuse', new_prop, []), '')

    def test_goal_mode_streaming_hooks_and_portbus_material_root_projection(self):
        from plumb.workflow.conductor import goal as goal_mode
        from plumb.service.tool_runtime import HostTools

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store, _ev, ids, _task = _new_store(tmp, mode='authorized_lab', task_id='task-seam')

            # 1. Verify goal._prepare_iteration triggers _auto_dispatch_streaming_work and
            #    goal._dispatch_goal_work triggers _dispatch_auto_fast_lane!
            calls = []
            fake_conductor = SimpleNamespace(
                _store=store,
                _ids=ids,
                _kernel=SimpleNamespace(has_active=lambda _tid: False),
                _advance_reforms=lambda tid: calls.append(('reforms', tid)),
                _auto_dispatch_streaming_work=lambda tid: calls.append(('auto_stream', tid)),
                _supervise_active=lambda tid: calls.append(('supervise', tid)),
                _planning_input_snapshot=lambda _s, _t: frozenset(),
                _dispatch_auto_fast_lane=lambda tid, _inp: (calls.append(('fast_lane', tid)) or True),
            )
            self.assertFalse(goal_mode._prepare_iteration(fake_conductor, 'task-seam'))
            self.assertIn(('auto_stream', 'task-seam'), calls)
            self.assertTrue(goal_mode._dispatch_goal_work(fake_conductor, 'task-seam'))
            self.assertIn(('fast_lane', 'task-seam'), calls)

            # 2. Verify PortBus-mounted extraction_location.json & location.json project into plumb_lab_process
            from plumb.contracts.host_tools import COLLECTION as HOST_GRANTS_COLLECTION
            store._repo.save(HOST_GRANTS_COLLECTION, 'task-seam', {
                'task_id': 'task-seam',
                'node': {'host': '127.0.0.1', 'port': 22, 'remote_root': '/srv/lab'},
            }, 0)
            wo = WorkOrder(
                work_order_id='wo-fa-seam',
                task_id='task-seam',
                goal='Free audit',
                acceptance=('done',),
                expert_id='free_auditor',
                status=statuses.RUNNING,
            )
            store.create_work_order(wo)
            sess_dir = tmp / 'sess-fa-seam'
            (sess_dir / 'inputs' / 'extracted_tree').mkdir(parents=True)
            (sess_dir / 'inputs' / 'extracted_tree' / 'extraction_location.json').write_text(
                json.dumps({'extracted_root_abs': '/srv/lab/materialized/app'}),
                encoding='utf-8',
            )
            (sess_dir / 'inputs' / 'restored_source' / 'a1').mkdir(parents=True)
            (sess_dir / 'inputs' / 'restored_source' / 'a1' / 'location.json').write_text(
                json.dumps({
                    'coverage_contract': 'restoration-coverage/v3',
                    'source_root_abs': '/srv/lab/restored/app/src',
                }),
                encoding='utf-8',
            )
            (sess_dir / 'inputs' / '_port_manifest.json').write_text(
                json.dumps({
                    'slots': {
                        'extracted_tree': {
                            'port_type': 'ExtractedTree',
                            'packets': [{
                                'mount_prefix': 'inputs/extracted_tree',
                                'files': [{'relative_path': 'extraction_location.json'}],
                            }],
                        },
                        'restored_source': {
                            'port_type': 'RestoredSourceTree',
                            'packets': [{
                                'mount_prefix': 'inputs/restored_source/a1',
                                'files': [{'relative_path': 'location.json'}],
                            }],
                        },
                    },
                }),
                encoding='utf-8',
            )
            captured = {}
            fake_lab = SimpleNamespace(
                process=lambda tid, args, **kw: captured.update(tid=tid, args=args, **kw) or {'status': 'succeeded'},
            )
            host_tools = HostTools.__new__(HostTools)
            host_tools.store = store
            host_tools.ids = ids
            host_tools.lab = fake_lab
            host_tools._work = lambda _req: wo
            host_tools._output = lambda *a, **kw: None
            req = SimpleNamespace(task_id='task-seam', session_dir=str(sess_dir), is_cancelled=lambda: False)
            host_tools._lab_call(req, 'process', {'source_path': '/srv/lab/materialized/app'}, 'c1', {})
            self.assertIn('/srv/lab/materialized/app', captured['source_roots'])
            self.assertIn('/srv/lab/restored/app/src', captured['source_roots'])
            self.assertNotIn(str(sess_dir / 'inputs'), captured['source_roots'])


if __name__ == '__main__':
    unittest.main()
