"""Task-16 forensic root-cause regression suite (3-team signed-off P0/P1/P2 fixes).

Covers:
1. P0-1: 51-expert EXPERT_IO_REGISTRY review contract invariant, 4 source-reading downstream slots,
   blind-review depends_on port-compatibility admission gate, bypass_tester -> review_attack_validator
   mounting, and trigger_verdicts.csv auth_scope L0 enum gate.
2. P0-2: correction_basis empty work_ids deadlock fix, repair_candidates Path B/C cross-gap isolation,
   auth_scope=authenticated_only rejection, review_reanalyst CSV verdict evaluation, v5/v6
   planning_choices repair_candidates freezing, and targeted rejection diagnostics.
3. P0-3: Dual-track host:closure_report vs host:limited_report isolation (limited_report never
   writes/supersedes PRODUCT_REPORT_BUNDLE, stage_deliveries retains both with zero archival noise).
4. P0-4: L0 cross-delivery duplicate chain_id/poc_id guard, exact session_material_inputs_bound
   lineage disambiguation + per-finding unpublished_rows isolation (never merging by SHA-256), and
   dag_engine non-short-circuit preserving constrained_report & report_publication_failed.
5. P1-1: Narrow-gate read-only host:goal_verification arbitration over unresolvable exploratory
   runtime_prerequisite_gap waits, goal_process_facts.unresolved_waits, and atomic closure on
   goal_verified (zero lingering WAITING work orders on COMPLETED tasks).
6. P1/P2: coverage.py excluding CANCELLED/host:limited_report, constrained_state peer
   node_cleanup_dependency projection, public_summary adaptive material_ready projection,
   delivery_submission normalized checks schema, and prerequisites RestoredSourceTree guidance.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from plumb.contracts.delivery import Delivery
from plumb.contracts.deployment_policy import policy_from_config
from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, PortType
from plumb.contracts.plan import Plan, ProposedWorkOrder
from plumb.contracts.planning_actions import action_schema
from plumb.kernel import IdSequencer, KernelStore, statuses
from plumb.kernel.delivery_submission import protocol_outcome
from plumb.kernel.gates import ACCEPTED, BLOCKED, PARTIAL, gate_delivery
from plumb.kernel.goal_process_facts import process_facts
from plumb.kernel.goal_review import PROTOCOL as GOAL_PROTOCOL, REQUESTED as GOAL_REQUESTED, STAGE as GOAL_STAGE
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.limited_report import (
    CLOSURE_STAGE,
    PURPOSE_BLOCKED_SNAPSHOT,
    PURPOSE_CLOSURE_REPORT,
    SETTLED as LIMITED_SETTLED,
    STAGE as LIMITED_STAGE,
    ensure_request,
)
from plumb.kernel.port_bus import (
    PACKET_ACCEPTED,
    build_planner_view,
    list_packets,
    publish_packet,
    resolve_inputs_for_expert,
)
from plumb.kernel.port_gate import validate_expert_outputs
from plumb.kernel.port_publication import publish_delivery_ports_and_ledger
from plumb.kernel.product_findings import ProductFindingsError, publish_product_findings
from plumb.kernel.publication_status import publication_source_basis
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.report_closure import freeze_report_basis, report_state
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.runtime_prerequisites import RECORDED as GAP_RECORDED, RUNTIME_PREREQUISITE_WAIT
from plumb.kernel.store import Stored
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import SessionRuntime
from plumb.service.prerequisites import PrerequisiteService
from plumb.service.public_summary import research_summary
from plumb.service.stage_deliveries import stage_deliveries, stage_report
from plumb.workflow.conductor import gate as proposal_gate
from plumb.workflow.conductor.coverage import open_criteria
from plumb.workflow.conductor.goal import goal_summary
from plumb.workflow.conductor.goal_acceptance import request_verification, settle_verification
from plumb.workflow.conductor.lead_format import lead_schema
from plumb.workflow.conductor.plan_correction import (
    claim_correction,
    current_correction,
    record_plan_problem,
)
from plumb.workflow.conductor.planning_protocol import freeze_choices
from plumb.workflow.conductor.repair_resolution import (
    repair_candidates,
    repair_resolution_problem,
)
from plumb.workflow.constrained_state import blocking_state
from plumb.workflow.dag_engine import ensure_task_port_bus, publish_dag_final_outputs
from plumb.contracts.executor import SessionResult, UsageRecord


class Task16RootCauseFixesTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.repo = Repository(self.root / 'state.db')
        self.addCleanup(self.repo.close)
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()

    def _create_task(self, task_id: str, *, goal: str = 'Research unauth RCE 0day',
                     criteria: tuple[str, ...] = ('produce verified unauth_rce',),
                     status: str = statuses.RUNNING) -> Task:
        task = Task(
            task_id=task_id, product_id='example-app', goal=goal, scope='authorized',
            mode='authorized_lab', status=status, read_roots=(str(self.root),),
            goal_criteria=criteria,
        )
        self.store.create_task(task)
        bind_research_contract(self.store, task, 0)
        self.store.append_decision(self.ids.mint('dec'), {
            'task_id': task_id, 'by': 'operator', 'disposition': 'approved',
        })
        self.store.save_budget(task_id, BudgetLedger().as_dict(), 0)
        ensure_task_port_bus(self.store, self.evidence, self.ids, task_id)
        return task

    def _publish_reviewed_formal_report(
        self, task_id: str, *, wo_id: str = 'wo-rep', del_id: str = 'del-400',
        sess_id: str = 'sess-rep', artifacts: list[dict] | None = None,
    ) -> dict:
        if artifacts is None:
            ref = f'{wo_id}-report-md'
            self.evidence.put(task_id, ref, b'# Formal 12-Section Report\n', kind='artifact')
            artifacts = [{'relative_path': 'analysis_report.md', 'artifact_ref': ref, 'bytes': 26}]
        wo = WorkOrder(
            wo_id, task_id, 'Write formal report', ('formal report complete',), 'report_writer',
            status=statuses.COMPLETED, attempts=1, research_stage='dag:1:report',
        )
        self.store.create_work_order(wo)
        sess = Session(sess_id, wo_id, task_id, 'expert', statuses.SESSION_FINISHED)
        self.store.create_session(sess)
        SessionRuntime(self.evidence, task_id, sess_id).append({'phase': 'finished', 'cleanup_confirmed': True})
        freeze_report_basis(self.store, self.ids, wo, sess)
        delivery = {
            'delivery_id': del_id, 'work_order_id': wo_id, 'session_id': sess_id, 'attempt': 1,
            'disposition': ACCEPTED, 'reason': 'ok',
            'output': {'artifact_refs': [a['artifact_ref'] for a in artifacts], 'goal_coverage': []},
            'artifacts': artifacts,
        }
        self.store.append_delivery(del_id, delivery)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.PRODUCT_REPORT_BUNDLE,
            producer_expert_id='report_writer', work_order_id=wo_id,
            delivery_id=del_id, session_id=sess_id, artifacts=artifacts, status=PACKET_ACCEPTED,
        )
        rev_wo_id = f'{wo_id}-rev'
        rev_del_id = f'del-{int(del_id.removeprefix("del-")) + 1}'
        self.store.create_work_order(WorkOrder(
            rev_wo_id, task_id, 'Compliance audit', ('review ok',), 'report_compliance',
            status=statuses.COMPLETED, attempts=1, exit_review_for=wo_id,
            exit_review_delivery=del_id, exit_review_attempt=1,
        ))
        self.store.append_delivery(rev_del_id, {
            'delivery_id': rev_del_id, 'work_order_id': rev_wo_id, 'session_id': f'sess-{rev_wo_id}',
            'attempt': 1, 'disposition': ACCEPTED, 'reason': 'Independent exit review passed.',
            'output': {'goal_coverage': []}, 'artifacts': [],
        })
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'expert_exit_review_settled', 'task_id': task_id,
            'work_order_id': wo_id, 'source_delivery_id': del_id, 'attempt': 1,
            'review_work_order_id': rev_wo_id, 'review_delivery_id': rev_del_id,
            'accepted': True, 'disposition': ACCEPTED, 'reason': 'Independent exit review passed.',
        })
        return delivery

    # ------------------------------------------------------------------
    # P0-1: 51-expert review invariant, 4 source slots, blind-review gate & auth_scope
    # ------------------------------------------------------------------
    def test_p0_1_registry_review_invariant_source_slots_and_blind_review_gate(self):
        # 1. Permanent structural invariant across all shipped experts
        for eid, contract in EXPERT_IO_REGISTRY.items():
            rev_id = contract.review.reviewer_expert_id
            if not rev_id:
                continue
            reviewer = EXPERT_IO_REGISTRY[rev_id]
            slots_by_port: dict[PortType, list] = {}
            for slot in reviewer.inputs:
                slots_by_port.setdefault(slot.port_type, []).append(slot)
            for out in contract.outputs:
                if not out.review_required:
                    continue
                matched = slots_by_port.get(out.port_type, [])
                self.assertTrue(
                    matched,
                    f'Broken review link: {eid}.{out.name} ({out.port_type.value}) -> {rev_id}',
                )
                if reviewer.blind_input_isolation:
                    self.assertTrue(
                        any(s.requirement == 'conditional' for s in matched),
                        f'Blind reviewer {rev_id} slot for {out.port_type.value} must be conditional',
                    )

        # 2. 4 non-blind downstream source-reading experts have optional RESTORED_SOURCE_TREE & EXTRACTED_TREE
        for eid in ('unauth_identity_harvester', 'bypass_tester', 'chain_analyst', 'auth_rce_expert'):
            c = EXPERT_IO_REGISTRY[eid]
            self.assertFalse(c.blind_input_isolation)
            opt_ports = {s.port_type for s in c.inputs if s.requirement == 'optional'}
            self.assertIn(PortType.RESTORED_SOURCE_TREE, opt_ports, eid)
            self.assertIn(PortType.EXTRACTED_TREE, opt_ports, eid)
        self.assertIn(
            PortType.ROUTE_REGISTRY,
            {s.port_type for s in EXPERT_IO_REGISTRY['unauth_identity_harvester'].inputs},
        )

        # 3. bypass_tester VerifiedBypassSet mounts cleanly into review_attack_validator
        task_id = 't-p0-1'
        self._create_task(task_id)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-dep',
            capabilities=('http_reachable',),
        )
        wo_bt = WorkOrder('wo-bt', task_id, 'Test bypass', ('verified',), 'bypass_tester',
                          status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(wo_bt)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.VERIFIED_BYPASS_SET,
            producer_expert_id='bypass_tester', work_order_id='wo-bt',
            delivery_id='del-10', artifacts=[{'relative_path': 'hardening_bypasses.csv', 'artifact_ref': 'art-bp'}],
        )
        bound, missing = resolve_inputs_for_expert(self.store, task_id, 'review_attack_validator')
        self.assertEqual(missing, [])
        self.assertIn('verified_bypasses', bound)
        self.assertEqual(bound['verified_bypasses'][0]['work_order_id'], 'wo-bt')

        # 4. Blind-review depends_on admission gate rejects incompatible upstream (review_attack_validator -> auth_auditor)
        wo_auth = WorkOrder('wo-auth', task_id, 'Plan bypass', ('planned',), 'auth_auditor',
                            status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(wo_auth)
        self.store.append_delivery('del-11', {
            'delivery_id': 'del-11', 'work_order_id': 'wo-auth', 'session_id': 's-auth',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {}, 'artifacts': [],
        })
        bad_prop = ProposedWorkOrder(
            'Replay auth_auditor plan', 'review_attack_validator', 1, ('replayed',),
            depends_on=('wo-auth',), operation='research',
        )
        verdicts = proposal_gate.gate_dependencies(
            self.store, task_id, [proposal_gate.ProposalVerdict(bad_prop, proposal_gate.ACCEPTED, 'ok')],
        )
        self.assertEqual(verdicts[0].disposition, proposal_gate.REJECTED)
        self.assertIn('Incompatible blind-review dependency', verdicts[0].reason)

        # 5. trigger_verdicts.csv auth_scope L0 enum gate
        bad_scope_csv = (
            'result_id,point_id,trigger_result,evidence_ref,status,auth_scope\n'
            'r1,p1,yes_on_target,obs-1,settled,admin_magic\n'
        ).encode('utf-8')
        errs = validate_expert_outputs('review_attack_validator', [
            {'relative_path': 'trigger_report.md', 'content': '# Report\n'},
            {'relative_path': 'trigger_verdicts.csv', 'bytes_data': bad_scope_csv},
        ], self.evidence, task_id)
        self.assertTrue(any('invalid auth_scope' in e for e in errs), errs)

        good_scope_csv = (
            'result_id,point_id,trigger_result,evidence_ref,status,auth_scope\n'
            'r1,p1,yes_on_target,obs-1,settled,authenticated_only\n'
        ).encode('utf-8')
        self.assertEqual(validate_expert_outputs('review_attack_validator', [
            {'relative_path': 'trigger_report.md', 'content': '# Report\n'},
            {'relative_path': 'trigger_verdicts.csv', 'bytes_data': good_scope_csv},
        ], self.evidence, task_id), [])

    # ------------------------------------------------------------------
    # P0-2: correction_basis deadlock fix, Path B/C isolation, auth_scope & reanalyst CSV
    # ------------------------------------------------------------------
    def test_p0_2_correction_basis_refresh_and_repair_candidates_scoping(self):
        task_id = 't-p0-2'
        self._create_task(task_id, goal='Research unauth RCE 0day')
        self.repo.save('lab_environments', task_id, {
            'task_id': task_id, 'status': 'ready', 'generation': 2, 'material_generation': 2,
        }, 0)

        # 1. Task-16 scenario: wo-231 waits on auth_auditor identity gap; create it first so
        # work_results(store, task_id) matches the real persisted state.
        wo_231 = WorkOrder('wo-231', task_id, 'Harvest unauth identity', ('harvest unauth',),
                           'unauth_identity_harvester', status=statuses.WAITING,
                           waiting_for=RUNTIME_PREREQUISITE_WAIT, attempts=1, research_stage='dag:1:identity')
        self.store.create_work_order(wo_231)
        self.store.append_delivery('del-324', {
            'delivery_id': 'del-324', 'work_order_id': 'wo-231', 'session_id': 's-231',
            'attempt': 1, 'disposition': PARTIAL, 'output': {}, 'artifacts': [],
        })
        self.store.append_event(self.ids.mint('evt'), {
            'kind': GAP_RECORDED, 'task_id': task_id, 'work_order_id': 'wo-231',
            'session_id': 's-231', 'attempt': 1, 'request_id': 'del-324',
            'reason': 'Identity gap', 'gaps': [{
                'gap_id': 'identity-acceptance-runtime-gap',
                'condition_kind': 'other_runtime_condition',
                'target_instance_ref': 'inst-1', 'observed_state': 'rejected',
                'criterion_ids': ['harvest unauth'], 'exit_gate_item_ids': [],
                'evidence_refs': ['obs-1'], 'suggested_owner_expert_id': 'auth_auditor',
                'minimum_unlock_condition': 'unauthenticated identity accepted',
            }], 'simulation': True,
        })

        # correction_basis bug: record_plan_problem without related_work_order_ids MUST reset
        # attempts when a new work order completes (not freeze work_ids=[] forever!).
        r1 = {'wo-231': {'status': 'waiting', 'delivery_id': 'del-324'}}
        record_plan_problem(self.store, task_id, 'lead-1', 'repair rejected', r1, 0)
        claim_correction(self.store, task_id, 'lead-2')
        self.assertEqual(current_correction(self.store, task_id)['attempts'], 1)
        wo_new = WorkOrder('wo-new-prog', task_id, 'Progress', ('ok',), 'extractor',
                           status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(wo_new)
        self.store.append_delivery('del-325', {
            'delivery_id': 'del-325', 'work_order_id': 'wo-new-prog', 'session_id': 's-new',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {}, 'artifacts': [],
        })
        self.assertIsNone(current_correction(self.store, task_id))
        r2 = {**r1, 'wo-new-prog': {'status': 'completed', 'delivery_id': 'del-325'}}
        record_plan_problem(self.store, task_id, 'lead-2', 'repair rejected', r2, 0)
        self.assertEqual(current_correction(self.store, task_id)['attempts'], 0)

        # Unrelated deployment_engineer wo-228 (for wo-227)
        wo_228 = WorkOrder('wo-228', task_id, 'Fix policyKey for wo-227', ('fixed',),
                           'deployment_engineer', status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(wo_228)
        self.store.create_session(Session('s-228', 'wo-228', task_id, 'expert', statuses.SESSION_FINISHED))
        self.store.append_delivery('del-327', {
            'delivery_id': 'del-327', 'work_order_id': 'wo-228', 'session_id': 's-228',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {}, 'artifacts': [],
        })
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'runtime_prerequisite_gap_assigned', 'task_id': task_id,
            'gap_id': 'policykey-gap', 'consumer_work_order_id': 'wo-227',
            'request_id': 'del-320', 'resolver_work_order_id': 'wo-228', 'reason': 'fix policyKey',
        })
        self.repo.save('host_tool_calls', 'htc-228', {
            'task_id': task_id, 'work_order_id': 'wo-228', 'session_id': 's-228',
            'call_id': 'c-228', 'name': 'plumb_lab_verify', 'status': 'finished',
            'result': {'status': 'succeeded', 'cleanup_confirmed': True, 'material_generation': 2},
        }, 0)
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'host_tool', 'task_id': task_id, 'work_order_id': 'wo-228',
            'session_id': 's-228', 'call_id': 'c-228', 'tool': 'plumb_lab_verify',
            'evidence_id': 'obs-228', 'simulation': True,
        })

        # Unrelated mainline poc_author wo-227 + review_attack_validator wo-243
        wo_227 = WorkOrder('wo-227', task_id, 'Build RCE PoC', ('poc',), 'poc_author',
                           status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(wo_227)
        self.store.append_delivery('del-330', {
            'delivery_id': 'del-330', 'work_order_id': 'wo-227', 'session_id': 's-227',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {}, 'artifacts': [],
        })
        pos_csv = (
            'result_id,point_id,trigger_result,evidence_ref,status,auth_scope,notes\n'
            'r1,rce-1,yes_on_target,obs-rce,settled,unauthenticated,unauth RCE verified\n'
        ).encode('utf-8')
        self.evidence.put(task_id, 'art-rev-243', pos_csv, kind='artifact')
        wo_243 = WorkOrder('wo-243', task_id, 'Replay RCE', ('replayed',), 'review_attack_validator',
                           status=statuses.COMPLETED, attempts=1, depends_on=('wo-227',))
        self.store.create_work_order(wo_243)
        self.store.append_delivery('del-338', {
            'delivery_id': 'del-338', 'work_order_id': 'wo-243', 'session_id': 's-243',
            'attempt': 1, 'disposition': ACCEPTED, 'material_generation': 2, 'output': {},
            'artifacts': [{'relative_path': 'trigger_verdicts.csv', 'artifact_ref': 'art-rev-243'}],
        })

        # Neither wo-228 nor wo-227+wo-243 may pollute wo-231!
        self.assertEqual(repair_candidates(self.store, task_id, evidence=self.evidence), [])

        # 3. Frozen v5/v6 planning_choices locks runtime_gap_resolutions.maxItems=0 when candidates empty
        lead_sess = Session('lead-v6', '', task_id, 'lead', delivery_contract_version=6)
        self.store.create_session(lead_sess)
        choices = freeze_choices(self.store, lead_sess, evidence=self.evidence)
        self.assertEqual(choices['repair_candidates'], [])
        schema = lead_schema(lead_sess, planning_choices=choices)
        self.assertEqual(schema['properties']['runtime_gap_resolutions']['maxItems'], 0)
        self.assertEqual(schema['properties']['repair_resolutions']['maxItems'], 0)

        # 4. bypass_tester wo-246 reviewed with auth_scope=authenticated_only, invalid auth_scope,
        # or mixed (unauthenticated + authenticated_only) rows MUST NOT unlock unauth wo-231!
        wo_246 = WorkOrder('wo-246', task_id, 'Test admin login', ('verified',), 'bypass_tester',
                           status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(wo_246)
        self.store.append_delivery('del-348', {
            'delivery_id': 'del-348', 'work_order_id': 'wo-246', 'session_id': 's-246',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {}, 'artifacts': [],
        })
        auth_only_csv = (
            'result_id,point_id,trigger_result,evidence_ref,status,auth_scope,notes\n'
            'r1,admin-login,yes_on_target,obs-login,settled,authenticated_only,unauth gap test used admin login\n'
        ).encode('utf-8')
        self.evidence.put(task_id, 'art-rev-authonly', auth_only_csv, kind='artifact')
        wo_rev_246 = WorkOrder('wo-rev-246', task_id, 'Replay bypass', ('replayed',), 'review_attack_validator',
                               status=statuses.COMPLETED, attempts=1, depends_on=('wo-246',))
        self.store.create_work_order(wo_rev_246)
        self.store.append_delivery('del-356', {
            'delivery_id': 'del-356', 'work_order_id': 'wo-rev-246', 'session_id': 's-rev-246',
            'attempt': 1, 'disposition': ACCEPTED, 'material_generation': 2, 'output': {},
            'artifacts': [{'relative_path': 'trigger_verdicts.csv', 'artifact_ref': 'art-rev-authonly'}],
        })
        self.assertEqual(repair_candidates(self.store, task_id, evidence=self.evidence), [])

        invalid_scope_csv = (
            'result_id,point_id,trigger_result,evidence_ref,status,auth_scope,notes\n'
            'r1,p-inv,yes_on_target,obs-inv,settled,admin_magic,unauth bypass\n'
        ).encode('utf-8')
        self.evidence.put(task_id, 'art-rev-invscope', invalid_scope_csv, kind='artifact')
        wo_rev_inv = WorkOrder('wo-rev-inv', task_id, 'Replay invalid scope', ('replayed',), 'review_attack_validator',
                               status=statuses.COMPLETED, attempts=1, depends_on=('wo-246',))
        self.store.create_work_order(wo_rev_inv)
        self.store.append_delivery('del-357', {
            'delivery_id': 'del-357', 'work_order_id': 'wo-rev-inv', 'session_id': 's-rev-inv',
            'attempt': 1, 'disposition': ACCEPTED, 'material_generation': 2, 'output': {},
            'artifacts': [{'relative_path': 'trigger_verdicts.csv', 'artifact_ref': 'art-rev-invscope'}],
        })
        self.assertEqual(repair_candidates(self.store, task_id, evidence=self.evidence), [])

        mixed_scope_csv = (
            'result_id,point_id,trigger_result,evidence_ref,status,auth_scope,notes\n'
            'r1,p-u,yes_on_target,obs-u,settled,unauthenticated,unauth step\n'
            'r2,p-a,yes_on_target,obs-a,settled,authenticated_only,admin step\n'
        ).encode('utf-8')
        self.evidence.put(task_id, 'art-rev-mixed', mixed_scope_csv, kind='artifact')
        wo_rev_mix = WorkOrder('wo-rev-mix', task_id, 'Replay mixed scope', ('replayed',), 'review_attack_validator',
                               status=statuses.COMPLETED, attempts=1, depends_on=('wo-246',))
        self.store.create_work_order(wo_rev_mix)
        self.store.append_delivery('del-358', {
            'delivery_id': 'del-358', 'work_order_id': 'wo-rev-mix', 'session_id': 's-rev-mix',
            'attempt': 1, 'disposition': ACCEPTED, 'material_generation': 2, 'output': {},
            'artifacts': [{'relative_path': 'trigger_verdicts.csv', 'artifact_ref': 'art-rev-mixed'}],
        })
        self.assertEqual(repair_candidates(self.store, task_id, evidence=self.evidence), [])

        # Targeted diagnostic names rejected pair and advises empty runtime_gap_resolutions
        bad_plan = Plan(runtime_gap_resolutions=({
            'work_order_id': 'wo-231', 'request_id': 'del-324', 'gap_id': 'identity-acceptance-runtime-gap',
            'repair_work_order_id': 'wo-246', 'repair_delivery_id': 'del-348', 'reason': 'trying admin login',
        },))
        prob = repair_resolution_problem(
            self.store, task_id, bad_plan,
            {'wo-231': {'status': 'waiting', 'delivery_id': 'del-324'},
             'wo-246': {'status': 'completed', 'delivery_id': 'del-348'}},
            evidence=self.evidence,
        )
        self.assertIn('wo-246/del-348', prob)
        self.assertIn('runtime_gap_resolutions=[]', prob)

        # 5. review_reanalyst CSV verdict: missing disagreement_log.csv and open disagreement BOTH fail closed;
        # clean positive passes AND freeze_choices(..., evidence=self.evidence) surfaces the eligible candidate!
        wo_252 = WorkOrder('wo-252', task_id, 'Unauth bypass plan', ('planned',), 'auth_auditor',
                           status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(wo_252)
        self.store.append_delivery('del-347', {
            'delivery_id': 'del-347', 'work_order_id': 'wo-252', 'session_id': 's-252',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {}, 'artifacts': [],
        })
        re_csv = (
            'item_id,verdict,auth_scope,notes\n'
            'i1,consistent,unauthenticated,verified unauth path from raw code\n'
        ).encode('utf-8')
        self.evidence.put(task_id, 'art-re-idx', re_csv, kind='artifact')
        wo_re0 = WorkOrder('wo-re0', task_id, 'Reanalyze missing disagreement', ('ok',), 'review_reanalyst',
                           status=statuses.COMPLETED, attempts=1, depends_on=('wo-252',))
        self.store.create_work_order(wo_re0)
        self.store.append_delivery('del-359', {
            'delivery_id': 'del-359', 'work_order_id': 'wo-re0', 'session_id': 's-re0',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {},
            'artifacts': [{'relative_path': 'reanalysis_index.csv', 'artifact_ref': 'art-re-idx'}],
        })
        self.assertEqual(repair_candidates(self.store, task_id, evidence=self.evidence), [])

        dis_open = b'item_id,status,notes\ni1,open,major discrepancy\n'
        self.evidence.put(task_id, 'art-dis-open', dis_open, kind='artifact')
        wo_re1 = WorkOrder('wo-re1', task_id, 'Reanalyze', ('ok',), 'review_reanalyst',
                           status=statuses.COMPLETED, attempts=1, depends_on=('wo-252',))
        self.store.create_work_order(wo_re1)
        self.store.append_delivery('del-360', {
            'delivery_id': 'del-360', 'work_order_id': 'wo-re1', 'session_id': 's-re1',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {},
            'artifacts': [
                {'relative_path': 'reanalysis_index.csv', 'artifact_ref': 'art-re-idx'},
                {'relative_path': 'disagreement_log.csv', 'artifact_ref': 'art-dis-open'},
            ],
        })
        self.assertEqual(repair_candidates(self.store, task_id, evidence=self.evidence), [])

        dis_clean = b'item_id,status,notes\n'
        self.evidence.put(task_id, 'art-dis-clean', dis_clean, kind='artifact')
        wo_re2 = WorkOrder('wo-re2', task_id, 'Reanalyze clean', ('ok',), 'review_reanalyst',
                           status=statuses.COMPLETED, attempts=1, depends_on=('wo-252',))
        self.store.create_work_order(wo_re2)
        self.store.append_delivery('del-361', {
            'delivery_id': 'del-361', 'work_order_id': 'wo-re2', 'session_id': 's-re2',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {},
            'artifacts': [
                {'relative_path': 'reanalysis_index.csv', 'artifact_ref': 'art-re-idx'},
                {'relative_path': 'disagreement_log.csv', 'artifact_ref': 'art-dis-clean'},
            ],
        })
        cands = repair_candidates(self.store, task_id, evidence=self.evidence)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]['accepted_candidates'][0]['repair_work_order_id'], 'wo-252')
        lead_sess_after = Session('lead-v6-after', '', task_id, 'lead', delivery_contract_version=6)
        self.store.create_session(lead_sess_after)
        choices_after = freeze_choices(self.store, lead_sess_after, evidence=self.evidence)
        self.assertEqual(len(choices_after['repair_candidates']), 1)
        self.assertEqual(
            choices_after['repair_candidates'][0]['accepted_candidates'][0]['repair_work_order_id'],
            'wo-252',
        )

    # ------------------------------------------------------------------
    # P0-3: Dual-track closure_report vs limited_report isolation
    # ------------------------------------------------------------------
    def test_p0_3_limited_report_never_supersedes_formal_report_bundle(self):
        task_id = 't-p0-3'
        self._create_task(task_id)
        formal_del = self._publish_reviewed_formal_report(task_id, wo_id='wo-248', del_id='del-343')
        self.assertTrue(report_state(self.store, task_id)['reviewed'])
        self.assertEqual(report_state(self.store, task_id)['work_order_id'], 'wo-248')

        # Now blocked-state limited_report runs and publishes through publish_delivery_ports_and_ledger
        req = ensure_request(self.store, self.ids, self.evidence, task_id,
                             'Planning blocked.', purpose=PURPOSE_BLOCKED_SNAPSHOT)
        self.assertIsNotNone(req)
        lim_wo = self.store.load_work_order(req['work_order_id']).record
        self.assertEqual(lim_wo.research_stage, LIMITED_STAGE)
        self.assertIn('outer Delivery JSON envelope', lim_wo.goal)

        lim_ref = 'art-lim-md'
        self.evidence.put(task_id, lim_ref, b'# Limited Snapshot\n', kind='artifact')
        lim_arts = [{'relative_path': 'analysis_report.md', 'artifact_ref': lim_ref, 'bytes': 19}]
        self.store.save_work_order(Stored(replace(lim_wo, status=statuses.COMPLETED, attempts=1),
                                          self.store.load_work_order(lim_wo.work_order_id).revision))
        lim_wo = self.store.load_work_order(lim_wo.work_order_id).record
        self.store.append_delivery('del-364', {
            'delivery_id': 'del-364', 'work_order_id': lim_wo.work_order_id, 'session_id': 'sess-lim',
            'attempt': 1, 'disposition': ACCEPTED, 'reason': 'ok',
            'output': {'artifact_refs': [lim_ref], 'goal_coverage': []}, 'artifacts': lim_arts,
        })
        published = publish_delivery_ports_and_ledger(
            self.store, self.evidence, self.ids, lim_wo, 'sess-lim', 'del-364', lim_arts, provisional=False,
        )
        # Blocked-state limited_report MUST NOT emit PRODUCT_REPORT_BUNDLE or supersede wo-248!
        self.assertEqual(published, [])
        report_pkts = list_packets(self.store, task_id, port_type=PortType.PRODUCT_REPORT_BUNDLE)
        self.assertEqual([p.work_order_id for p in report_pkts], ['wo-248'])
        self.assertEqual(report_state(self.store, task_id)['work_order_id'], 'wo-248')
        self.assertEqual(publication_source_basis(self.store, task_id)['deliveries']['report_writer'], ['del-343'])

        # Settle limited_report -> stage_deliveries exposes BOTH formal and limited reports cleanly
        self.store.append_event(self.ids.mint('evt'), {
            'kind': LIMITED_SETTLED, 'task_id': task_id, 'request_id': req['request_id'],
            'work_order_id': lim_wo.work_order_id, 'delivery_id': 'del-364',
            'review_work_order_id': 'wo-263', 'review_delivery_id': 'del-365',
            'state': 'accepted', 'original_goal_achieved': False, 'simulation': True,
        })
        stages = stage_deliveries(self.store, task_id)
        del_ids = {row['delivery_id'] for row in stages}
        self.assertIn(formal_del['delivery_id'], del_ids)
        self.assertIn('del-364', del_ids)
        # Packaging limited_report with duplicate historical relative_path emits 0 collision noise
        staged_rows = stage_report(self.store, self.evidence, task_id)
        lim_row = next(r for r in staged_rows if r['delivery_id'] == 'del-364')
        self.assertEqual(lim_row['package_issues'], [])

        # Settling a blocked_snapshot MUST NOT block creating a formal host:closure_report on the SAME basis,
        # and a settled host:closure_report displays as accepted_stage_materials (NOT limited_report)!
        t_up = 't-p0-3-upgrade'
        self._create_task(t_up)
        self.store.create_work_order(WorkOrder(
            'wo-src', t_up, 'Extract source', ('done',), 'extractor',
            status=statuses.COMPLETED, attempts=1, research_stage='dag:1:extract',
        ))
        self.store.append_delivery('del-700', {
            'delivery_id': 'del-700', 'work_order_id': 'wo-src', 'session_id': 's-src',
            'attempt': 1, 'disposition': ACCEPTED, 'reason': 'ok', 'output': {'goal_coverage': []}, 'artifacts': [],
        })
        blk_req = ensure_request(self.store, self.ids, self.evidence, t_up,
                                 'Temporary block snapshot.', purpose=PURPOSE_BLOCKED_SNAPSHOT)
        self.assertIsNotNone(blk_req)
        blk_wo = self.store.load_work_order(blk_req['work_order_id']).record
        self.store.save_work_order(Stored(
            replace(blk_wo, status=statuses.COMPLETED, attempts=1),
            self.store.load_work_order(blk_wo.work_order_id).revision,
        ))
        blk_ref = 'art-up-blk'
        self.evidence.put(t_up, blk_ref, b'# Blocked Snapshot\n', kind='artifact')
        self.store.append_delivery('del-701', {
            'delivery_id': 'del-701', 'work_order_id': blk_wo.work_order_id, 'session_id': 's-up-blk',
            'attempt': 1, 'disposition': ACCEPTED, 'reason': 'ok',
            'output': {'artifact_refs': [blk_ref], 'goal_coverage': []},
            'artifacts': [{'relative_path': 'analysis_report.md', 'artifact_ref': blk_ref, 'bytes': 19}],
        })
        self.store.append_event(self.ids.mint('evt'), {
            'kind': LIMITED_SETTLED, 'task_id': t_up, 'request_id': blk_req['request_id'],
            'work_order_id': blk_wo.work_order_id, 'delivery_id': 'del-701',
            'review_work_order_id': 'wo-up-blk-rev', 'review_delivery_id': 'del-702',
            'state': 'accepted', 'original_goal_achieved': False, 'simulation': True,
        })
        # Now request formal closure_report on the exact same basis -> MUST NOT return None!
        cls_req = ensure_request(self.store, self.ids, self.evidence, t_up,
                                 'Formal closure report before goal check.', purpose=PURPOSE_CLOSURE_REPORT)
        self.assertIsNotNone(cls_req)
        cls_wo = self.store.load_work_order(cls_req['work_order_id']).record
        self.assertEqual(cls_wo.research_stage, CLOSURE_STAGE)
        cls_ref = 'art-up-cls'
        self.evidence.put(t_up, cls_ref, b'# Formal Closure Report\n', kind='artifact')
        cls_arts = [{'relative_path': 'analysis_report.md', 'artifact_ref': cls_ref, 'bytes': 24}]
        self.store.save_work_order(Stored(
            replace(cls_wo, status=statuses.COMPLETED, attempts=1),
            self.store.load_work_order(cls_wo.work_order_id).revision,
        ))
        cls_wo = self.store.load_work_order(cls_wo.work_order_id).record
        self.store.create_session(Session('s-up-cls', cls_wo.work_order_id, t_up, 'expert', statuses.SESSION_FINISHED))
        freeze_report_basis(self.store, self.ids, cls_wo,
                            self.store.load_session('s-up-cls').record)
        self.store.append_delivery('del-703', {
            'delivery_id': 'del-703', 'work_order_id': cls_wo.work_order_id, 'session_id': 's-up-cls',
            'attempt': 1, 'disposition': ACCEPTED, 'reason': 'ok',
            'output': {'artifact_refs': [cls_ref], 'goal_coverage': []}, 'artifacts': cls_arts,
        })
        pub_cls = publish_delivery_ports_and_ledger(
            self.store, self.evidence, self.ids, cls_wo, 's-up-cls', 'del-703', cls_arts, provisional=False,
        )
        self.assertTrue(pub_cls)
        self.store.append_event(self.ids.mint('evt'), {
            'kind': LIMITED_SETTLED, 'task_id': t_up, 'request_id': cls_req['request_id'],
            'work_order_id': cls_wo.work_order_id, 'delivery_id': 'del-703',
            'review_work_order_id': 'wo-up-cls-rev', 'review_delivery_id': 'del-704',
            'state': 'accepted', 'original_goal_achieved': False, 'simulation': True,
        })
        up_stages = {row['delivery_id']: row for row in stage_deliveries(self.store, t_up)}
        self.assertEqual(up_stages['del-701']['publication_scope'], 'limited_report')
        self.assertEqual(up_stages['del-703']['publication_scope'], 'accepted_stage_materials')
        self.assertEqual(up_stages['del-703']['title'], '研究报告')

    # ------------------------------------------------------------------
    # P0-4: L0 duplicate guard, exact lineage disambiguation, per-finding isolation & dag_engine
    # ------------------------------------------------------------------
    def test_p0_4_duplicate_chain_l0_guard_exact_lineage_and_dag_engine_non_short_circuit(self):
        task_id = 't-p0-4'
        self._create_task(task_id)

        def _make_chain_files(chain_id: str, family: str = 'deser'):
            csv_bytes = (
                'chain_id,family_id,secondary_families,auth_mode,chain_status,entry_point,'
                'prerequisites,materials_collected,material_usages,final_effect,owner_experts,'
                'step_scripts,evidence_refs,runtime_binding_refs,missing_capability,missing_reason,notes\n'
                f'{chain_id},{family},,unauth_rce,complete,/ep,none,m,u,remote_code_execution,'
                'chain_analyst,exploit.py,obs-1,rt-1,,,ok\n'
            ).encode('utf-8')
            return [
                ('chain_index.csv', csv_bytes),
                ('attack_chain_report.md', f'# Chain {chain_id}\n'.encode('utf-8')),
            ]

        def _make_poc_files(poc_id: str, chain_id: str, payload: bytes):
            sha = hashlib.sha256(payload).hexdigest()
            poc_csv = (
                'poc_id,chain_id,auth_mode,script_path,script_sha256,target_default_port,'
                'cli_signature,stability_result,status,notes\n'
                f'{poc_id},{chain_id},unauth_rce,poc/unauth_rce/{chain_id}/poc.py,{sha},9900,'
                '"poc.py <ip> [cmd]",3_of_3,stable_artifact,ok\n'
            ).encode('utf-8')
            replays = []
            for idx in range(1, 4):
                rref = f'rcpt-{poc_id}-{chain_id}-{idx}'
                self.evidence.put(task_id, rref, json.dumps({
                    'run_id': f'run-{idx}', 'chain_id': chain_id, 'poc_sha256': sha,
                    'success': True, 'environment_fingerprint': 'fp-1', 'command_output': 'uid=0',
                }).encode('utf-8'), kind='artifact')
                replays.append({
                    'run_id': f'run-{idx}', 'chain_id': chain_id, 'poc_sha256': sha,
                    'success': True, 'environment_fingerprint': 'fp-1', 'server_evidence_ref': rref,
                })
            ev_json = json.dumps({
                'poc_id': poc_id, 'chain_id': chain_id, 'auth_mode': 'unauth_rce',
                'poc_sha256': sha, 'stability_result': '3_of_3', 'successful_replays': replays,
            }).encode('utf-8')
            return [
                ('poc_index.csv', poc_csv),
                ('analysis_report.md', b'# PoC\n'),
                (f'poc/unauth_rce/{chain_id}/poc.py', payload),
                (f'poc/unauth_rce/{chain_id}/repro.md', b'# Repro\n'),
                (f'poc/unauth_rce/{chain_id}/evidence.json', ev_json),
            ]

        def _stage_wo(wo_id: str, expert_id: str, port_type: PortType, del_id: str,
                      files: list[tuple[str, bytes]], *, depends_on=(), bound_packets=None):
            wo = WorkOrder(wo_id, task_id, f'Run {expert_id}', ('ok',), expert_id,
                           status=statuses.COMPLETED, attempts=1, depends_on=depends_on)
            self.store.create_work_order(wo)
            sess_id = f'sess-{wo_id}'
            self.store.create_session(Session(sess_id, wo_id, task_id, 'expert', statuses.COMPLETED))
            arts = []
            for i, (rpath, data) in enumerate(files, 1):
                ref = f'{wo_id}-art-{i}'
                self.evidence.put(task_id, ref, data, kind='artifact')
                arts.append({'relative_path': rpath, 'artifact_ref': ref, 'bytes': len(data)})
            if bound_packets is not None:
                self.store.append_event(self.ids.mint('evt'), {
                    'kind': 'session_material_inputs_bound', 'task_id': task_id,
                    'work_order_id': wo_id, 'session_id': sess_id,
                    'selectors': {}, 'slots': bound_packets, 'simulation': True,
                })
            self.store.append_delivery(del_id, {
                'delivery_id': del_id, 'work_order_id': wo_id, 'session_id': sess_id, 'attempt': 1,
                'disposition': ACCEPTED, 'reason': 'ok', 'output': {'goal_coverage': []}, 'artifacts': arts,
            })
            pkt = publish_packet(
                self.store, task_id=task_id, port_type=port_type, producer_expert_id=expert_id,
                work_order_id=wo_id, delivery_id=del_id, session_id=sess_id, artifacts=arts,
            )
            return pkt, arts

        # 1. Stage chain_1 (wo-c1) then test L0 duplicate_active_chain_id rejection on unrelated wo-c2
        pkt_c1, _ = _stage_wo('wo-c1', 'chain_analyst', PortType.ATTACK_CHAIN_SET, 'del-10',
                              _make_chain_files('chain-dup'))
        wo_c2_check = WorkOrder('wo-c2', task_id, 'Dup chain', ('ok',), 'chain_analyst', attempts=1)
        l0_errs = validate_expert_outputs(
            'chain_analyst',
            [{'relative_path': p, 'bytes_data': b} for p, b in _make_chain_files('chain-dup')],
            self.evidence, task_id, store=self.store, work=wo_c2_check,
        )
        self.assertTrue(any('duplicate_active_chain_id' in e for e in l0_errs), l0_errs)
        # depends_on alone MUST NOT waive duplicate_active_chain_id!
        wo_c2_dep = replace(wo_c2_check, depends_on=('wo-c1',))
        dep_errs = validate_expert_outputs(
            'chain_analyst',
            [{'relative_path': p, 'bytes_data': b} for p, b in _make_chain_files('chain-dup')],
            self.evidence, task_id, store=self.store, work=wo_c2_dep,
        )
        self.assertTrue(any('duplicate_active_chain_id' in e for e in dep_errs), dep_errs)
        # A BLOCKED (non-completed) replacement of wo-c1 MUST NOT deactivate wo-c1 for an unrelated third WO!
        self.store.create_work_order(WorkOrder(
            'wo-c1-failed-rep', task_id, 'Failed rep', ('ok',), 'chain_analyst',
            status=statuses.BLOCKED, attempts=1, replacement_of='wo-c1',
        ))
        unrel_errs = validate_expert_outputs(
            'chain_analyst',
            [{'relative_path': p, 'bytes_data': b} for p, b in _make_chain_files('chain-dup')],
            self.evidence, task_id, store=self.store, work=wo_c2_check,
        )
        self.assertTrue(any('duplicate_active_chain_id' in e for e in unrel_errs), unrel_errs)
        # With replacement_of='wo-c1', L0 allows it!
        wo_c2_rep = replace(wo_c2_check, replacement_of='wo-c1')
        self.assertEqual(validate_expert_outputs(
            'chain_analyst',
            [{'relative_path': p, 'bytes_data': b} for p, b in _make_chain_files('chain-dup')],
            self.evidence, task_id, store=self.store, work=wo_c2_rep,
        ), [])

        # 2. Historical duplicate chain_id (wo-c1 & wo-c2) + clean chain (wo-c3) + ambiguous duplicate poc_id
        _stage_wo('wo-c2', 'chain_analyst', PortType.ATTACK_CHAIN_SET, 'del-11', _make_chain_files('chain-dup'))
        pkt_c3, _ = _stage_wo('wo-c3', 'chain_analyst', PortType.ATTACK_CHAIN_SET, 'del-12',
                              _make_chain_files('chain-clean'))
        # Ambiguous duplicate poc_id ('poc-ambig') on 'chain-dup' with identical poc.py bytes -> MUST NOT merge by SHA-256!
        same_poc = b'#!/usr/bin/env python3\nprint("pwn")\n'
        pkt_p1, _ = _stage_wo('wo-p1', 'poc_author', PortType.VERIFIED_EXPLOIT_SET, 'del-20',
                              _make_poc_files('poc-ambig', 'chain-dup', same_poc),
                              bound_packets={'attack_chains': [pkt_c1]})
        pkt_p2, _ = _stage_wo('wo-p2', 'poc_author', PortType.VERIFIED_EXPLOIT_SET, 'del-21',
                              _make_poc_files('poc-ambig', 'chain-dup', same_poc),
                              bound_packets={'attack_chains': [pkt_c1]})
        # Clean PoC on 'chain-clean'
        pkt_p3, _ = _stage_wo('wo-p3', 'poc_author', PortType.VERIFIED_EXPLOIT_SET, 'del-22',
                              _make_poc_files('poc-clean', 'chain-clean', b'print("clean")\n'),
                              bound_packets={'attack_chains': [pkt_c3]})
        # Formal report binds both ambiguous PoCs (still ambiguous!) + clean PoC
        rep_json = json.dumps({'findings': [
            {'poc_id': 'poc-ambig', 'chain_id': 'chain-dup', 'auth_mode': 'unauth_rce',
             'report_path': 'reports/unauth_rce/chain-dup/poc-ambig/analysis_report.md'},
            {'poc_id': 'poc-clean', 'chain_id': 'chain-clean', 'auth_mode': 'unauth_rce',
             'report_path': 'reports/unauth_rce/chain-clean/poc-clean/analysis_report.md'},
        ]}).encode('utf-8')
        _stage_wo('wo-rep', 'report_writer', PortType.PRODUCT_REPORT_BUNDLE, 'del-30', [
            ('analysis_report.md', b'# Overview\n'),
            ('report.json', rep_json),
            ('reports/unauth_rce/chain-dup/poc-ambig/analysis_report.md', b'# Ambig\n'),
            ('reports/unauth_rce/chain-clean/poc-clean/analysis_report.md', b'# Clean\n'),
            ('coverage_limits.csv', b'limit_id,reason\n'),
        ], bound_packets={'verified_exploits': [pkt_p1, pkt_p2, pkt_p3]})

        published = publish_product_findings(store=self.store, evidence=self.evidence, task_id=task_id)
        # Clean chain publishes; ambiguous duplicate PoC is isolated in unpublished_rows (no collateral damage!)
        self.assertEqual(published['finding_count'], 1)
        self.assertEqual(published['findings'][0]['poc_id'], 'poc-clean')
        self.assertEqual(len(published['unpublished_rows']), 1)
        self.assertIn('Duplicate accepted poc_id', published['unpublished_rows'][0]['reason'])

        # 3. dag_engine non-short-circuit: when _publish_task_findings fails on blocked non-registered task,
        # constrained_report STILL materializes and report_publication records failed (not unobserved)!
        task_fail = 't-dag-fail'
        self._create_task(task_fail, status=statuses.BLOCKED)
        from unittest.mock import patch
        with patch('plumb.workflow.dag_engine.publish_product_findings',
                   side_effect=ProductFindingsError('simulated findings failure')):
            publish_dag_final_outputs(store=self.store, evidence=self.evidence, ids=self.ids, task_id=task_fail)
        summary = research_summary(self.store, task_fail)
        self.assertIn('constrained_report', summary)
        self.assertTrue(Path(summary['constrained_report']['report_path']).is_file())
        self.assertEqual(summary['report_publication']['status'], 'failed')
        self.assertIn('simulated findings failure', summary['report_publication']['reason'])

    # ------------------------------------------------------------------
    # P1-1: Narrow-gate exploratory wait Goal arbitration + atomic closure
    # ------------------------------------------------------------------
    def test_p1_1_exploratory_wait_goal_arbitration_and_atomic_closure(self):
        task_id = 't-p1-1'
        self._create_task(task_id, goal='Research unauth RCE 0day',
                          criteria=('produce verified unauth_rce',))
        # Completed mainline PoC + reviewed formal report
        self.evidence.put(task_id, 'art-poc', b'print("rce")\n', kind='artifact')
        wo_poc = WorkOrder('wo-poc', task_id, 'Build PoC', ('poc ready',), 'poc_author',
                           status=statuses.COMPLETED, attempts=1, research_stage='dag:1:exploit')
        self.store.create_work_order(wo_poc)
        self.store.append_delivery('del-10', {
            'delivery_id': 'del-10', 'work_order_id': 'wo-poc', 'session_id': 's-poc',
            'attempt': 1, 'disposition': ACCEPTED, 'reason': 'ok',
            'output': {'artifact_refs': ['art-poc'], 'goal_coverage': []},
            'artifacts': [{'relative_path': 'poc.py', 'artifact_ref': 'art-poc'}],
        })
        publish_packet(self.store, task_id=task_id, port_type=PortType.VERIFIED_EXPLOIT_SET,
                       producer_expert_id='poc_author', work_order_id='wo-poc', delivery_id='del-10',
                       artifacts=[{'relative_path': 'poc.py', 'artifact_ref': 'art-poc'}])

        # Exploratory waiting branch wo-231 (runtime_prerequisite_gap, no eligible repairs)
        wo_231 = WorkOrder('wo-231', task_id, 'Harvest identity', ('harvest unauth',),
                           'unauth_identity_harvester', status=statuses.WAITING,
                           waiting_for=RUNTIME_PREREQUISITE_WAIT, wait_reason='identity gap',
                           attempts=1, research_stage='dag:1:identity')
        self.store.create_work_order(wo_231)
        self.store.append_event(self.ids.mint('evt'), {
            'kind': GAP_RECORDED, 'task_id': task_id, 'work_order_id': 'wo-231',
            'session_id': 's-231', 'attempt': 1, 'request_id': 'del-20',
            'reason': 'identity gap', 'gaps': [{
                'gap_id': 'id-gap', 'condition_kind': 'other_runtime_condition',
                'target_instance_ref': 'inst-1', 'observed_state': 'rejected',
                'criterion_ids': ['harvest unauth'], 'exit_gate_item_ids': [],
                'evidence_refs': ['obs-1'], 'suggested_owner_expert_id': 'auth_auditor',
                'minimum_unlock_condition': 'unauth identity',
            }], 'simulation': True,
        })
        self._publish_reviewed_formal_report(task_id, wo_id='wo-rep', del_id='del-30')

        # Without Lead stop_recommendation=True -> MUST stay blocked from Goal verification!
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'plan', 'task_id': task_id, 'lead_session_id': 'lead-1',
            'stop_recommendation': False, 'rejected': 0, 'work_results': {},
        })
        self.assertFalse(request_verification(self.store, self.ids, task_id, {'experts': []},
                                              evidence=self.evidence))

        # With Lead stop_recommendation=True -> read-only host:goal_verification fires with unresolved_waits!
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'plan', 'task_id': task_id, 'lead_session_id': 'lead-2',
            'stop_recommendation': True, 'rejected': 0, 'work_results': {},
        })
        self.assertTrue(request_verification(self.store, self.ids, task_id, {'experts': []},
                                             evidence=self.evidence))
        req = self.store.list_events(task_id, kinds=(GOAL_REQUESTED,))[-1]
        facts = process_facts(self.store, task_id)
        self.assertEqual(len(facts['unresolved_waits']), 1)
        self.assertEqual(facts['unresolved_waits'][0]['work_order_id'], 'wo-231')
        self.assertEqual(facts['unresolved_waits'][0]['gap_ids'], ['id-gap'])

        # Simulate independent Goal verification passing -> atomic closure of wo-231 + Task COMPLETED!
        gwo_stored = self.store.load_work_order(req['work_order_id'])
        self.store.save_work_order(Stored(
            replace(gwo_stored.record, status=statuses.COMPLETED, attempts=1), gwo_stored.revision,
        ))
        self.store.append_delivery('del-99', {
            'delivery_id': 'del-99', 'work_order_id': req['work_order_id'], 'session_id': 's-goal',
            'attempt': 1, 'disposition': ACCEPTED, 'audit_complete': True, 'reason': 'Goal met.',
            'output': {'goal_coverage': [{
                'criterion_id': 'produce verified unauth_rce', 'verdict': 'met',
                'evidence_ref': ['art-poc'], 'reason': 'Confirmed unauth RCE.',
            }]},
            'artifacts': [],
        })
        self.assertTrue(settle_verification(self.store, self.ids, task_id, evidence=self.evidence))
        self.assertEqual(self.store.load_task(task_id).record.status, statuses.COMPLETED)
        closed_231 = self.store.load_work_order('wo-231').record
        self.assertEqual(closed_231.status, statuses.CANCELLED)
        self.assertEqual(closed_231.waiting_for, '')
        ev = self.store.list_events(task_id, kinds=('exploratory_wait_closed_on_goal_verified',))[-1]
        self.assertEqual(ev['work_order_id'], 'wo-231')
        self.assertFalse(ev['criteria_marked_met'])
        # Post-closure report_state() & goal_summary() MUST remain current and verified,
        # and no lingering pending runtime_prerequisite_gap remains on the completed task!
        from plumb.kernel.runtime_prerequisites import pending_gap_requests
        self.assertEqual(pending_gap_requests(self.store, task_id), {})
        rs = report_state(self.store, task_id)
        self.assertTrue(rs['current'], rs)
        self.assertTrue(rs['reviewed'], rs)
        gs = goal_summary(self.store, task_id)
        self.assertTrue(gs['verified'], gs)
        self.assertTrue(gs['assessment_current'], gs)
        self.assertEqual(gs['open_criteria'], [])
        self.assertEqual(gs['coverage'][0]['verdict'], 'met')
        # Adding new domain work afterwards MUST still invalidate both report_state and goal_summary!
        self.store.create_work_order(WorkOrder(
            'wo-after-new', task_id, 'Later domain work', ('done',), 'extractor',
            status=statuses.PENDING, attempts=0,
        ))
        self.assertFalse(report_state(self.store, task_id)['current'])
        self.assertFalse(goal_summary(self.store, task_id)['assessment_current'])

        # Separate task: if an eligible repair exists in custom self.evidence, exploratory arbitration MUST NOT bypass it!
        t_elig = 't-p1-1-eligible-repair'
        self._create_task(t_elig, goal='Research unauth RCE 0day', criteria=('produce verified unauth_rce',))
        self.repo.save('lab_environments', t_elig, {
            'task_id': t_elig, 'status': 'ready', 'generation': 1, 'material_generation': 1,
        }, 0)
        self.store.create_work_order(WorkOrder(
            'wo-wait-e', t_elig, 'Harvest identity', ('harvest unauth',), 'unauth_identity_harvester',
            status=statuses.WAITING, waiting_for=RUNTIME_PREREQUISITE_WAIT, wait_reason='gap',
            attempts=1, research_stage='dag:1:identity',
        ))
        self.store.append_event(self.ids.mint('evt'), {
            'kind': GAP_RECORDED, 'task_id': t_elig, 'work_order_id': 'wo-wait-e',
            'session_id': 's-wait-e', 'attempt': 1, 'request_id': 'del-501', 'reason': 'gap',
            'gaps': [{
                'gap_id': 'id-gap-e', 'condition_kind': 'other_runtime_condition',
                'target_instance_ref': 'inst-1', 'observed_state': 'rejected',
                'criterion_ids': ['harvest unauth'], 'exit_gate_item_ids': [],
                'evidence_refs': ['obs-1'], 'suggested_owner_expert_id': 'auth_auditor',
                'minimum_unlock_condition': 'unauth identity',
            }], 'simulation': True,
        })
        self.store.create_work_order(WorkOrder(
            'wo-rep-auth', t_elig, 'Unauth bypass plan', ('planned',), 'auth_auditor',
            status=statuses.COMPLETED, attempts=1,
        ))
        self.store.append_delivery('del-502', {
            'delivery_id': 'del-502', 'work_order_id': 'wo-rep-auth', 'session_id': 's-rep-auth',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {}, 'artifacts': [],
        })
        self.evidence.put(t_elig, 'art-e-re', b'item_id,verdict,auth_scope\ni1,consistent,unauthenticated\n', kind='artifact')
        self.evidence.put(t_elig, 'art-e-dis', b'item_id,status\n', kind='artifact')
        self.store.create_work_order(WorkOrder(
            'wo-rev-e', t_elig, 'Reanalyze', ('ok',), 'review_reanalyst',
            status=statuses.COMPLETED, attempts=1, depends_on=('wo-rep-auth',),
        ))
        self.store.append_delivery('del-503', {
            'delivery_id': 'del-503', 'work_order_id': 'wo-rev-e', 'session_id': 's-rev-e',
            'attempt': 1, 'disposition': ACCEPTED, 'output': {},
            'artifacts': [
                {'relative_path': 'reanalysis_index.csv', 'artifact_ref': 'art-e-re'},
                {'relative_path': 'disagreement_log.csv', 'artifact_ref': 'art-e-dis'},
            ],
        })
        self._publish_reviewed_formal_report(t_elig, wo_id='wo-rep-e', del_id='del-500', sess_id='sess-rep-e')
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'plan', 'task_id': t_elig, 'lead_session_id': 'lead-e',
            'stop_recommendation': True, 'rejected': 0, 'work_results': {},
        })
        # Eligible repair exists in custom self.evidence -> MUST block exploratory arbitration!
        self.assertFalse(request_verification(self.store, self.ids, t_elig, {'experts': []},
                                              evidence=self.evidence))

    # ------------------------------------------------------------------
    # P1/P2: coverage, constrained_state peer cleanup, material_ready, delivery_submission, packager
    # ------------------------------------------------------------------
    def test_p1_p2_coverage_cleanup_projection_material_ready_checks_and_packager(self):
        task_id = 't-p1-2'
        self._create_task(task_id, status=statuses.BLOCKED)

        # 1. coverage.py filters CANCELLED and host:limited_report work orders
        self.store.create_work_order(WorkOrder(
            'wo-258', task_id, 'Old limited report', ('c1', 'c2'), 'report_writer',
            status=statuses.CANCELLED, research_stage=LIMITED_STAGE,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-262', task_id, 'Current limited report', ('c3',), 'report_writer',
            status=statuses.COMPLETED, research_stage=LIMITED_STAGE,
        ))
        self.assertEqual(open_criteria(self.store, task_id), [])

        # 2. constrained_state projects peer task node_cleanup_dependency without taking ownership
        self.repo.save('lab_authorizations', task_id, {
            'task_id': task_id, 'node': {'node_id': 'lab-1', 'host': '127.0.0.1', 'port': 22},
        }, 0)
        self.repo.save('lab_operations', 'lab-14433', {
            'operation_id': 'lab-14433', 'task_id': 'task-17', 'work_order_id': 'wo-260',
            'session_id': 'sess-423', 'node_id': 'lab-1', 'resource': ['127.0.0.1', 22],
            'operation': 'run', 'status': 'failed', 'cleanup_confirmed': False,
            'error': 'timed out', 'created_at': 1.0,
        }, 0)
        blk = blocking_state(self.store, task_id)
        peer_blockers = [b for b in blk['current_blockers'] if b['code'] == 'node_cleanup_dependency']
        self.assertEqual(len(peer_blockers), 1)
        self.assertEqual(peer_blockers[0]['owner'], 'peer_task_owner')
        self.assertIn('peer_cleanup_dependency', blk['continuation'])

        # 3. public_summary projects material_ready=True in lead_managed mode when EXTRACTED_TREE accepted
        self.repo.save('lab_environments', task_id, {
            'task_id': task_id, 'stage': 'ready', 'status': 'ready', 'blockers': [],
            'material_ready': False, 'deployment_policy': policy_from_config(),
        }, 0)
        publish_packet(self.store, task_id=task_id, port_type=PortType.EXTRACTED_TREE,
                       producer_expert_id='extractor', work_order_id='wo-ext')
        summary = research_summary(self.store, task_id)
        self.assertTrue(summary['environment']['material_ready'])

        # 4. delivery_submission normalizes protocol_outcome checks to uniform gate check schema
        wo_proto = WorkOrder('wo-proto', task_id, 'Audit', ('c1',), 'vuln_route_bypass', attempts=1)
        self.store.create_work_order(wo_proto)
        sess_proto = Session('sess-proto', 'wo-proto', task_id, 'expert', statuses.RUNNING,
                             delivery_contract_version=2, logical_delivery_id='sess-proto', delivery_round=1)
        self.store.create_session(sess_proto)
        out = protocol_outcome(
            self.store, self.evidence, sess_proto,
            SessionResult(task_id=task_id, output={'bad': True}, usage=UsageRecord()),
            ({'path': '$.e evidence_refs', 'code': 'additionalProperties', 'message': 'unexpected key'},),
            None,
        )
        self.assertEqual(out.disposition, BLOCKED)
        self.assertEqual(out.checks[0]['gate_id'], 'delivery_protocol')
        self.assertEqual(out.checks[0]['verdict'], 'unmet')
        self.assertEqual(out.checks[0]['item_id'], '$.e evidence_refs')

        # 5. prerequisites._restored_tree_guidance advises consuming existing RestoredSourceTree
        publish_packet(self.store, task_id=task_id, port_type=PortType.RESTORED_SOURCE_TREE,
                       producer_expert_id='code_restorer', work_order_id='wo-cr',
                       summary_meta={'source_root_abs': '/srv/lab/restored/src'})
        guidance = PrerequisiteService._restored_tree_guidance(self.store, wo_proto, 'cfr')
        self.assertIn('/srv/lab/restored/src', guidance)
        self.assertIn('RestoredSourceTree', guidance)


if __name__ == '__main__':
    unittest.main()
