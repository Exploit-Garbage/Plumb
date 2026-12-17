"""Comprehensive systemic regression suite for task-6 root causes and Stage 3-10 resilience fixes.

Covers all 12 converged workstreams (WS-1 .. WS-12):
1. WS-1: ``partial`` and ``not_applicable`` exit-gate verdicts across ``external_input_correction``,
   ``external_input``, ``runtime_prerequisites``, and ``host_waits`` (fixing ``del-68`` false
   ``external_input_met_association`` with empty ``retained``/``basis``).
2. WS-2: ``local_format_continuation_pending`` protecting tool-free ``format_repair``,
   ``author_correction``, and ``wait_classification`` turns from ``prerequisite_blocked``
   overwrites in ``scheduling.refresh_dependencies``, ``environment_dispatch``, and ``KernelLoop``.
3. WS-3: v2 ``materialized_readonly_tree`` (``extracted_root_abs``) support in
   ``prerequisite_admission`` and ``preparation_runner._bulk_archive_members`` (``cfr_batch`` on
   directories) + v2 ``session_prompt`` guidance.
4. WS-4: ``capability_missing`` blocker taxonomy (``blocker_scope="controller_config"``,
   ``repairable_by_expert=False``, ``optional_for_degraded_progress=True``), non-poisoning
   optional decompiler prerequisites on ``code_restorer``, and ``gate_dependencies`` rejection of
   misrouted ``env_doctor`` orders for local controller ``plumb.json`` absences.
5. WS-5: ``parallel_restore.py`` full ``--input-root`` denominator preservation, JAR non-media
   resource extraction + ``javap`` disassembly fallback (counted honestly in ``unresolved``),
   Case A ``restoration_partial_closure_contradiction`` lab-rework feedback (``280/280/0/0`` +
   ``status="partial"``), and Case B ``accepted_with_gaps`` (``1297/280/1017/0`` + ``partial`` +
   ``goal_coverage=unresolved`` + ``prereq-35``) end-to-end ``ACCEPTED`` unlocking.
6. WS-6: ``PortBus`` and ``PortMounter`` graceful fallback onto ``EXTRACTED_TREE`` when
   ``code_restorer`` is terminally blocked with 0 ``RestoredSourceTree`` packets.
7. WS-7: Dual-machine (macOS controller + remote Linux ECS) ``ToolArgumentError`` guard against
   passing local controller ``session_dir`` as remote SSH ``cwd``/``path`` (``lab-2126``), and
   preventing false ``source_readable`` tagging from truncated ``evidence_refs`` stdout.
8. WS-8 & WS-9: ``8dd340e`` Stage 5 ``vuln_*`` specialist progression without forcing
   ``free_auditor``, ``report_compliance`` 6+12 section alignment, and PortBus ``vuln_*``
   replacement work-order protection against legacy ``accepted-archive/v1`` poisoning.
9. WS-10: ``emit_chain_delivery.py`` ``chains.json`` ``vuln_keys`` preservation,
   ``product_findings`` ``plumb_lab_run`` ``host-observation-*`` replay receipts (with ``ev:``
   normalization), PortBus ``depends_on`` tie-breaking, and Stage 8/10 L0 ``port_gate`` checks.
10. WS-11 & WS-12: Deterministic 6-section constrained report + ``continuation_contract.json`` on
    blocked ``/goal`` PortBus tasks (when ``registration() is None``), ``plumb.json`` hot-reload +
    ``capability_missing`` reconciliation on ``/continue``, ``port_bindings`` preservation on
    replacements, and bounded expert ``idle_timeout_s`` / ``timeout_s``.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from plumb.adapters import preparation_runner
from plumb.contracts.budget import Budget
from plumb.contracts.delivery import (
    COMPLETE_EXIT_GATE_VERDICTS,
    INCOMPLETE_EXIT_GATE_VERDICTS,
    Delivery,
)
from plumb.contracts.io_registry import PortType
from plumb.contracts.lab import LabAuthorization
from plumb.contracts.plan import ProposedWorkOrder
from plumb.kernel import IdSequencer, KernelStore, gates, statuses
from plumb.kernel.environment_dispatch import dispatch_block_reason, dispatch_ready
from plumb.kernel.expert_policy import bind_exit_gate
from plumb.kernel.external_input import request_outcome
from plumb.kernel.external_input_correction import request_diagnostics
from plumb.kernel.format_recovery import FORMATS, local_format_continuation_pending
from plumb.kernel.host_waits import wait_outcome
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.port_bus import (
    build_planner_view,
    publish_packet,
    resolve_inputs_for_expert,
)
from plumb.kernel.port_gate import (
    extract_packet_capabilities_and_meta,
    validate_expert_outputs,
)
from plumb.kernel.port_mounter import mount_port_inputs
from plumb.kernel.prerequisite_handoff import judge_prerequisite_handoff
from plumb.kernel.product_findings import (
    _validate_replay_evidence,
    publish_product_findings,
)
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.replacement_failures import (
    materialize_operator_research_replacements,
    materialize_runtime_replacements,
)
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.runtime_prerequisites import gap_request_outcome
from plumb.kernel.scheduling import refresh_dependencies
from plumb.kernel.session_requests import (
    DEFAULT_EXPERT_IDLE_TIMEOUT_S,
    DEFAULT_EXPERT_TIMEOUT_S,
    DEFAULT_FORMAT_REPAIR_IDLE_TIMEOUT_S,
    DEFAULT_FORMAT_REPAIR_TIMEOUT_S,
    _request_idle_timeout,
    _request_timeout,
)
from plumb.kernel.store import Stored
from plumb.kernel.work_replacement import inherit_replacement
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service import prerequisite_admission
from plumb.service.prerequisite_inline import schedule_inline_recovery
from plumb.service.prerequisites import PrerequisiteService
from plumb.service.public_summary import research_summary
from plumb.service.tool_runtime import HostTools
from plumb.contracts.tool_errors import ToolArgumentError
from plumb.workflow import prerequisites as wf_prereq
from plumb.workflow.conductor.gate import ProposalVerdict, ACCEPTED as PLAN_ACCEPTED, gate_dependencies
from plumb.workflow.dag_engine import ensure_task_port_bus, publish_dag_final_outputs, registration


KB_ROOT = Path(__file__).resolve().parents[1] / 'src' / 'plumb' / 'modules' / 'knowledge' / 'content'
RESTORE_SCRIPT = KB_ROOT / 'experts' / 'code_restorer' / 'scripts' / 'parallel_restore.py'
CHAIN_SCRIPT = KB_ROOT / 'experts' / 'chain_analyst' / 'scripts' / 'emit_chain_delivery.py'


class Task6SystemicResilienceFixesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = Repository(self.tmp / 'plumb.db')
        self.store = KernelStore(self.repo)
        self.sessions_root = self.store.sessions_root
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        self.evidence = EvidenceStore(self.tmp / 'evidence')
        self.ids = IdSequencer()

    def _create_task(self, task_id: str = 'task-6', *, port_bus: bool = True) -> Task:
        task = Task(
            task_id,
            'akana',
            '远程目录: /home/product/akana-api-platform。目标：研究产出未授权rce0day',
            'authorized-lab',
            'simulation_only',
            status=statuses.RUNNING,
            budget=Budget(rounds=60, tokens=10_000_000, wall_clock_s=14400.0, cost_usd=100.0),
        )
        self.store.create_task(task)
        self.store.save_budget(task_id, BudgetLedger().as_dict(), 0)
        bind_research_contract(self.store, task, now=100.0)
        if port_bus:
            ensure_task_port_bus(self.store, self.evidence, self.ids, task_id)
        return task

    # ------------------------------------------------------------------
    # WS-1: Valid partial / not_applicable exit-gate verdicts across all 4 wait validators
    # ------------------------------------------------------------------
    def test_01_partial_and_not_applicable_exit_gate_verdicts_across_all_wait_validators(self) -> None:
        self.assertEqual(INCOMPLETE_EXIT_GATE_VERDICTS, ('unmet', 'unresolved', 'partial'))
        self.assertEqual(COMPLETE_EXIT_GATE_VERDICTS, ('met', 'not_applicable'))

        self._create_task('task-ws1')
        self.evidence.put('task-ws1', 'host-observation-1', b'{"ok": true}', kind='observation')
        wo = WorkOrder(
            work_order_id='wo-41',
            task_id='task-ws1',
            goal='Verify recovery toolchain',
            acceptance=('Verify CFR toolchain availability.',),
            expert_id='env_doctor',
            research_stage='lab:compatibility',
            expert_exit_gate={
                'id': 'gate-env_doctor',
                'items': [
                    {'id': 'g1', 'assert': 'scope ok', 'check_kind': 'manual'},
                    {'id': 'g3', 'assert': 'two smoke runs', 'check_kind': 'manual'},
                    {'id': 'g4', 'assert': 'plan intact', 'check_kind': 'manual'},
                ],
            },
        )
        self.store.create_work_order(wo)
        sess = Session(
            'sess-69', 'wo-41', 'task-ws1', 'expert',
            delivery_contract_version=3,
            acceptance_items=({'id': 'Verify CFR toolchain availability.', 'text': 'Verify CFR toolchain availability.'},),
        )
        self.store.create_session(sess)

        # del-68 shape: g3 marked 'partial' -> NO false external_input_met_association!
        raw_del68 = {
            'work_order_id': 'wo-41',
            'status': 'partial',
            'findings': [],
            'goal_coverage': [{
                'criterion_id': 'Verify CFR toolchain availability.',
                'verdict': 'unresolved',
                'evidence_ref': ['host-observation-1'],
                'reason': 'CFR 0.152 unconfigured on controller.',
            }],
            'open_items': ['Configure preparation_tools.cfr 0.152'],
            'evidence_produced': [],
            'material_dependencies': [],
            'exit_gate_coverage': [
                {'item_id': 'g1', 'verdict': 'met', 'evidence_refs': ['host-observation-1'], 'artifact_paths': [], 'reason': 'ok'},
                {'item_id': 'g3', 'verdict': 'partial', 'evidence_refs': ['host-observation-1'], 'artifact_paths': [], 'reason': 'native ok, cfr missing'},
                {'item_id': 'g4', 'verdict': 'not_applicable', 'evidence_refs': [], 'artifact_paths': [], 'reason': 'no recipe'},
            ],
            'artifacts': [],
            'artifact_refs': [],
            'external_input_requests': [{
                'criterion_ids': ['Verify CFR toolchain availability.'],
                'exit_gate_item_ids': ['g3'],
                'reason': 'Missing preparation_tools.cfr',
                'required_input': 'Admin configure preparation_tools.cfr 0.152',
                'evidence_refs': ['host-observation-1'],
            }],
            'runtime_prerequisite_gaps': [],
        }
        self.assertEqual(request_diagnostics(wo, sess, raw_del68), ())

        # Downstream external_input.request_outcome ALSO accepts 'partial' exit item g3!
        del68 = Delivery.from_dict(raw_del68)
        base_outcome = gates.GateOutcome(
            gates.PARTIAL,
            'incomplete',
            checks=({'gate_id': 'gate-env_doctor', 'item_id': 'g3', 'verdict': 'unmet', 'reason': 'partial'},),
        )
        ext_out = request_outcome(del68, wo, self.evidence, 'task-ws1', base_outcome)
        self.assertEqual(ext_out.disposition, gates.PARTIAL)
        self.assertEqual(len(ext_out.external_input_requests), 1)

        # runtime_prerequisites.gap_request_outcome ALSO accepts 'partial' exit item g3!
        raw_gap = {
            **raw_del68,
            'external_input_requests': [],
            'runtime_prerequisite_gaps': [{
                'gap_id': 'gap-1',
                'condition_kind': 'missing_listener',
                'target_instance_ref': 'akana:7900',
                'observed_state': 'port down',
                'criterion_ids': ['Verify CFR toolchain availability.'],
                'exit_gate_item_ids': ['g3'],
                'evidence_refs': ['host-observation-1'],
                'suggested_owner_expert_id': 'deployment_engineer',
                'minimum_unlock_condition': 'start listener',
            }],
        }
        gap_out = gap_request_outcome(Delivery.from_dict(raw_gap), wo, self.evidence, 'task-ws1', base_outcome)
        self.assertEqual(gap_out.disposition, gates.PARTIAL)
        self.assertEqual(len(gap_out.runtime_prerequisite_gaps), 1)

        # Citing 'not_applicable' g4 alongside 'partial' g3 populates non-empty basis!
        raw_with_na = {
            **raw_del68,
            'external_input_requests': [{
                **raw_del68['external_input_requests'][0],
                'exit_gate_item_ids': ['g3', 'g4'],
            }],
        }
        diags = request_diagnostics(wo, sess, raw_with_na)
        self.assertEqual(len(diags), 1)
        self.assertEqual(diags[0]['retained'], ['g3'])
        self.assertEqual(diags[0]['basis'][0]['verdict'], 'not_applicable')

    # ------------------------------------------------------------------
    # WS-2: Pending local format / author correction not starved by prerequisite_blocked
    # ------------------------------------------------------------------
    def test_02_pending_local_format_and_author_correction_not_starved_by_prerequisite_blocked(self) -> None:
        self._create_task('task-ws2')
        self.store.append_decision('op-approve-ws2', {
            'by': 'operator', 'task_id': 'task-ws2', 'disposition': 'approved',
        })
        self.store.append_event(self.ids.mint('plan'), {
            'kind': 'plan', 'task_id': 'task-ws2', 'lead_session_id': 'lead-ws2',
            'planning_inputs': [], 'operator_note_count': 0, 'review_only': False,
        })
        # Bump lab_environments generation so pending_inputs() is non-empty for runtime-sensitive work
        self.store._repo.save('lab_environments', 'task-ws2', {
            'task_id': 'task-ws2', 'status': 'ready', 'generation': 2, 'material_ready': True,
        }, 0)
        wo = WorkOrder(
            work_order_id='wo-41',
            task_id='task-ws2',
            goal='Check env',
            acceptance=('Verify env.',),
            expert_id='env_doctor',
            status=statuses.PENDING,
            waiting_for='format_repair',
        )
        self.store.create_work_order(wo)
        # Attach a hard-blocked prerequisite on wo-41
        self.store._repo.save('prerequisite_requests', 'prereq-37', {
            'request_id': 'prereq-37',
            'task_id': 'task-ws2',
            'consumer_work_order_id': 'wo-41',
            'consumer_criterion_ids': ['Verify env.'],
            'producer_work_order_id': '',
            'shared_operation_id': 'lab-1',
            'action_kind': 'disk',
            'source_scope': ['/home/product'],
            'capabilities': [],
            'status': 'blocked',
            'blocker_code': 'preparation_failed',
            'resume_condition': 'fix disk',
            'reason': 'disk check',
            'input_material_generation': 0,
            'environment_mutation_epoch': 0,
        }, 0)
        # Register a pending tool-free author_correction
        self.store._repo.save(FORMATS, 'ldel-1', {
            'logical_delivery_id': 'ldel-1',
            'work_order_id': 'wo-41',
            'delivery_round': 1,
            'mode': 'author_correction',
            'state': 'pending',
            'format_revision': 0,
            'max_repairs': 10,
            'diagnostics': [],
            'reason': 'fix association',
        }, 0)

        self.assertTrue(local_format_continuation_pending(self.store, wo))
        self.assertEqual(dispatch_block_reason(self.store, wo), '')
        self.assertTrue(dispatch_ready(self.store, wo))

        refresh_dependencies(self.store, 'task-ws2')
        after = self.store.load_work_order('wo-41').record
        self.assertEqual(after.status, statuses.PENDING)
        self.assertEqual(after.waiting_for, 'format_repair')

        from plumb.kernel.research_admission import research_wait_refusal
        from plumb.kernel.session_context import prepare_context
        from plumb.workflow.conductor.impact import dispatch_guard, pending_inputs

        self.assertTrue(bool(pending_inputs(self.store, 'task-ws2', now=101.0)))
        self.assertTrue(dispatch_guard(self.store, after, now=101.0))
        self.assertIsNone(research_wait_refusal(self.store, after, now=101.0))
        self.assertEqual(prepare_context(after, self.store, self.evidence, self.tmp / 'rep-ctx'), '')

    # ------------------------------------------------------------------
    # WS-3: v2 materialized_readonly_tree prerequisite admission & cfr_batch on directory
    # ------------------------------------------------------------------
    def test_03_v2_materialized_readonly_tree_prerequisite_admission_and_cfr_batch_dir(self) -> None:
        self._create_task('task-ws3')
        lab_grant = LabAuthorization(
            task_id='task-ws3',
            node={'node_id': 'lab', 'transport': 'ssh', 'remote_root': '/home/product', 'product_dir': '/home/product/akana'},
            local_roots=(),
            remote_paths=('/home/product/akana',),
            allow_setup=True,
            owner='grant1234567',
        )
        workdir = lab_grant.workdir
        tree_root = f'{workdir}/sessions/sess-67/out/extracted_tree'
        jar_member = f'{tree_root}/lib/core.jar'

        self.store._repo.save('lab_authorizations', 'task-ws3', lab_grant.as_dict(), 0)

        ext_wo = WorkOrder('wo-39', 'task-ws3', 'Extract target', ('Deliver extraction_location.json.',),
                           'extractor', status=statuses.COMPLETED, attempts=1)
        self.store.create_work_order(ext_wo)
        ext_sess = Session('sess-67', 'wo-39', 'task-ws3', 'expert', status=statuses.SESSION_FINISHED)
        self.store.create_session(ext_sess)

        self.evidence.put('task-ws3', 'host-observation-ext', b'{"ok": true}', kind='observation')
        v2_loc = json.dumps({
            'version': 2,
            'kind': 'host_extracted_tree',
            'mode': 'materialized_readonly_tree',
            'extracted_root_abs': tree_root,
            'read_only': True,
            'file_count': 42,
            'extension_counts': {'.jar': 10, '.xml': 32},
            'detected_stacks': ['java', 'jar'],
            'source_ref': 'container:akana',
            'evidence_refs': ['host-observation-ext'],
        }).encode('utf-8')
        self.evidence.put('task-ws3', 'art-ext-v2', v2_loc, kind='artifact')
        self.store._repo.save('deliveries', 'del-66', {
            'delivery_id': 'del-66',
            'task_id': 'task-ws3',
            'work_order_id': 'wo-39',
            'session_id': 'sess-67',
            'attempt': 1,
            'disposition': 'accepted',
            'accepted': True,
            'reason': 'accepted',
            'output': {
                'work_order_id': 'wo-39',
                'status': 'complete',
                'goal_coverage': [{
                    'criterion_id': 'Deliver extraction_location.json.',
                    'verdict': 'met',
                    'evidence_ref': ['host-observation-ext'],
                    'reason': 'done',
                }],
            },
            'artifacts': [{
                'relative_path': 'extraction_location.json',
                'artifact_ref': 'art-ext-v2',
                'bytes': len(v2_loc),
                'evidence_refs': ['host-observation-ext'],
            }],
        }, 0)

        # Record a regular directory inspection (NO ZIP/TAR material.source_identity!)
        obs_payload = {
            'name': 'plumb_lab_inspect',
            'arguments': {'path': f'{tree_root}/lib'},
            'result': {'status': 'succeeded', 'inspection': {'entries': [{'name': 'core.jar'}]}},
        }
        self.evidence.put('task-ws3', 'host-observation-501', json.dumps(obs_payload).encode('utf-8'), kind='observation')
        self.store._repo.save('host_tool_calls', 'sess-68/call-1', {
            'task_id': 'task-ws3',
            'work_order_id': 'wo-40',
            'session_id': 'sess-68',
            'call_id': 'call-1',
            'name': 'plumb_lab_inspect',
            'arguments': {'path': f'{tree_root}/lib'},
            'status': 'finished',
            'environment_generation': 0,
            'result': {'status': 'succeeded', 'host_observation_id': 'host-observation-501',
                       'evidence_ids': ['host-observation-501'],
                       'inspection': {'entries': [{'name': 'core.jar'}]}},
        }, 0)

        consumer = WorkOrder('wo-40', 'task-ws3', 'Restore code', ('Deliver location.json.',),
                             'code_restorer', operation='research')
        self.store.create_work_order(consumer)

        admitted, grant = prerequisite_admission.admit(
            self.store, self.evidence, 'task-ws3', consumer,
            {
                'criterion_ids': ['Deliver location.json.'],
                'source_refs': ['host-observation-501'],
                'action_kind': 'cfr',
                'parameters': {'path': jar_member, 'member': 'com/akana/Main.class'},
                'reason': 'decompile main class',
            },
        )
        self.assertTrue(admitted['authorized_task_source'])
        self.assertEqual(admitted['authorized_handoff_root'], tree_root)
        self.assertEqual(
            prerequisite_admission.source_root(grant, admitted, task_source_authorized=True),
            tree_root,
        )

        # Also verify preparation_runner._bulk_archive_members works directly on a v2 directory!
        local_tree = self.tmp / 'v2_extracted_tree'
        (local_tree / 'lib').mkdir(parents=True)
        sample_jar = local_tree / 'lib' / 'core.jar'
        with zipfile.ZipFile(sample_jar, 'w') as zf:
            zf.writestr('com/akana/Main.class', b'\xca\xfe\xba\xbe\x00\x00\x00\x34')
        staged = preparation_runner._bulk_archive_members(
            local_tree, ['lib/core.jar'], self.tmp / 'cfr_stage',
        )
        self.assertIn('lib/core.jar', staged)
        self.assertEqual(staged['lib/core.jar']['class_files'], 1)

    # ------------------------------------------------------------------
    # WS-4: capability_missing taxonomy, non-poisoning optional CFR, and env_doctor guard
    # ------------------------------------------------------------------
    def test_04_optional_cfr_capability_missing_taxonomy_non_poisoning_and_env_doctor_guard(self) -> None:
        self._create_task('task-ws4')
        lab_grant4 = LabAuthorization(
            task_id='task-ws4',
            node={'node_id': 'lab', 'transport': 'ssh', 'remote_root': '/home/product', 'product_dir': '/home/product/akana'},
            local_roots=(),
            remote_paths=('/home/product/akana',),
            allow_setup=True,
            owner='grant4444444',
        )
        self.store._repo.save('lab_authorizations', 'task-ws4', lab_grant4.as_dict(), 0)
        self.evidence.put('task-ws4', 'host-obs-rc', b'{"ok": true}', kind='observation')
        self.store._repo.save('host_tool_calls', 'sess-40/c1', {
            'task_id': 'task-ws4',
            'work_order_id': 'wo-40',
            'session_id': 'sess-40',
            'call_id': 'c1',
            'name': 'plumb_lab_inspect',
            'arguments': {'path': '/home/product/akana/RunScript.class'},
            'status': 'finished',
            'environment_generation': 0,
            'result': {'status': 'succeeded', 'host_observation_id': 'host-obs-rc',
                       'evidence_ids': ['host-obs-rc'], 'inspection': {}},
        }, 0)

        wo40 = WorkOrder('wo-40', 'task-ws4', 'Restore code', ('Deliver location.json.',),
                         'code_restorer', operation='research')
        self.store.create_work_order(wo40)

        svc = PrerequisiteService(self.store, self.ids, self.evidence, lab=None, trusted_tools=lambda _n: {})
        reply = svc.request('task-ws4', wo40, {
            'criterion_ids': ['Deliver location.json.'],
            'source_refs': ['host-obs-rc'],
            'action_kind': 'cfr',
            'parameters': {'path': '/home/product/akana/RunScript.class'},
            'reason': 'probe cfr',
        })
        prereq = reply['prerequisite']
        self.assertEqual(prereq['status'], 'blocked')
        self.assertEqual(prereq['blocker_code'], 'capability_missing')
        self.assertEqual(prereq['blocker_scope'], 'controller_config')
        self.assertFalse(prereq['repairable_by_expert'])
        self.assertTrue(prereq['optional_for_degraded_progress'])

        # Exploratory CFR capability_missing must NOT poison wo-40 into prerequisite_blocked!
        self.assertEqual(wf_prereq.consumer_block_reason(self.store, wo40), '')
        self.assertEqual(wf_prereq.terminal_block_reason(self.store, wo40), '')
        refresh_dependencies(self.store, 'task-ws4')
        self.assertEqual(self.store.load_work_order('wo-40').record.status, statuses.PENDING)

        # Lead proposing env_doctor to "fix CFR toolchain" is rejected immediately!
        env_prop = ProposedWorkOrder(
            profile_id='env_doctor',
            goal='补齐并验证受信任的恢复工具链 CFR 0.152',
            priority=1,
            acceptance=('验证 preparation_tools.cfr 可用。',),
            operation='research',
        )
        verdicts = gate_dependencies(
            self.store, 'task-ws4',
            [ProposalVerdict(env_prop, PLAN_ACCEPTED, 'ok')],
        )
        self.assertEqual(verdicts[0].disposition, 'rejected')
        self.assertIn('Controller-config env_doctor rejected', verdicts[0].reason)

    # ------------------------------------------------------------------
    # WS-5: parallel_restore.py denominator + fallback & Case A contradiction vs Case B accepted_with_gaps
    # ------------------------------------------------------------------
    def test_05_parallel_restore_full_denominator_fallback_and_partial_contradiction_vs_accepted_with_gaps(self) -> None:
        in_root = self.tmp / 'extracted_tree'
        in_root.mkdir()
        pyc_file = in_root / 'helper.pyc'
        pyc_file.write_bytes(b'\x42\x0d\x0d\x0a' + b'PYC_PAYLOAD')
        unlisted_jar = in_root / 'akana-core.jar'
        with zipfile.ZipFile(unlisted_jar, 'w') as zf:
            zf.writestr('WEB-INF/web.xml', '<web-app><servlet-name>Admin</servlet-name></web-app>')
            zf.writestr('com/akana/Core.class', b'\xca\xfe\xba\xbe\x00\x00\x00\x34')

        carrier_list = self.tmp / 'subset_carriers.txt'
        carrier_list.write_text(f'{pyc_file}\n', encoding='utf-8')
        mock_dec = self.tmp / 'mock_pyc_dec.py'
        mock_dec.write_text(
            'import pathlib, sys\n'
            'out = pathlib.Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)\n'
            '(out / "helper.py").write_text("x = 1\\n", encoding="utf-8")\n',
            encoding='utf-8',
        )
        out_dir = self.tmp / 'restored_code' / 'akana'
        loc_path = out_dir / 'location.json'
        proc = subprocess.run(
            [
                sys.executable, str(RESTORE_SCRIPT),
                '--carrier-list', str(carrier_list),
                '--input-root', str(in_root),
                '--out-dir', str(out_dir),
                '--artifact-id', 'akana',
                '--cmd-template', f'{sys.executable} {mock_dec} {{input}} {{output}}',
                '--no-auto-discover',
                '--location', str(loc_path),
            ],
            capture_output=True, text=True, check=True,
        )
        res = json.loads(proc.stdout)
        loc_doc = json.loads(loc_path.read_text(encoding='utf-8'))
        # Unlisted akana-core.jar was NOT dropped! primary=2, restored=1, unresolved=1!
        self.assertEqual(loc_doc['carrier_closure']['primary_code_carrier_count'], 2)
        self.assertEqual(loc_doc['carrier_closure']['restored_primary_carrier_count'], 1)
        self.assertEqual(loc_doc['carrier_closure']['unresolved_primary_carrier_count'], 1)
        # And WEB-INF/web.xml inside unlisted akana-core.jar was extracted into resources/!
        self.assertEqual(loc_doc['resource_extracted_carrier_count'], 1)
        self.assertGreaterEqual(loc_doc['already_readable_source_count'], 1)
        self.assertTrue(any(p.name == 'web.xml' for p in (out_dir / 'src').rglob('web.xml')))
        _ = res

        # Case A: 280/280/0/0 location.json + Delivery.status='partial' -> contradiction diagnostic!
        self._create_task('task-ws5')
        self.evidence.put('task-ws5', 'obs-r1', b'{"ok": true}', kind='observation')
        wo_res = bind_exit_gate(
            WorkOrder('wo-res', 'task-ws5', 'Restore carriers', ('Deliver location.json.',),
                      'code_restorer', operation='research'),
            {'exit_gate': {'id': 'gate-cr', 'items': [{'id': 'g8', 'assert': 'v3', 'check_kind': 'manual'}]}},
            store=self.store, evidence=self.evidence,
        )
        self.store.create_work_order(wo_res)

        lying_loc = json.dumps({
            'coverage_contract': 'restoration-coverage/v3',
            'artifact_id': 'akana',
            'source_root_abs': '/home/product/restored/src',
            'carrier_closure': {
                'primary_code_carrier_count': 280,
                'restored_primary_carrier_count': 280,
                'unresolved_primary_carrier_count': 0,
                'unknown_code_carrier_count': 0,
            },
        }).encode('utf-8')
        self.evidence.put('task-ws5', 'art-lying', lying_loc, kind='artifact')
        del_contradictory = Delivery.from_dict({
            'work_order_id': 'wo-res',
            'status': 'partial',
            'findings': [],
            'goal_coverage': [{
                'criterion_id': 'Deliver location.json.',
                'verdict': 'unresolved',
                'evidence_ref': ['obs-r1'],
                'reason': '961 JARs unrestored',
            }],
            'open_items': ['961 JARs and 56 .so unrestored'],
            'evidence_produced': [],
            'material_dependencies': [],
            'exit_gate_coverage': [],
            'artifacts': [],
            'artifact_refs': ['art-lying'],
            'external_input_requests': [],
            'runtime_prerequisite_gaps': [],
        })
        out_a = gates.gate_delivery(
            del_contradictory, wo_res.acceptance, self.evidence, 'task-ws5', BudgetLedger(),
            expected_work_order_id='wo-res',
            work_order=wo_res,
            artifacts=[{
                'relative_path': 'restored_code/akana/location.json',
                'artifact_ref': 'art-lying',
                'bytes': len(lying_loc),
                'media_type': 'application/json',
                'evidence_refs': ['obs-r1'],
            }],
            store=self.store,
        )
        self.assertEqual(out_a.disposition, gates.PARTIAL)
        self.assertIn('restoration_partial_closure_contradiction', out_a.reason)

        # Even when runtime_prerequisite_gaps is non-empty, contradiction feedback is NOT swallowed!
        del_contra_with_gap = replace(
            del_contradictory,
            runtime_prerequisite_gaps=({
                'gap_id': 'g-cfr',
                'condition_kind': 'missing_tool',
                'target_instance_ref': 'lab',
                'observed_state': 'cfr absent',
                'criterion_ids': ['Deliver location.json.'],
                'exit_gate_item_ids': [],
                'evidence_refs': ['obs-r1'],
                'suggested_owner_expert_id': 'env_doctor',
                'minimum_unlock_condition': 'configure cfr',
            },),
        )
        out_a_gap = gates.gate_delivery(
            del_contra_with_gap, wo_res.acceptance, self.evidence, 'task-ws5', BudgetLedger(),
            expected_work_order_id='wo-res',
            work_order=wo_res,
            artifacts=[{
                'relative_path': 'restored_code/akana/location.json',
                'artifact_ref': 'art-lying',
                'bytes': len(lying_loc),
                'media_type': 'application/json',
                'evidence_refs': ['obs-r1'],
            }],
            store=self.store,
        )
        self.assertEqual(out_a_gap.disposition, gates.PARTIAL)
        self.assertIn('restoration_partial_closure_contradiction', out_a_gap.reason)

        # Case B: Honest 1297/280/1017/0 + status='partial' + goal_coverage='unresolved' -> ACCEPTED (accepted_with_gaps=True)!
        honest_loc = loc_path.read_bytes()
        self.evidence.put('task-ws5', 'art-honest', honest_loc, kind='artifact')
        del_honest = replace(del_contradictory, artifact_refs=('art-honest',))
        self.assertIsNone(judge_prerequisite_handoff(self.store, wo_res, del_honest, self.evidence))
        out_b = gates.gate_delivery(
            del_honest, wo_res.acceptance, self.evidence, 'task-ws5', BudgetLedger(),
            expected_work_order_id='wo-res',
            work_order=wo_res,
            artifacts=[{
                'relative_path': 'restored_code/akana/location.json',
                'artifact_ref': 'art-honest',
                'bytes': len(honest_loc),
                'media_type': 'application/json',
                'evidence_refs': ['obs-r1'],
            }],
            store=self.store,
        )
        self.assertEqual(out_b.disposition, gates.ACCEPTED)
        self.assertTrue(out_b.accepted_with_gaps)

    # ------------------------------------------------------------------
    # WS-6: PortBus & PortMounter graceful fallback when code_restorer terminally blocked
    # ------------------------------------------------------------------
    def test_06_port_bus_and_mounter_graceful_degradation_when_code_restorer_terminally_blocked(self) -> None:
        self._create_task('task-ws6')
        ext_bytes = json.dumps({
            'version': 2,
            'kind': 'host_extracted_tree',
            'mode': 'materialized_readonly_tree',
            'extracted_root_abs': '/home/product/akana/extracted_tree',
            'read_only': True,
            'file_count': 1960,
            'extension_counts': {'.jar': 961, '.xml': 162, '.wsdl': 22},
            'detected_stacks': ['java', 'jar'],
            'source_ref': 'container:akana',
            'evidence_refs': ['obs-e1'],
        }).encode('utf-8')
        self.evidence.put('task-ws6', 'art-ext6', ext_bytes, kind='artifact')
        publish_packet(
            self.store,
            task_id='task-ws6',
            port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer',
            work_order_id='wo-38',
            delivery_id='del-65',
            session_id='sess-66',
            artifacts=[],
            capabilities=('http_reachable',),
            summary_meta={'server_address': 'http://10.0.0.8:7900'},
        )
        publish_packet(
            self.store,
            task_id='task-ws6',
            port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor',
            work_order_id='wo-39',
            delivery_id='del-66',
            session_id='sess-67',
            artifacts=[{'relative_path': 'extraction_location.json', 'artifact_ref': 'art-ext6', 'bytes': len(ext_bytes)}],
            summary_meta={'detected_stacks': ['java', 'jar'], 'extracted_root_abs': '/home/product/akana/extracted_tree'},
        )

        # Before code_restorer is attempted, api_extractor waits for code_restorer
        _bound0, missing0 = resolve_inputs_for_expert(self.store, 'task-ws6', 'api_extractor')
        self.assertTrue(any('restored_source_required' in m for m in missing0))

        # Once code_restorer settles as terminal BLOCKED with 0 packets, PortBus degrades cleanly!
        wo_cr = WorkOrder('wo-40', 'task-ws6', 'Restore JARs', ('Deliver location.json.',),
                          'code_restorer', status=statuses.BLOCKED)
        self.store.create_work_order(wo_cr)

        bound1, missing1 = resolve_inputs_for_expert(self.store, 'task-ws6', 'api_extractor')
        self.assertEqual(missing1, [])
        self.assertIn('extracted_tree', bound1)

        view = build_planner_view(self.store, 'task-ws6')
        self.assertEqual(view['spine_next'], ['api_extractor'])
        self.assertTrue(any(g['type'] == 'code_restoration_degraded' for g in view['coverage_gaps']))

        sess_dir = self.tmp / 'sess-api'
        sess_dir.mkdir()
        manifest = mount_port_inputs(self.store, self.evidence, 'task-ws6', 'api_extractor', sess_dir)
        self.assertIn('restored_source', manifest.get('degraded_optional_slots', {}))

    # ------------------------------------------------------------------
    # WS-7: Dual-machine local macOS cwd guard & remote source_readable protection
    # ------------------------------------------------------------------
    def test_07_dual_machine_ssh_local_cwd_guard_and_remote_source_readable_protection(self) -> None:
        self._create_task('task-ws7')
        local_sess_dir = self.sessions_root / 'default' / 'task-ws7' / 'sess-66'
        local_sess_dir.mkdir(parents=True)
        cfg = SimpleNamespace(
            workspace=self.tmp,
            compute={'nodes': {'lab': {'node_id': 'lab', 'transport': 'ssh', 'remote_root': '/home/product', 'product_dir': '/home/product/akana'}}},
            compute_node=lambda _n=None: {},
            research={},
            service=lambda _n: None,
        )
        host = HostTools(cfg, self.store, self.evidence, self.ids)
        self.store._repo.save('lab_authorizations', 'task-ws7', LabAuthorization(
            task_id='task-ws7',
            node={'node_id': 'lab', 'transport': 'ssh', 'remote_root': '/home/product', 'product_dir': '/home/product/akana'},
            local_roots=(),
            remote_paths=('/home/product/akana',),
            allow_setup=True,
            owner='grant7777777',
        ).as_dict(), 0)
        grant = {'node': {'node_id': 'lab', 'transport': 'ssh', 'product_dir': '/home/product/akana'}}
        req = SimpleNamespace(task_id='task-ws7', session_dir=str(local_sess_dir))

        with self.assertRaisesRegex(ToolArgumentError, 'Local controller path'):
            host._reject_local_controller_path_for_ssh_lab(
                req, grant, self.store, 'plumb_lab_run', {'command': 'ls', 'cwd': str(local_sess_dir)},
            )
        # Valid remote path passes cleanly
        host._reject_local_controller_path_for_ssh_lab(
            req, grant, self.store, 'plumb_lab_run', {'command': 'ls', 'cwd': '/home/product/akana'},
        )

        # Remote EXTRACTED_TREE without extension_counts/detected_stacks must NOT get false 'source_readable'
        # just because truncated stdout only showed .xml/.sh!
        self.evidence.put(
            'task-ws7', 'obs-trunc',
            json.dumps({'result': {'stdout': '/home/product/akana/bin/startup.sh\n/home/product/akana/conf/server.xml\n'}}).encode('utf-8'),
            kind='observation',
        )
        v2_no_ext = json.dumps({
            'version': 2,
            'kind': 'host_extracted_tree',
            'mode': 'materialized_readonly_tree',
            'extracted_root_abs': '/nonexistent_remote_ecs_path/extracted_tree',
            'read_only': True,
            'file_count': 1960,
            'source_ref': 'container:akana',
            'evidence_refs': ['obs-trunc'],
        }).encode('utf-8')
        caps, _meta = extract_packet_capabilities_and_meta(
            'extractor', 'extracted_tree',
            [{'relative_path': 'extraction_location.json', 'content': v2_no_ext}],
            self.evidence, 'task-ws7',
        )
        self.assertNotIn('source_readable', caps)

        # Partial sample_files must NOT suppress evidence_refs stack scraping or grant false source_readable!
        v2_sample_only = json.dumps({
            'version': 2,
            'kind': 'host_extracted_tree',
            'mode': 'materialized_readonly_tree',
            'extracted_root_abs': '/nonexistent_remote_ecs_path/extracted_tree',
            'read_only': True,
            'file_count': 1960,
            'sample_files': ['conf/server.xml', 'bin/startup.sh'],
            'source_ref': 'container:akana',
            'evidence_refs': ['obs-trunc'],
        }).encode('utf-8')
        caps_sample, _meta_sample = extract_packet_capabilities_and_meta(
            'extractor', 'extracted_tree',
            [{'relative_path': 'extraction_location.json', 'content': v2_sample_only}],
            self.evidence, 'task-ws7',
        )
        self.assertNotIn('source_readable', caps_sample)

    # ------------------------------------------------------------------
    # WS-8 & WS-9: Stage 5 vuln_* progression, report_compliance 6+12 docs, & replacement vuln_* policy
    # ------------------------------------------------------------------
    def test_08_stage5_vuln_specialist_progression_report_compliance_docs_and_replacement_vuln_policy(self) -> None:
        self._create_task('task-ws8')
        for ptype, producer, wo_id, meta in (
            (PortType.RUNTIME_ENV_STATE, 'deployment_engineer', 'wo-1', {'server_address': 'http://10.0.0.2:8080'}),
            (PortType.EXTRACTED_TREE, 'extractor', 'wo-2', {'detected_stacks': ['python'], 'source_readable': True}),
            (PortType.ROUTE_REGISTRY, 'api_extractor', 'wo-3', {'interface_count': 5}),
            (PortType.STATIC_CANDIDATE_BUNDLE, 'vuln_code_exec', 'wo-4', {'candidate_point_count': 0}),
        ):
            publish_packet(
                self.store, task_id='task-ws8', port_type=ptype,
                producer_expert_id=producer, work_order_id=wo_id,
                delivery_id=f'del-{wo_id}', session_id=f'sess-{wo_id}',
                artifacts=[], capabilities=('http_reachable', 'source_readable'),
                summary_meta=meta,
            )
        view = build_planner_view(self.store, 'task-ws8')
        # Zero-candidate vuln_code_exec advances directly to report_writer without forcing free_auditor!
        self.assertEqual(view['spine_next'], ['report_writer'])

        # report_compliance docs enforce 6+12 sections, no stale 固定十节!
        rc_proto = (KB_ROOT / 'experts' / 'report_compliance' / 'methodology' / 'investigation_protocol.md').read_text('utf-8')
        rc_matrix = (KB_ROOT / 'experts' / 'report_compliance' / 'techniques' / 'applicability_matrix.md').read_text('utf-8')
        self.assertNotIn('固定十节', rc_proto)
        self.assertNotIn('固定十节', rc_matrix)
        self.assertIn('6 节总览', rc_proto)
        self.assertIn('12 节', rc_proto)

        # Replacement vuln_* work order in PortBus mode is NOT poisoned with legacy static_audit!
        repl_vuln = WorkOrder(
            'wo-v2', 'task-ws8', 'Audit RCE sinks', ('Audit sinks.',),
            'vuln_code_exec', operation='research', replacement_of='wo-4',
        )
        bound_vuln = bind_exit_gate(
            repl_vuln,
            {
                'exit_gate': {'id': 'gate-vce', 'items': [{'id': 'g1', 'assert': 'ok', 'check_kind': 'manual'}]},
                'static_audit_checker_source': 'def fake(): pass',
                'static_audit_coverage': {'mode': 'strict'},
            },
            store=self.store,
            evidence=self.evidence,
        )
        self.assertNotIn('static_audit', bound_vuln.artifact_contract)
        self.assertEqual(bound_vuln.expert_exit_gate.get('id'), 'gate-vce')

    # ------------------------------------------------------------------
    # WS-10: Stage 7 -> 10 emit_chain_delivery chains.json, host-observation replays, & depends_on
    # ------------------------------------------------------------------
    def test_09_stage7_to_10_emit_chain_vuln_keys_host_observation_replays_depends_on_and_l0_gates(self) -> None:
        chains_jsonl = self.tmp / 'verified_chains.jsonl'
        exploit_src = self.tmp / 'exp.py'
        exploit_src.write_text('print("RCE_OK")\n', encoding='utf-8')
        chains_jsonl.write_text(json.dumps({
            'chain_id': 'akana_unauth_rce',
            'family_id': 'code_exec',
            'auth_mode': 'unauth_rce',
            'chain_status': 'complete',
            'entry_point': 'POST /api/script',
            'final_effect': 'unauth_rce',
            'vuln_keys': ['vuln_code_exec:pt_runscript'],
            'evidence_refs': ['host-observation-10'],
            'exploit_script_path': str(exploit_src),
        }) + '\n', encoding='utf-8')
        chain_out = self.tmp / 'chain_out'
        subprocess.run(
            [sys.executable, str(CHAIN_SCRIPT), '--from-jsonl', str(chains_jsonl), '--out-dir', str(chain_out)],
            capture_output=True, text=True, check=True,
        )
        chains_doc = json.loads((chain_out / 'chains.json').read_text('utf-8'))
        self.assertEqual(chains_doc['chains'][0]['vuln_keys'], ['vuln_code_exec:pt_runscript'])
        _caps, c_meta = extract_packet_capabilities_and_meta(
            'chain_analyst', 'attack_chains',
            [
                {'relative_path': 'chain_index.csv', 'content': (chain_out / 'chain_index.csv').read_bytes()},
                {'relative_path': 'chains.json', 'content': (chain_out / 'chains.json').read_bytes()},
            ],
            self.evidence, 'task-ws10',
        )
        self.assertIn('vuln_code_exec:pt_runscript', c_meta.get('referenced_points', ()))

        # Real plumb_lab_run host-observation-* receipts (even with ev: prefix) pass _validate_replay_evidence!
        self._create_task('task-ws10')
        poc_bytes = b'#!/usr/bin/env python3\nprint("uid=0(root)")\n'
        poc_sha = hashlib.sha256(poc_bytes).hexdigest()
        for idx in (1, 2, 3):
            self.evidence.put(
                'task-ws10', f'host-observation-90{idx}',
                json.dumps({
                    'tool': 'plumb_lab_run',
                    'result': {'status': 'succeeded', 'exit_code': 0, 'stdout': f'uid=0(root) run-{idx}\n'},
                } if idx < 3 else {
                    'operation': 'run',
                    'status': 'succeeded',
                    'exit_code': 0,
                    'stdout': f'uid=0(root) run-{idx}\n',
                }).encode('utf-8'),
                kind='observation',
            )
        ev_doc = json.dumps({
            'poc_id': 'poc_akana_1',
            'chain_id': 'akana_unauth_rce',
            'auth_mode': 'unauth_rce',
            'poc_sha256': poc_sha,
            'stability_result': '3_of_3',
            'successful_replays': [
                {
                    'run_id': f'run-{idx}',
                    'chain_id': 'akana_unauth_rce',
                    'poc_sha256': poc_sha,
                    'success': True,
                    'environment_fingerprint': 'akana-8.4.29-ecs',
                    'server_evidence_ref': f'ev:host-observation-90{idx}',
                }
                for idx in (1, 2, 3)
            ],
        }).encode('utf-8')
        self.assertEqual(
            _validate_replay_evidence(
                self.evidence, 'task-ws10', ev_doc,
                poc_id='poc_akana_1', chain_id='akana_unauth_rce', script_sha256=poc_sha,
            ),
            '',
        )

        # L0 port_gate catches missing per-finding report_path in report.json!
        rep_errs = validate_expert_outputs(
            'report_writer',
            [
                {'relative_path': 'analysis_report.md', 'content': b'# Overview\n'},
                {'relative_path': 'report.json', 'content': json.dumps({
                    'findings': [{'poc_id': 'poc_akana_1', 'chain_id': 'akana_unauth_rce',
                                  'auth_mode': 'unauth_rce',
                                  'report_path': 'reports/unauth_rce/akana_unauth_rce/poc_akana_1/analysis_report.md'}],
                }).encode('utf-8')},
            ],
            self.evidence, 'task-ws10',
        )
        self.assertTrue(any('was not staged in delivery artifacts' in e for e in rep_errs))

        # Full publish_product_findings succeeds even when report_writer.depends_on omits wo-poc!
        del_seq = [100]

        def _stage(wo_id: str, expert_id: str, port_type: PortType, files: list[tuple[str, bytes]], depends_on=()):
            del_seq[0] += 1
            did = f'del-{del_seq[0]}'
            wo = WorkOrder(wo_id, 'task-ws10', f'Run {expert_id}', ('Done.',), expert_id,
                           status=statuses.COMPLETED, attempts=1, depends_on=depends_on)
            self.store.create_work_order(wo)
            arts = []
            for idx, (rpath, data) in enumerate(files, 1):
                aref = f'{wo_id}-art-{idx}'
                self.evidence.put('task-ws10', aref, data, kind='artifact')
                arts.append({'relative_path': rpath, 'artifact_ref': aref, 'bytes': len(data)})
            self.store._repo.save('deliveries', did, {
                'delivery_id': did,
                'task_id': 'task-ws10',
                'work_order_id': wo_id,
                'session_id': f'sess-{wo_id}',
                'attempt': 1,
                'disposition': 'accepted',
                'accepted': True,
                'reason': 'ok',
                'output': {'work_order_id': wo_id, 'status': 'complete', 'goal_coverage': []},
                'artifacts': arts,
            }, 0)
            publish_packet(
                self.store, task_id='task-ws10', port_type=port_type,
                producer_expert_id=expert_id, work_order_id=wo_id,
                delivery_id=did, session_id=f'sess-{wo_id}',
                artifacts=arts,
            )

        _stage('wo-chain', 'chain_analyst', PortType.ATTACK_CHAIN_SET, [
            ('chain_index.csv', (chain_out / 'chain_index.csv').read_bytes()),
            ('chains.json', (chain_out / 'chains.json').read_bytes()),
            ('attack_chain_report.md', (chain_out / 'attack_chain_report.md').read_bytes()),
            ('chains/akana_unauth_rce/exploit.py', exploit_src.read_bytes()),
            ('chains/akana_unauth_rce/chain_summary.md', (chain_out / 'chains' / 'akana_unauth_rce' / 'chain_summary.md').read_bytes()),
        ])
        poc_csv = (
            'poc_id,chain_id,auth_mode,script_path,script_sha256,target_default_port,cli_signature,stability_result,status,notes\n'
            f'poc_akana_1,akana_unauth_rce,unauth_rce,poc/unauth_rce/akana_unauth_rce/poc.py,{poc_sha},8080,"poc.py <ip> [cmd]",3_of_3,stable_artifact,ok\n'
        ).encode('utf-8')
        _stage('wo-poc', 'poc_author', PortType.VERIFIED_EXPLOIT_SET, [
            ('poc_index.csv', poc_csv),
            ('analysis_report.md', b'# PoC Report\n'),
            ('poc/unauth_rce/akana_unauth_rce/poc.py', poc_bytes),
            ('poc/unauth_rce/akana_unauth_rce/repro.md', b'# Repro\n'),
            ('poc/unauth_rce/akana_unauth_rce/evidence.json', ev_doc),
        ], depends_on=('wo-validator-prev',))
        _stage('wo-rep', 'report_writer', PortType.PRODUCT_REPORT_BUNDLE, [
            ('analysis_report.md', b'# Overview 6 Sections\n'),
            ('reports/unauth_rce/akana_unauth_rce/poc_akana_1/analysis_report.md', b'# Vuln 12 Sections\n'),
            ('report.json', json.dumps({
                'findings': [{
                    'poc_id': 'poc_akana_1',
                    'chain_id': 'akana_unauth_rce',
                    'auth_mode': 'unauth_rce',
                    'report_path': 'reports/unauth_rce/akana_unauth_rce/poc_akana_1/analysis_report.md',
                }],
            }).encode('utf-8')),
            ('coverage_limits.csv', b'limit_id,reason\n'),
        ], depends_on=('wo-validator',))

        published = publish_product_findings(store=self.store, evidence=self.evidence, task_id='task-ws10')
        self.assertEqual(published['finding_count'], 1)
        self.assertEqual(len(published.get('unpublished', ())), 0)

    # ------------------------------------------------------------------
    # WS-11 & WS-12: Blocked /goal constrained report, hot-reload /continue, port_bindings & timeouts
    # ------------------------------------------------------------------
    def test_10_blocked_goal_constrained_report_hot_reload_continue_port_bindings_and_expert_timeouts(self) -> None:
        # 1. Blocked /goal task (registration() is None!) materializes 6-section constrained report + contract!
        self._create_task('task-ws11')
        self.assertIsNone(registration(self.store, 'task-ws11'))
        publish_packet(
            self.store, task_id='task-ws11', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-38',
            delivery_id='del-65', session_id='sess-66', artifacts=[],
            capabilities=('http_reachable',),
        )
        wo_blk = WorkOrder('wo-40', 'task-ws11', 'Restore code', ('Deliver location.json.',),
                           'code_restorer', status=statuses.BLOCKED, waiting_for='prerequisite_blocked',
                           wait_reason='missing cfr', port_bindings={'extracted_tree': {'packet_id': 'pkt-1'}})
        self.store.create_work_order(wo_blk)
        stored_task = self.store.load_task('task-ws11')
        self.store.save_task(Stored(stored_task.record.with_status(statuses.BLOCKED), stored_task.revision))

        publish_dag_final_outputs(store=self.store, evidence=self.evidence, ids=self.ids, task_id='task-ws11')
        summary = research_summary(self.store, 'task-ws11')
        self.assertIn('constrained_report', summary)
        c_rep = summary['constrained_report']
        rep_md = Path(c_rep['report_path']).read_text('utf-8')
        self.assertIn('## 1. 执行摘要', rep_md)
        self.assertIn('## 6. 收口与发布事实', rep_md)
        c_contract = json.loads(Path(c_rep['continuation_contract_path']).read_text('utf-8'))
        self.assertEqual(c_contract['resume_command'], '/continue')
        self.assertIn(PortType.RUNTIME_ENV_STATE.value, c_contract['completed_ports'])

        # 2. Hot-reload plumb.json preparation_tools + schedule_inline_recovery capability_missing -> stale!
        plumb_json = self.tmp / 'plumb.json'
        plumb_json.write_text(json.dumps({'compute': {'nodes': {'lab': {'preparation_tools': {}}}}}), encoding='utf-8')
        cfg = SimpleNamespace(
            workspace=self.tmp,
            compute={'nodes': {'lab': {'node_id': 'lab', 'preparation_tools': {}}}},
            compute_node=lambda _n=None: {},
            research={},
            service=lambda _n: None,
        )
        host = HostTools(cfg, self.store, self.evidence, self.ids)
        self.assertEqual(host._trusted_tools_for_node('lab'), {})

        self.store._repo.save('lab_authorizations', 'task-ws11', LabAuthorization(
            task_id='task-ws11',
            node={'node_id': 'lab', 'transport': 'ssh', 'remote_root': '/home/product'},
            local_roots=(),
            remote_paths=('/home/product',),
            allow_setup=True,
            owner='grant1111111',
        ).as_dict(), 0)
        self.store._repo.save('prerequisite_requests', 'prereq-35', {
            'request_id': 'prereq-35',
            'task_id': 'task-ws11',
            'consumer_work_order_id': 'wo-40',
            'consumer_criterion_ids': ['Deliver location.json.'],
            'producer_work_order_id': '',
            'shared_operation_id': 'lab-35',
            'execution_mode': 'host',
            'request_session_id': 'sess-68',
            'request_call_id': 'call-35',
            'action_kind': 'cfr',
            'source_scope': ['/home/product/App.class'],
            'capabilities': [],
            'status': 'blocked',
            'blocker_code': 'capability_missing',
            'resume_condition': 'configure cfr 0.152',
            'reason': 'decompile',
            'input_material_generation': 0,
            'environment_mutation_epoch': 0,
        }, 0)

        self.store._repo.save('task_capabilities', 'task-ws11', {
            'task_id': 'task-ws11',
            'node': {'node_id': 'lab', 'transport': 'ssh'},
            'configured_preparation_tools': [],
        }, 0)
        # Also create superseded wo-41 -> wo-42 lineage to ensure /continue NEVER resurrects dead wo-41!
        wo41_dead = WorkOrder('wo-41', 'task-ws11', 'Verify cfr', ('Verify cfr.',),
                              'env_doctor', status=statuses.BLOCKED, waiting_for='prerequisite_blocked',
                              wait_reason='missing cfr')
        wo42_live = WorkOrder('wo-42', 'task-ws11', 'Verify cfr', ('Verify cfr.',),
                              'env_doctor', status=statuses.WAITING, waiting_for='external_input',
                              replacement_of='wo-41', replacement_reason='superseded')
        self.store.create_work_order(wo41_dead)
        self.store.create_work_order(wo42_live)
        self.store._repo.save('prerequisite_requests', 'prereq-37', {
            'request_id': 'prereq-37',
            'task_id': 'task-ws11',
            'consumer_work_order_id': 'wo-41',
            'consumer_criterion_ids': ['Verify cfr.'],
            'producer_work_order_id': '',
            'shared_operation_id': 'lab-37',
            'execution_mode': 'host',
            'request_session_id': 'sess-69',
            'request_call_id': 'call-37',
            'action_kind': 'cfr',
            'source_scope': ['/home/product/App.class'],
            'capabilities': [],
            'status': 'blocked',
            'blocker_code': 'capability_missing',
            'resume_condition': 'configure cfr 0.152',
            'reason': 'decompile',
            'input_material_generation': 0,
            'environment_mutation_epoch': 0,
        }, 0)

        # Operator edits plumb.json in place without restarting HostTools!
        plumb_json.write_text(json.dumps({
            'compute': {'nodes': {'lab': {'preparation_tools': {
                'cfr': {'path': '/opt/plumb/cfr-0.152.jar', 'version': '0.152'},
            }}}},
        }), encoding='utf-8')
        self.assertEqual(host._trusted_tools_for_node('lab')['cfr']['version'], '0.152')

        schedule_inline_recovery(host.prerequisites, self.store, 'task-ws11')
        updated_prereq = self.store._repo.load('prerequisite_requests', 'prereq-35')[0]
        self.assertEqual(updated_prereq['status'], 'stale')
        self.assertEqual(updated_prereq['blocker_code'], 'capability_provisioned')
        self.assertEqual(self.store.load_work_order('wo-40').record.status, statuses.PENDING)
        # Superseded wo-41 stays BLOCKED, and task_capabilities.configured_preparation_tools is refreshed!
        self.assertEqual(self.store.load_work_order('wo-41').record.status, statuses.BLOCKED)
        self.assertEqual(
            self.store._repo.load('task_capabilities', 'task-ws11')[0]['configured_preparation_tools'],
            ['cfr'],
        )
        # And when reopened wo-40 calls plumb_prerequisite_request without replaces_request_id,
        # it does NOT get back stale prereq-35 — it mints a new request and auto-supersedes prereq-35!
        self.evidence.put('task-ws11', 'obs-app-class', b'{"ok": true}', kind='observation')
        self.store._repo.save('host_tool_calls', 'sess-68/c-app', {
            'task_id': 'task-ws11', 'work_order_id': 'wo-40', 'session_id': 'sess-68', 'call_id': 'c-app',
            'name': 'plumb_lab_inspect', 'arguments': {'path': '/home/product/App.class'},
            'status': 'finished', 'environment_generation': 0,
            'result': {'status': 'succeeded', 'host_observation_id': 'obs-app-class',
                       'evidence_ids': ['obs-app-class'], 'inspection': {}},
        }, 0)
        p35_with_sig = {
            **self.store._repo.load('prerequisite_requests', 'prereq-35')[0],
            'signature': {
                'source_refs': ['obs-app-class'],
                'action_kind': 'cfr',
                'parameters': {'path': '/home/product/App.class'},
            },
        }
        self.store._repo.save('prerequisite_requests', 'prereq-35', p35_with_sig,
                              self.store._repo.load('prerequisite_requests', 'prereq-35')[1])
        resumed_task = self.store.load_task('task-ws11')
        self.store.save_task(Stored(resumed_task.record.with_status(statuses.RUNNING), resumed_task.revision))
        re_reply = host.prerequisites.request(
            'task-ws11',
            self.store.load_work_order('wo-40').record,
            {
                'criterion_ids': ['Deliver location.json.'],
                'source_refs': ['obs-app-class'],
                'action_kind': 'cfr',
                'parameters': {'path': '/home/product/App.class'},
                'reason': 'decompile with newly provisioned cfr',
            },
            host_call={'session_id': 'sess-68', 'call_id': 'c-req2'},
        )
        self.assertNotEqual(re_reply['prerequisite']['request_id'], 'prereq-35')
        self.assertNotEqual(re_reply['prerequisite']['blocker_code'], 'capability_missing')
        self.assertEqual(
            self.store._repo.load('prerequisite_requests', 'prereq-35')[0].get('superseded_by'),
            re_reply['prerequisite']['request_id'],
        )

        # 3. port_bindings preserved across inherit_replacement & runtime/research replacements!
        wo_src = WorkOrder(
            'wo-pb', 'task-ws11', 'Audit routes', ('Audit routes.',),
            'vuln_code_exec', operation='research', status=statuses.BLOCKED, attempts=1,
            port_bindings={'route_registry': {'packet_id': 'pkt-routes'}},
        )
        self.store.create_work_order(wo_src)
        inh = inherit_replacement(
            self.store, 'task-ws11',
            ProposedWorkOrder('', '', 1, replacement_of='wo-pb', replacement_reason='retry'),
        )
        self.assertEqual(inh.port_bindings, {'route_registry': {'packet_id': 'pkt-routes'}})

        self.store._repo.save('deliveries', 'del-201', {
            'delivery_id': 'del-201', 'task_id': 'task-ws11', 'work_order_id': 'wo-pb',
            'session_id': 'sess-pb', 'attempt': 1, 'disposition': 'partial',
            'accepted': False, 'reason': 'incomplete',
        }, 0)
        created_ids = materialize_operator_research_replacements(self.store, self.ids, 'task-ws11')
        self.assertEqual(len(created_ids), 1)
        self.assertEqual(
            self.store.load_work_order(created_ids[0]).record.port_bindings,
            {'route_registry': {'packet_id': 'pkt-routes'}},
        )
        _ = materialize_runtime_replacements

        # 4. Bounded expert idle_timeout_s (unbounded wall-clock default, opt-in via config) & format-repair timeouts!
        sess_exp = Session('sess-exp-t', 'wo-40', 'task-ws11', 'expert')
        self.store.create_session(sess_exp)
        self.assertIsNone(_request_timeout(self.store, 'sess-exp-t'))
        self.assertEqual(
            _request_timeout(self.store, 'sess-exp-t', config=SimpleNamespace(research={'expert_timeout_s': 5400}, scheduling={}, environ=None)),
            5400.0,
        )
        self.assertEqual(_request_idle_timeout(self.store, 'sess-exp-t'), DEFAULT_EXPERT_IDLE_TIMEOUT_S)

        self.store._repo.save(FORMATS, 'ldel-t', {
            'logical_delivery_id': 'ldel-t', 'work_order_id': 'wo-40',
            'delivery_round': 1, 'mode': 'format_repair', 'state': 'running',
        }, 0)
        sess_rep = Session(
            'sess-rep-t', 'wo-40', 'task-ws11', 'expert',
            repair_of_session_id='sess-exp-t', logical_delivery_id='ldel-t',
        )
        self.store.create_session(sess_rep)
        self.assertEqual(_request_timeout(self.store, 'sess-rep-t'), DEFAULT_FORMAT_REPAIR_TIMEOUT_S)
        self.assertEqual(_request_idle_timeout(self.store, 'sess-rep-t'), DEFAULT_FORMAT_REPAIR_IDLE_TIMEOUT_S)


if __name__ == '__main__':
    unittest.main()
