import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from plumb.adapters.knowledge_supply import KnowledgeSupply
from plumb.contracts.executor import SessionResult, UsageRecord
from plumb.contracts.io_registry import PortType, get_expert_contract
from plumb.contracts.plan import Plan, ProposedWorkOrder
from plumb.contracts.scheduling import SchedulingPolicy
from plumb.kernel import IdSequencer, KernelLoop, KernelStore, LeaseManager, ManualClock, statuses
from plumb.kernel.admission import clear_lead_demand, record_demand
from plumb.kernel.dialogue_admission import input_snapshot, reserved_capacity_reason
from plumb.kernel.port_bus import (
    CAP_HTTP_REACHABLE,
    CAP_LOCAL_HARNESS_READY,
    CAP_TCP_SERVICE_REACHABLE,
    NATIVE_BINARY_STACKS as PORT_BUS_NATIVE_STACKS,
    PACKET_ACCEPTED,
    build_planner_view,
    build_shared_recon_index,
    list_packets,
    publish_packet,
    resolve_inputs_for_expert,
)
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.vuln_ledger import (
    STATE_CONDITION_BLOCKED,
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    VulnLedgerReducer,
    candidate_verification_priority_key,
)
from plumb.modules.knowledge.content.common.scripts.package_static_audit import CODE_EXEC_UNITS
from plumb.modules.knowledge.content.common.scripts.static_audit_spec import (
    EXPERT_STATE_RESULTS,
    validate_state_results_isomorphism,
)
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.facade import build_service
from plumb.service.task_health import build_task_observability
from plumb.workflow.conductor.goal import distinct_proposals
from plumb.workflow.conductor.lead_context import _clip_text, _compact_open_items
from plumb.workflow.conductor.loop import ConductorLoop
from plumb.workflow.conductor.planning_status import blocked_problem
from plumb.workflow.conductor.work_reuse import inherit_reuse, reuse_problem
from plumb.workflow.dag_engine import (
    WORKFLOW_PROFILES,
    WORKFLOW_PROFILE_ALIASES,
    _environment_is_live_ready,
    maybe_auto_dispatch_dynamic_prober,
    normalize_workflow_profile,
    register_dag_research,
    registration,
)
from plumb.workflow.taskpack_builder import build_delivery_contract_reminder, build_expert_prompt


KB_ROOT = (
    Path(__file__).resolve().parents[1]
    / 'src' / 'plumb' / 'modules' / 'knowledge' / 'content'
).resolve()
PACKAGER_SCRIPT = KB_ROOT / 'common' / 'scripts' / 'package_static_audit.py'


def _put_json(evidence: EvidenceStore, task_id: str, ref: str, obj: dict, rel: str) -> dict:
    blob = json.dumps(obj, ensure_ascii=False).encode('utf-8')
    evidence.put(task_id, ref, blob, kind='test_artifact')
    return {'relative_path': rel, 'artifact_ref': ref, 'sha256': hashlib.sha256(blob).hexdigest()}


class WorkflowPriorityProfilesAndBinaryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = Repository(self.root / 'store.db')
        self.addCleanup(self.repo.close)
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids = IdSequencer()
        self.clock = ManualClock(1000.0)

    def _seed_task(self, task_id: str, *, read_roots=()):
        self.store.create_task(Task(
            task_id=task_id,
            goal='Find verifiable unauthenticated RCE',
            scope='lab-scope',
            mode='simulation',
            product_id='demo-prod',
            status=statuses.RUNNING,
            read_roots=tuple(read_roots),
        ))
        self.store.save_budget(task_id, {'rounds': 0, 'tokens': 0, 'wall_clock_s': 0.0, 'cost_usd': 0.0}, 0)
        self.store.append_decision(self.ids.mint('op'), {
            'by': 'operator', 'task_id': task_id, 'disposition': 'approved',
        })

    def _seed_host_verified_env(
        self,
        task_id: str,
        *,
        status: str = 'ready',
        service_ready: bool = True,
        needs_reverify: bool = False,
        lead_managed_mode: bool = False,
        protocol: str = 'tcp',
        server_address: str = 'tcp://127.0.0.1:9001',
    ) -> None:
        policy = (
            {'version': 3, 'research_order': 'adaptive', 'allowed_modes': ['container']}
            if lead_managed_mode
            else {'version': 2, 'research_order': 'deployment_first', 'allowed_modes': ['container']}
        )
        row = {
            'task_id': task_id,
            'stage': 'readiness',
            'status': status,
            'service_ready': service_ready,
            'needs_reverify': needs_reverify,
            'protocol': protocol,
            'server_address': server_address,
            'generation': 1,
            'material_ready': True,
            'deployment_policy': policy,
        }
        prior = self.repo.load('lab_environments', task_id)
        self.repo.save('lab_environments', task_id, row, prior[1] if prior else 0)

    def test_standalone_package_static_audit_subprocess_and_bidirectional_ast_isomorphism(self):
        # 1. Copy ONLY package_static_audit.py to an isolated temp dir with PYTHONPATH=''
        isolated_dir = self.root / 'remote_lab_isolated'
        isolated_dir.mkdir()
        remote_pkg = isolated_dir / 'package_static_audit.py'
        shutil.copyfile(PACKAGER_SCRIPT, remote_pkg)

        clean_env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'PYTHONPATH': '',
            'LC_ALL': 'C.UTF-8',
        }
        schema_proc = subprocess.run(
            [sys.executable, '-I', str(remote_pkg), '--print-schema', '--expert-id', 'vuln_code_exec'],
            cwd=str(isolated_dir),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(schema_proc.returncode, 0, schema_proc.stderr)
        schema_doc = json.loads(schema_proc.stdout)
        self.assertEqual(schema_doc['expert_id'], 'vuln_code_exec')

        draft_path = isolated_dir / 'audit_draft.json'
        out_dir = isolated_dir / 'out'
        rows = []
        for idx, unit_id in enumerate(CODE_EXEC_UNITS):
            is_cand = idx == 0
            rows.append({
                'coverage_id': unit_id,
                'sub_item_id': unit_id,
                'baseline_key': 'interfaces',
                'baseline_identifier': 'IF-1',
                'row_locator': f'Handler.java:{idx + 10}',
                'analysis_state': 'analyzed',
                'result': 'candidate' if is_cand else 'not_applicable',
                'class_state': 'command_construct' if is_cand else 'other',
                'class_reason': 'tainted command string reaches ProcessBuilder' if is_cand else 'no sink',
                'evidence_refs': ['obs-1'],
                'point_ids': ['ce-pt-1'] if is_cand else [],
            })
        draft_path.write_text(json.dumps({
            'expert_id': 'vuln_code_exec',
            'work_order_id': 'wo-ce-1',
            'rows': rows,
            'candidates': [{
                'point_id': 'ce-pt-1',
                'coverage_ids': [CODE_EXEC_UNITS[0]],
                'expert_class_state': 'command_construct',
                'auth_precondition': 'anonymous',
                'evidence_refs': ['obs-1'],
            }],
        }), encoding='utf-8')
        pkg_proc = subprocess.run(
            [
                sys.executable, '-I', str(remote_pkg),
                '--draft', str(draft_path),
                '--out-dir', str(out_dir),
                '--expert-id', 'vuln_code_exec',
            ],
            cwd=str(isolated_dir),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pkg_proc.returncode, 0, pkg_proc.stderr)
        self.assertTrue((out_dir / 'coverage_matrix.csv').is_file())
        self.assertTrue((out_dir / 'coverage_reconciliation.json').is_file())
        self.assertTrue((out_dir / 'analysis_report.md').is_file())
        self.assertTrue((out_dir / 'points' / 'ce-pt-1' / 'point.json').is_file())

        # 2. Bidirectional AST check across static_audit_spec.py, package_static_audit.py, and all 20 checkers
        self.assertEqual(len(EXPERT_STATE_RESULTS), 20)
        self.assertEqual(validate_state_results_isomorphism(kb_root=KB_ROOT), [])

        fake_kb = self.root / 'fake_kb'
        (fake_kb / 'common' / 'scripts').mkdir(parents=True)
        shutil.copyfile(PACKAGER_SCRIPT, fake_kb / 'common' / 'scripts' / 'package_static_audit.py')
        for cpath in sorted((KB_ROOT / 'experts').glob('vuln_*/scripts/static_audit_check.py')):
            dest = fake_kb / 'experts' / cpath.parent.parent.name / 'scripts'
            dest.mkdir(parents=True)
            shutil.copyfile(cpath, dest / 'static_audit_check.py')
        self.assertEqual(validate_state_results_isomorphism(kb_root=fake_kb), [])

        # Mutate package_static_audit.py -> bidirectional AST check detects drift!
        pkg_copy = fake_kb / 'common' / 'scripts' / 'package_static_audit.py'
        orig_pkg_txt = pkg_copy.read_text(encoding='utf-8')
        pkg_copy.write_text(orig_pkg_txt.replace("'sql_string'", "'drifted_sql_state'", 1), encoding='utf-8')
        drift_pkg = validate_state_results_isomorphism(kb_root=fake_kb)
        self.assertTrue(any('package_static_audit.py:vuln_sqli' in err for err in drift_pkg), drift_pkg)

        # Adding non-standalone import to package_static_audit.py -> caught by AST check!
        pkg_copy.write_text('import static_audit_spec\n' + orig_pkg_txt, encoding='utf-8')
        imp_problems = validate_state_results_isomorphism(kb_root=fake_kb)
        self.assertTrue(any('non-standalone module' in err for err in imp_problems), imp_problems)
        pkg_copy.write_text(orig_pkg_txt, encoding='utf-8')

        # Mutate a vuln_*/scripts/static_audit_check.py -> caught by AST check!
        sqli_chk = fake_kb / 'experts' / 'vuln_sqli' / 'scripts' / 'static_audit_check.py'
        sqli_chk.write_text(
            sqli_chk.read_text(encoding='utf-8').replace("'sql_string':", "'drifted_checker_state':", 1),
            encoding='utf-8',
        )
        drift_chk = validate_state_results_isomorphism(kb_root=fake_kb)
        self.assertTrue(any('vuln_sqli: STATE_RESULTS mismatch' in err for err in drift_chk), drift_chk)

    def test_dynamic_prober_rce_value_priority_rop_word_boundary_and_auth_tiers(self):
        tid = 'task-prio'
        self._seed_task(tid)
        register_dag_research(
            store=self.store, evidence=self.evidence, ids=self.ids,
            task_id=tid, bootstrap=False, streaming_dynamic_verification=True,
        )
        env_art = _put_json(self.evidence, tid, 'ev-env', {'server_address': 'http://127.0.0.1:8080'}, 'deployment_result.json')
        publish_packet(
            self.store, task_id=tid, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-env',
            artifacts=[env_art], capabilities=[CAP_HTTP_REACHABLE], status=PACKET_ACCEPTED,
        )

        admin_arts = [
            _put_json(self.evidence, tid, f'ev-adm-{i}', {
                'point_id': f'adm-{i}', 'entry_point': f'/admin/panel/{i}',
                'vuln_class': 'admin_console', 'auth_mode': 'admin',
            }, f'points/adm-{i}/point.json')
            for i in (1, 2, 3)
        ]
        publish_packet(
            self.store, task_id=tid, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_admin_surface', work_order_id='wo-adm',
            artifacts=admin_arts, summary_meta={'candidate_point_count': 3}, status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.ingest_delivery(
            self.store, self.evidence, task_id=tid, expert_id='vuln_admin_surface',
            delivery_id='del-adm', artifacts=admin_arts,
        )

        # Non-RCE free_auditor finding mentioning 'property' MUST NOT match 'rop' or jump ahead of RCE!
        fa_non_rce = _put_json(self.evidence, tid, 'ev-fa-prop', {
            'point_id': 'prop-leak-1', 'entry_point': '/api/public/property',
            'vuln_class': 'property_disclosure', 'summary': 'Expose system property value',
            'auth_mode': 'anonymous',
        }, 'points/prop-leak-1/point.json')
        publish_packet(
            self.store, task_id=tid, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-fa-prop',
            artifacts=[fa_non_rce], summary_meta={'candidate_point_count': 1}, status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.ingest_delivery(
            self.store, self.evidence, task_id=tid, expert_id='free_auditor',
            delivery_id='del-fa-prop', artifacts=[fa_non_rce],
        )

        rce_art = _put_json(self.evidence, tid, 'ev-rce-1', {
            'point_id': 'rce-1', 'entry_point': '/api/public/render',
            'vuln_class': 'template_injection', 'auth_mode': 'anonymous',
        }, 'points/rce-1/point.json')
        publish_packet(
            self.store, task_id=tid, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_code_exec', work_order_id='wo-rce',
            artifacts=[rce_art], summary_meta={'candidate_point_count': 1}, status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.ingest_delivery(
            self.store, self.evidence, task_id=tid, expert_id='vuln_code_exec',
            delivery_id='del-rce', artifacts=[rce_art],
        )

        deser_art = _put_json(self.evidence, tid, 'ev-des-1', {
            'point_id': 'deser-1', 'entry_point': '/api/hessian',
            'vuln_class': 'java_deserialization', 'auth_mode': 'unauthenticated',
        }, 'points/deser-1/point.json')
        publish_packet(
            self.store, task_id=tid, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_deserialization', work_order_id='wo-des',
            artifacts=[deser_art], summary_meta={'candidate_point_count': 1}, status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.ingest_delivery(
            self.store, self.evidence, task_id=tid, expert_id='vuln_deserialization',
            delivery_id='del-des', artifacts=[deser_art],
        )

        # Verify 'property' does not match 'rop', while 'rop' / 'rop_chain' DOES match Tier 1/0
        k_prop = candidate_verification_priority_key({
            'source_expert_id': 'vuln_admin_surface',
            'vuln_class': 'property_read',
            'summary': 'read application property',
            'auth_mode': 'anonymous',
        }, 'vuln_admin_surface:p1')
        k_rop = candidate_verification_priority_key({
            'source_expert_id': 'vuln_admin_surface',
            'vuln_class': 'rop_chain',
            'summary': 'stack pivot rop gadget',
            'auth_mode': 'anonymous',
        }, 'vuln_admin_surface:p2')
        self.assertEqual(k_prop[2], 3)
        self.assertEqual(k_rop[2], 1)

        # Verify 4-tier auth ordering: unauth (0) < low-priv (1) < empty '' (2) < admin even with 'public'/'bypass' substring (3)
        t_unauth = candidate_verification_priority_key({'source_expert_id': 'vuln_code_exec', 'auth_mode': 'pre-auth'}, 'k0')
        t_low = candidate_verification_priority_key({'source_expert_id': 'vuln_code_exec', 'auth_mode': 'low_priv_user'}, 'k1')
        t_empty = candidate_verification_priority_key({'source_expert_id': 'vuln_code_exec', 'auth_mode': ''}, 'k2')
        t_admin = candidate_verification_priority_key({'source_expert_id': 'vuln_code_exec', 'auth_mode': 'admin_only (no public bypass)'}, 'k3')
        self.assertEqual((t_unauth[1], t_low[1], t_empty[1], t_admin[1]), (0, 1, 2, 3))

        wo_id = maybe_auto_dispatch_dynamic_prober(self.store, self.ids, tid, now=1000.0)
        self.assertIsNotNone(wo_id)
        prober_wo = self.store.load_work_order(wo_id).record
        first_batch_keys = prober_wo.port_bindings['unverified_vuln_keys']
        # Anonymous RCE & unauth deserialization occupy positions 0 and 1 ahead of non-RCE free_auditor & admin_surface!
        self.assertEqual(first_batch_keys[:2], ['vuln_code_exec:rce-1', 'vuln_deserialization:deser-1'])
        self.assertEqual(first_batch_keys[2], 'free_auditor:prop-leak-1')

        view = build_planner_view(self.store, tid)
        self.assertIn('observed_surface_signals', view)
        self.assertEqual(view['verification_queue'][0]['key'], 'vuln_code_exec:rce-1')

        recon = build_shared_recon_index(
            [{'path': '/api/public/render', 'handler': 'RenderCtrl.eval', 'auth_boundary': 'anonymous'}],
            sink_hits=[{'vuln_expert': 'vuln_code_exec', 'locator': 'RenderCtrl.java:44'}],
        )
        self.assertEqual(recon['schema'], 'shared-recon-index/v1')
        self.assertEqual(recon['routes_by_auth']['anonymous'], 1)

    def test_five_workflow_profiles_fail_closed_env_traversal_guard_and_binary_routing(self):
        # 0. Canonical profile set, aliases, and fail-closed unknown profile rejection
        self.assertEqual(
            set(WORKFLOW_PROFILES.keys()),
            {
                'full_closed_source_deploy',
                'whitebox_source_audit',
                'live_target_fast_verify',
                'verifier_only_blind_triage',
                'native_binary_firmware',
            },
        )
        self.assertEqual(WORKFLOW_PROFILE_ALIASES['full_deep_audit'], 'full_closed_source_deploy')
        self.assertEqual(WORKFLOW_PROFILE_ALIASES['web_blackbox_fast'], 'live_target_fast_verify')
        self.assertEqual(normalize_workflow_profile(None), 'full_closed_source_deploy')
        self.assertEqual(normalize_workflow_profile('  '), 'full_closed_source_deploy')
        self.assertEqual(normalize_workflow_profile('full_deep_audit'), 'full_closed_source_deploy')
        self.assertEqual(normalize_workflow_profile('web_blackbox_fast'), 'live_target_fast_verify')
        with self.assertRaises(ValueError):
            normalize_workflow_profile('unknown_profile')

        # 1. Fail-closed _environment_is_live_ready
        self._seed_task('task-env-check')
        self.assertFalse(_environment_is_live_ready(self.store, 'task-env-check'))
        self._seed_host_verified_env('task-env-check', lead_managed_mode=True)
        self.assertFalse(_environment_is_live_ready(self.store, 'task-env-check'))
        self._seed_host_verified_env('task-env-check', service_ready=False)
        self.assertFalse(_environment_is_live_ready(self.store, 'task-env-check'))
        self._seed_host_verified_env('task-env-check', service_ready=True, needs_reverify=True)
        self.assertFalse(_environment_is_live_ready(self.store, 'task-env-check'))
        self._seed_host_verified_env('task-env-check', service_ready=True, needs_reverify=False)
        self.assertTrue(_environment_is_live_ready(self.store, 'task-env-check'))

        # Unverified manifest receipt WITHOUT durable host-verified environment_state NEVER seeds RUNTIME_ENV_STATE!
        self._seed_task('task-unverified-live')
        unver_res = register_dag_research(
            store=self.store, evidence=self.evidence, ids=self.ids,
            task_id='task-unverified-live',
            workflow_profile='web_blackbox_fast',
            manifest={
                'verified_runtime_receipt': {
                    'verified': True,
                    'protocol': 'http',
                    'server_address': 'http://127.0.0.1:8080',
                },
            },
        )
        self.assertEqual(unver_res['workflow_profile'], 'live_target_fast_verify')
        self.assertNotIn(PortType.RUNTIME_ENV_STATE.value, unver_res['seeded_ports'])

        # 2. verifier_only_blind_triage rejects traversal point_ids and requires durable host-verified env
        for bad_pid in ('../pwn', 'a/b', 'pt..1', '.hidden' if False else '../etc/passwd'):
            tid_bad = f'task-bad-{abs(hash(bad_pid))}'
            self._seed_task(tid_bad)
            with self.assertRaises(ValueError):
                register_dag_research(
                    store=self.store, evidence=self.evidence, ids=self.ids,
                    task_id=tid_bad,
                    workflow_profile='verifier_only_blind_triage',
                    manifest={'seed_candidates': [{'point_id': bad_pid, 'entry_point': '/cmd'}]},
                )

        self._seed_task('task-triage')
        self._seed_host_verified_env(
            'task-triage', status='ready', service_ready=True, needs_reverify=False,
            protocol='tcp', server_address='tcp://127.0.0.1:9001',
        )
        tr_res = register_dag_research(
            store=self.store, evidence=self.evidence, ids=self.ids,
            task_id='task-triage',
            workflow_profile='verifier_only_blind_triage',
            manifest={
                'seed_candidates': [{
                    'point_id': 'ext-rce-01',
                    'entry_point': 'tcp://127.0.0.1:9001/cmd',
                    'vuln_class': 'rce',
                    'auth_mode': 'anonymous',
                }],
            },
        )
        self.assertIn(PortType.RUNTIME_ENV_STATE.value, tr_res['seeded_ports'])
        self.assertIn(PortType.STATIC_CANDIDATE_BUNDLE.value, tr_res['seeded_ports'])
        seeded_cand_pkts = list_packets(self.store, 'task-triage', port_type=PortType.STATIC_CANDIDATE_BUNDLE)
        self.assertEqual(seeded_cand_pkts[0].producer_expert_id, 'host_import')
        entries = VulnLedgerReducer.list_entries(self.store, 'task-triage')
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].source_expert_id, 'host_import')
        self.assertIn(entries[0].state, (STATE_STATIC_CANDIDATE, STATE_VERIFYING))
        triage_wo = self.store.load_work_order(tr_res['bootstrapped_work_orders'][0]).record
        self.assertEqual(triage_wo.expert_id, 'dynamic_prober')

        # 3. ProductOperations.start_research(..., workflow_profile='whitebox_source_audit') end-to-end wiring
        src_dir = self.root / 'whitebox_app'
        src_dir.mkdir()
        (src_dir / 'app.py').write_text('def index(): return "ok"\n', encoding='utf-8')
        svc_root = self.root / 'svc_ws'
        svc_root.mkdir()
        svc = build_service(
            db_path=svc_root / 'svc.db',
            evidence_root=svc_root / 'evidence',
            executor=SimpleNamespace(),
            product_id='demo-prod',
        )
        self.addCleanup(svc._store._repo.close)
        self.addCleanup(svc._ids.close)
        started = svc.start_research(
            scope='authorized-lab',
            goal='Audit whitebox source for RCE',
            read_roots=[str(src_dir)],
            workflow_profile='whitebox_source_audit',
        )
        wb_tid = started['task_id']
        reg_ev = registration(svc._store, wb_tid)
        self.assertEqual(reg_ev['workflow_profile'], 'whitebox_source_audit')
        self.assertEqual(reg_ev['manifest']['workflow_profile'], 'whitebox_source_audit')
        wb_orders = [row.record for row in svc._store.list_work_orders(wb_tid)]
        self.assertEqual(len(wb_orders), 1)
        self.assertEqual(wb_orders[0].expert_id, 'api_extractor')

        # 4. native_binary_firmware + 'firmware' stack + BINARY_EXPLOIT_ARTIFACT_SET ledger promotion + TCP capabilities
        self.assertIn('firmware', PORT_BUS_NATIVE_STACKS)
        dep_contract = get_expert_contract('deployment_engineer')
        self.assertIn(CAP_TCP_SERVICE_REACHABLE, dep_contract.outputs[0].emits_capabilities)
        self.assertIn(CAP_LOCAL_HARNESS_READY, dep_contract.outputs[0].emits_capabilities)

        bin_dir = self.root / 'firmware_bin'
        bin_dir.mkdir()
        (bin_dir / 'daemon.elf').write_bytes(b'\x7fELF\x02\x01\x01\x00' + b'\x00' * 56)
        self._seed_task('task-bin', read_roots=(str(bin_dir),))
        bin_res = register_dag_research(
            store=self.store, evidence=self.evidence, ids=self.ids,
            task_id='task-bin', workflow_profile='native_binary_firmware',
            manifest={'detected_stacks': ['firmware']},
        )
        bin_wo = self.store.load_work_order(bin_res['bootstrapped_work_orders'][0]).record
        self.assertEqual(bin_wo.expert_id, 'vuln_mem_primitive')

        mem_art = _put_json(self.evidence, 'task-bin', 'ev-mem', {
            'point_id': 'uaf-1', 'entry_point': 'parse_packet', 'vuln_class': 'use_after_free', 'auth_mode': 'anonymous',
        }, 'points/uaf-1/point.json')
        publish_packet(
            self.store, task_id='task-bin', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_mem_primitive', work_order_id=bin_wo.work_order_id,
            artifacts=[mem_art], summary_meta={'candidate_point_count': 1, 'point_ids': ['uaf-1']}, status=PACKET_ACCEPTED,
        )
        VulnLedgerReducer.ingest_delivery(
            self.store, self.evidence, task_id='task-bin', expert_id='vuln_mem_primitive',
            delivery_id='del-mem', artifacts=[mem_art],
        )
        # Put uaf-1 into CONDITION_BLOCKED waiting for ROP/symbol blueprint; accepting BINARY_EXPLOIT_ARTIFACT_SET reopens it!
        VulnLedgerReducer.record_dynamic_verdict(
            self.store, task_id='task-bin', source_expert_id='vuln_mem_primitive',
            point_id='uaf-1', verdict='condition_blocked', blocking_condition='awaiting symbol offsets',
        )
        self.assertEqual(
            VulnLedgerReducer.get_entry(self.store, 'task-bin', 'vuln_mem_primitive', 'uaf-1').state,
            STATE_CONDITION_BLOCKED,
        )

        harness_art = _put_json(self.evidence, 'task-bin', 'ev-harn', {'server_address': 'tcp://127.0.0.1:4444'}, 'deployment_result.json')
        publish_packet(
            self.store, task_id='task-bin', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-harn',
            artifacts=[harness_art], capabilities=[CAP_TCP_SERVICE_REACHABLE, CAP_LOCAL_HARNESS_READY], status=PACKET_ACCEPTED,
        )
        bp_art = _put_json(self.evidence, 'task-bin', 'ev-bp', {'blueprint': 'rop', 'point_ids': ['uaf-1']}, 'blueprint.json')
        publish_packet(
            self.store, task_id='task-bin', port_type=PortType.BINARY_EXPLOIT_ARTIFACT_SET,
            producer_expert_id='binary_exploit_architect', work_order_id='wo-arch',
            artifacts=[bp_art], summary_meta={'point_ids': ['uaf-1']}, status=PACKET_ACCEPTED,
        )
        reopened_uaf = VulnLedgerReducer.get_entry(self.store, 'task-bin', 'vuln_mem_primitive', 'uaf-1')
        self.assertEqual(reopened_uaf.state, STATE_STATIC_CANDIDATE)
        self.assertTrue(any(r.get('relation') == 'binary_exploit_artifact' for r in reopened_uaf.related_vulns))

        # Verify bypass_tester & unauth_identity_harvester route cleanly over tcp_service_reachable (without http_reachable)!
        publish_packet(
            self.store, task_id='task-bin', port_type=PortType.HARDENING_BYPASS_PLAN_SET,
            producer_expert_id='auth_auditor', work_order_id='wo-auth-plan', status=PACKET_ACCEPTED,
        )
        publish_packet(
            self.store, task_id='task-bin', port_type=PortType.VALIDATED_VULN_REGISTRY,
            producer_expert_id='dynamic_prober', work_order_id='wo-val', status=PACKET_ACCEPTED,
        )

        for ready_expert in (
            'vuln_mem_primitive',
            'vuln_rop_chain',
            'binary_symbol_resolver',
            'heap_layout_planner',
            'runtime_object_forger',
            'remote_oracle_planner',
            'binary_exploit_architect',
            'dynamic_prober',
            'bypass_tester',
            'unauth_identity_harvester',
        ):
            bound, missing = resolve_inputs_for_expert(self.store, 'task-bin', ready_expert)
            self.assertEqual(missing, [], f'{ready_expert} unexpectedly blocked: {missing}')
            if ready_expert == 'dynamic_prober':
                self.assertIn('binary_artifacts', bound)

        # Native binary target with static candidates skips api_extractor in spine_next!
        bin_view = build_planner_view(self.store, 'task-bin')
        self.assertIn('binary_symbol_resolver', bin_view['recommended_rce_specialists'])
        self.assertNotIn('api_extractor', bin_view['spine_next'])

    def test_sticky_lead_4th_slot_soft_fence_benign_redundant_handoffs_and_contract_hint(self):
        tid = 'task-ux-flow'
        self._seed_task(tid)
        self._seed_task('task-other')
        register_dag_research(store=self.store, evidence=self.evidence, ids=self.ids, task_id=tid, bootstrap=False)

        # 1. work_reuse tolerates clipped '…' goal/acceptance echoed back from lead_context projection
        long_goal = 'Audit every unauthenticated deserialization and template rendering endpoint across all modules ' * 4
        clipped_goal = _clip_text(long_goal, 240)
        self.assertTrue(clipped_goal.endswith('…'))
        wo = WorkOrder(
            work_order_id='wo-long',
            task_id=tid,
            goal=long_goal,
            acceptance=('Verify all 18 semantic units ' * 10,),
            expert_id='vuln_code_exec',
            status=statuses.PENDING,
            operation='research',
        )
        self.store.create_work_order(wo)
        echoed = ProposedWorkOrder(
            profile_id='vuln_code_exec',
            goal=clipped_goal,
            priority=wo.priority,
            work_order_id='wo-long',
            acceptance=(_clip_text(wo.acceptance[0], 200),),
            operation=wo.operation,
        )
        inherited = inherit_reuse(self.store, tid, echoed)
        self.assertEqual(inherited.goal, long_goal)
        self.assertFalse(reuse_problem(self.store, tid, inherited))

        # 2. Both dict and string-prefixed handoff_exposure / observed_surface_signals / prerequisite_handoff
        # survive 10-item prose truncation while keeping len <= 5!
        items = (
            [f'prose-{i}' for i in range(10)]
            + [
                'handoff_exposure[/internal/actuator]: unauth management port 8081',
                'observed_surface_signals: hessian + groovy-console',
                {'handoff_exposure': '/internal/jmx', 'kind': 'surface'},
            ]
        )
        compacted = _compact_open_items(items)
        self.assertLessEqual(len(compacted), 5)
        self.assertTrue(any(isinstance(x, str) and x.startswith('handoff_exposure[') for x in compacted))
        self.assertTrue(any(isinstance(x, str) and x.startswith('observed_surface_signals:') for x in compacted))
        self.assertTrue(any(isinstance(x, dict) and x.get('handoff_exposure') == '/internal/jmx' for x in compacted))
        self.assertLessEqual(len(_compact_open_items([f'plain-{i}' for i in range(12)])), 5)

        # 3. Sticky lead_waiting 4th-slot reservation + cross-task global/provider protection without per-task leak
        self.repo.save('conversations', 'conv-1', {'conversation_id': 'conv-1', 'task_id': tid}, 0)
        self.repo.save('conversation_messages', 'msg-disc', {
            'message_id': 'msg-disc', 'conversation_id': 'conv-1', 'task_id': tid,
            'role': 'user', 'agent_id': None, 'audience': 'lead', 'status': 'delivered',
            'routing_state': 'discussion', 'reply_status': 'answered',
        }, 0)
        self.assertEqual(input_snapshot(self.store, tid), ())

        policy = SchedulingPolicy(max_inflight=16, max_inflight_per_task=4, provider_max_inflight=8, provider_id='custom')
        three_running = [
            Session(session_id=f's-{i}', task_id=tid, work_order_id=f'w-{i}', role='expert', status='running', provider_id='custom')
            for i in range(3)
        ]
        self.assertIsNone(reserved_capacity_reason(self.store, tid, policy, three_running, [], 8))

        # Lead records demand, then KernelLoop overwrites role='expert' -> sticky lead_waiting still reserves 4th slot!
        record_demand(self.store, tid, 'custom', 1000.0, role='lead')
        record_demand(self.store, tid, 'custom', 1001.0, role='expert')
        self.assertEqual(self.repo.load('scheduling_demands', tid)[0]['role'], 'expert')
        self.assertTrue(self.repo.load('scheduling_demands', tid)[0]['lead_waiting'])
        self.assertIsNotNone(reserved_capacity_reason(self.store, tid, policy, three_running, [], 8))

        # Clearing Lead demand immediately releases the 4th slot again!
        clear_lead_demand(self.store, tid)
        self.assertIsNone(reserved_capacity_reason(self.store, tid, policy, three_running, [], 8))

        # Cross-task isolation: task-other having lead_waiting=True does NOT block tid's 4th slot when global/provider have headroom,
        # BUT DOES protect the final global/provider slot when global/provider capacity is at max - 1!
        record_demand(self.store, 'task-other', 'custom', 1002.0, role='lead')
        self.assertIsNone(reserved_capacity_reason(self.store, tid, policy, three_running, [], 8))
        tight_global = SchedulingPolicy(max_inflight=4, max_inflight_per_task=4, provider_max_inflight=8, provider_id='custom')
        self.assertIn(
            'reserved for Lead responses',
            reserved_capacity_reason(self.store, tid, tight_global, three_running, [], 8) or '',
        )
        clear_lead_demand(self.store, 'task-other')

        # Pre-task (task_id=None) pending conversation message also protects the final global slot!
        self.repo.save('conversations', 'conv-pre', {'conversation_id': 'conv-pre', 'task_id': None}, 0)
        self.repo.save('conversation_messages', 'msg-pre', {
            'message_id': 'msg-pre', 'conversation_id': 'conv-pre', 'task_id': None,
            'role': 'user', 'agent_id': None, 'audience': 'lead', 'status': 'delivered',
            'routing_state': 'received', 'reply_status': 'queued',
        }, 0)
        self.assertIsNone(reserved_capacity_reason(self.store, tid, policy, three_running, [], 8))
        self.assertIn(
            'reserved for Lead responses',
            reserved_capacity_reason(self.store, tid, tight_global, three_running, [], 8) or '',
        )
        self.repo.save('conversation_messages', 'msg-pre', {
            'message_id': 'msg-pre', 'conversation_id': 'conv-pre', 'task_id': None,
            'role': 'user', 'agent_id': None, 'audience': 'lead', 'status': 'delivered',
            'routing_state': 'discussion', 'reply_status': 'answered',
        }, 1)

        # 4. Soft Fence: unclassified chat on tid does NOT freeze _auto_fast_lane_blocked (:auto_verify / :auto_extract)
        bind_research_contract(self.store, self.store.load_task(tid).record, 1000.0)
        self.store.append_event(self.ids.mint('plan'), {
            'kind': 'plan', 'task_id': tid, 'lead_session_id': 'lead-0',
            'planning_inputs': [], 'operator_note_count': 0, 'review_only': False,
        })
        self.repo.save('conversation_messages', 'msg-chat', {
            'message_id': 'msg-chat', 'conversation_id': 'conv-1', 'task_id': tid,
            'role': 'user', 'agent_id': None, 'audience': 'lead', 'status': 'delivered',
            'routing_state': 'received', 'reply_status': 'queued',
        }, 0)
        mount_supply = KnowledgeSupply(self.root / 'kb_mount')
        mount_supply.begin_task(product_id='demo-prod', task_id=tid)
        kernel = KernelLoop(
            store=self.store,
            executor=SimpleNamespace(
                run=lambda req: SessionResult(
                    req.task_id,
                    {
                        'progress_narrative': 'Materialize sqli and benign duplicate code_exec.',
                        'stop_recommendation': False,
                        'next_work_orders': [
                            {
                                'expert_id': 'vuln_sqli',
                                'goal': 'Audit SQL injection sinks across all endpoints.',
                                'acceptance': ['Deliver valid SQLi static audit bundle.'],
                                'priority': 1,
                            },
                            {
                                'expert_id': 'vuln_code_exec',
                                'goal': long_goal,
                                'acceptance': list(wo.acceptance),
                                'priority': 1,
                            },
                        ],
                    },
                    UsageRecord(complete=True),
                )
            ),
            lease_manager=LeaseManager(self.store, self.clock),
            evidence_store=self.evidence,
            clock=self.clock,
            ids=self.ids,
            mount=mount_supply,
            product_id='demo-prod',
        )
        conductor = ConductorLoop(
            store=self.store,
            executor=kernel._executor,
            kernel_loop=kernel,
            ids=self.ids,
            mount=kernel._mount,
            product_id='demo-prod',
        )
        # Unclassified chat reserves 4th interactive slot for Lead, yet NEVER freezes :auto_verify fast lane!
        self.assertIsNotNone(reserved_capacity_reason(self.store, tid, policy, three_running, [], 8))
        self.assertFalse(conductor._auto_fast_lane_blocked(self.store, tid))

        # Settling the chat message as 'discussion' allows plan_round to run; benign duplicate vuln_code_exec
        # gets ProposalVerdict(benign_redundant=True) and NEVER leaves stale planning_rejected!
        self.repo.save('conversation_messages', 'msg-chat', {
            'message_id': 'msg-chat', 'conversation_id': 'conv-1', 'task_id': tid,
            'role': 'user', 'agent_id': None, 'audience': 'lead', 'status': 'delivered',
            'routing_state': 'discussion', 'reply_status': 'answered',
        }, 1)
        dup_check = distinct_proposals(self.store, tid, [
            conductor._proposal_verdicts(
                self.store,
                self.store.load_task(tid).record,
                Plan(next_work_orders=(ProposedWorkOrder(
                    goal=long_goal, profile_id='vuln_code_exec', priority=1,
                    acceptance=wo.acceptance, operation='research',
                ),)),
                kernel.mount_report(tid),
                (),
            )[0]
        ])
        self.assertTrue(dup_check[0].benign_redundant)

        plan_res = conductor.plan_round(tid)
        self.assertEqual(len(plan_res.materialized), 1)
        self.assertFalse(plan_res.plan_rejected)
        self.assertIsNone(blocked_problem(self.store, tid))

        # Verify _can_auto_requeue_without_lead requires _has_prober_runtime_env for runtime/prober orders
        # and refuses when routeable_gaps exist!
        wo_done_ce = WorkOrder(
            'wo-done-ce', tid, 'completed static', ('Deliver static bundle',),
            'vuln_code_exec', status=statuses.COMPLETED, operation='research',
        )
        self.store.create_work_order(wo_done_ce)
        self.store.append_delivery('del-901', {
            'delivery_id': 'del-901', 'work_order_id': 'wo-done-ce',
            'session_id': 'sess-done-ce', 'attempt': 1, 'disposition': 'accepted',
            'reason': 'ok', 'output': {}, 'artifacts': [],
        })
        # With pending static vuln_sqli +wo-long and clean static result, coalescing succeeds once
        self.assertTrue(
            conductor._can_auto_requeue_without_lead(
                tid, frozenset({('result', 'wo-done-ce', 'completed', 'del-901')}),
            )
        )
        # Once a routeable runtime_prerequisite_gap exists, _can_auto_requeue_without_lead MUST return False!
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'runtime_prerequisite_gap_recorded',
            'task_id': tid,
            'work_order_id': 'wo-long',
            'request_id': 'req-gap-auto',
            'gaps': [{'gap_id': 'g-port-9000', 'condition_kind': 'missing_listener'}],
        })
        self.assertFalse(
            conductor._can_auto_requeue_without_lead(
                tid, frozenset({('result', 'wo-done-ce', 'completed', 'del-901')}),
            )
        )

        # 5. Multi-model 4-line deterministic Delivery contract reminder & SHARED_PRODUCT_NOTES
        sess_stub = SimpleNamespace(acceptance_items=({'id': 'c1'}, {'id': 'c2'}))
        reminder = build_delivery_contract_reminder(wo, sess_stub)
        self.assertIn('chat_completions', reminder)
        self.assertIn('anthropic_messages', reminder)
        self.assertIn('wo-long', reminder)
        self.assertIn('c1, c2', reminder)
        full_prompt = build_expert_prompt('{"work_order_id": "wo-long"}', wo, self.store, session=sess_stub)
        self.assertIn('Deterministic Delivery contract reminder', full_prompt)

        self.store.append_decision('op-sup-1', {
            'by': 'operator', 'task_id': tid, 'disposition': 'note',
            'note': 'Check /api/v2/groovy-console on port 8081',
            'audience': 'lead', 'input_id': 'msg-sup-1', 'input_status': 'queued',
        })
        ConductorLoop._maybe_publish_shared_product_notes(
            conductor,
            self.store,
            tid,
            'lead-1',
            ({'input_id': 'msg-sup-1', 'disposition': 'accepted', 'next_step': 'Prioritize groovy-console probe'},),
        )
        note_pkts = list_packets(self.store, tid, port_type=PortType.SHARED_PRODUCT_NOTES)
        self.assertEqual(len(note_pkts), 1)
        self.assertEqual(note_pkts[0].summary_meta['source'], 'operator_advisory')

        self.store.append_event('evt-zd-1', {
            'kind': 'zero_day_exported', 'task_id': tid,
            'payload': {'vul_name': 'v1', 'directory_path': '0day/v1'},
        })
        self.store.append_event('evt-zd-2', {
            'kind': 'zero_day_retracted', 'task_id': tid,
            'payload': {'vul_name': 'v1', 'directory_path': '0day/v1', 'reason': 'refuted'},
        })
        health = build_task_observability(self.store, tid)
        self.assertEqual(health['progress_axes']['goal']['retracted_zero_days'], 1)
        self.assertIn('refuted_candidates', health['progress_axes']['goal'])

    def test_workflow_profile_end_to_end_across_plumb_json_env_cli_and_terminal(self):
        import io
        import json
        import os
        from unittest.mock import patch

        from plumb.cli.main import main as cli_main
        from plumb.cli.terminal_runner import _start_task as terminal_start_task
        from plumb.contracts.terminal_settings import TerminalSettings
        from plumb.runtime_boot import terminal_defaults
        from plumb.service.dialogue_action_start import _ensure_dag_port_bus
        from plumb.service.facade import build_service

        src_dir = self.root / 'whitebox_src'
        src_dir.mkdir()
        (src_dir / 'Controller.java').write_text('public class Controller {}', encoding='utf-8')

        ws = self.root / 'ws_profile_e2e'
        ws.mkdir()
        (ws / 'plumb.json').write_text(
            json.dumps({
                'research': {
                    'scope': f'Terminal research within explicitly authorized local paths: {src_dir}',
                    'read_roots': [str(src_dir)],
                    'workflow_profile': 'whitebox_source_audit',
                },
            }),
            encoding='utf-8',
        )

        # 1) terminal_defaults(ws) preserves research.workflow_profile from plumb.json
        t_settings = terminal_defaults(ws)
        self.assertIsNotNone(t_settings)
        self.assertEqual(t_settings.workflow_profile, 'whitebox_source_audit')

        # 2) cli_main(['start', ...]) without explicit --profile picks up plumb.json research.workflow_profile!
        svc_root = self.root / 'svc_e2e_ws'
        svc_root.mkdir()
        svc = build_service(
            db_path=svc_root / 'svc.db',
            evidence_root=svc_root / 'evidence',
            executor=SimpleNamespace(),
            product_id='demo-prod',
        )
        self.addCleanup(svc._store._repo.close)
        self.addCleanup(svc._ids.close)
        out_cli = io.StringIO()
        code = cli_main(
            [
                '--workspace', str(ws),
                'start',
                '--scope', t_settings.scope,
                '--goal', 'Audit local Java controller',
                '--read-root', str(src_dir),
            ],
            service_factory=lambda _args: svc,
            out=out_cli,
        )
        self.assertEqual(code, 0, out_cli.getvalue())
        cli_task_id = json.loads(out_cli.getvalue())['data']['task_id']
        cli_pkts = list_packets(svc._store, cli_task_id, port_type=PortType.EXTRACTED_TREE)
        self.assertEqual(len(cli_pkts), 1)
        self.assertIn('source_readable', cli_pkts[0].capabilities)

        # 3) Terminal --goal / adaptive start (without artifacts) seeds profile ports via ensure_task_port_bus!
        term_res = terminal_start_task(
            svc,
            'Audit local source via terminal --profile whitebox_source_audit',
            TerminalSettings(
                scope=t_settings.scope,
                read_roots=(str(src_dir),),
                workflow_profile='whitebox_source_audit',
            ),
            goal_criteria=('Verify all Java endpoints',),
        )
        term_pkts = list_packets(svc._store, term_res['task_id'], port_type=PortType.EXTRACTED_TREE)
        self.assertEqual(len(term_pkts), 1)
        self.assertIn('source_readable', term_pkts[0].capabilities)

        # 4) Conversation / dialogue_action_start._ensure_dag_port_bus seeds profile ports too,
        # and PLUMB_WORKFLOW_PROFILE env fallback (including alias web_blackbox_fast) resolves cleanly!
        conv_task = svc.start(
            scope=t_settings.scope,
            goal='Audit via TUI chat start',
            read_roots=(str(src_dir),),
        )
        _ensure_dag_port_bus(svc, conv_task['task_id'], t_settings.as_dict())
        conv_pkts = list_packets(svc._store, conv_task['task_id'], port_type=PortType.EXTRACTED_TREE)
        self.assertEqual(len(conv_pkts), 1)

        with patch.dict(os.environ, {'PLUMB_WORKFLOW_PROFILE': 'whitebox_source_audit'}, clear=False):
            env_res = svc.start_research(
                scope=t_settings.scope,
                goal='Audit via PLUMB_WORKFLOW_PROFILE env var',
                read_roots=(str(src_dir),),
                bootstrap=False,
            )
            env_pkts = list_packets(svc._store, env_res['task_id'], port_type=PortType.EXTRACTED_TREE)
            self.assertEqual(len(env_pkts), 1)

    def test_wf05_online_port_gate_enforces_vuln_code_exec_semantic_unit_policy(self):
        from plumb.kernel.expert_policy import bind_exit_gate, expert_policy
        from plumb.kernel.port_gate import validate_expert_outputs
        from plumb.kernel.records import WorkOrder
        from plumb.modules.knowledge import mount
        from plumb.persistence.evidence_store import EvidenceStore

        mounted = mount(self.root / 'kb_ws', product_id='demo-prod')
        entry = next(e for e in mounted['experts'] if e['expert_id'] == 'vuln_code_exec')
        wo = WorkOrder(
            work_order_id='wo-wf05',
            task_id='task-wf05',
            goal='Audit code execution sinks',
            acceptance=('cover all semantic units',),
            expert_id='vuln_code_exec',
            status=statuses.RUNNING,
            artifact_contract={
                'output_ports': ['VULN_CANDIDATES'],
            },
        )
        bound = bind_exit_gate(wo, expert_policy(entry))
        self.assertIn('port_static_coverage_policy', bound.artifact_contract)
        policy = bound.artifact_contract['port_static_coverage_policy']
        self.assertEqual(policy.get('unit'), 'semantic_unit')
        self.assertEqual(len(policy.get('required_sub_item_ids') or ()), len(CODE_EXEC_UNITS))

        ev_store = EvidenceStore(self.root / 'wf05_ev')
        tid = 'task-wf05'
        ev_csv = ev_store.put(
            tid, 'ev-csv',
            (
                'coverage_id,baseline_key,baseline_identifier,sub_item_id,row_locator,group_id,'
                'analysis_state,result,trace_ref,class_state,class_reason,evidence_refs,point_ids,'
                'gap_ids,unresolved_reason,makeup_owner,next_step\n'
                'cov-1,route_registry,GET /ping,ce01-os-command-string,App.java:10,,'
                'direct,not_applicable,,other,No sink,"[""ev-1""]","[]","[]",,,\n'
            ).encode('utf-8'),
            kind='artifact',
        )
        ev_json = ev_store.put(
            tid, 'ev-json',
            json.dumps({
                'schema': 'vuln-static-audit/v1',
                'declared_summary': {'total_rows': 1, 'candidate_count': 0},
                'groups': [],
                'traces': [],
                'gaps': [],
            }).encode('utf-8'),
            kind='artifact',
        )
        ev_md = ev_store.put(
            tid, 'ev-md',
            '# Audit\n\n```json static-audit-summary\n{"candidate_count": 0}\n```\n'.encode('utf-8'),
            kind='artifact',
        )
        problems = validate_expert_outputs(
            'vuln_code_exec',
            [
                {'relative_path': 'coverage_matrix.csv', 'artifact_ref': ev_csv.id},
                {'relative_path': 'coverage_reconciliation.json', 'artifact_ref': ev_json.id},
                {'relative_path': 'analysis_report.md', 'artifact_ref': ev_md.id},
            ],
            ev_store,
            tid,
            work=bound,
        )
        self.assertTrue(problems)
        self.assertIn('exec-eval-boundary', '\n'.join(problems))

    def test_wf06_binary_exploit_planning_blind_review_notes_opt_and_strict_lineage(self):
        from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, PortType
        from plumb.kernel.port_publication import has_positive_findings
        from plumb.kernel.vuln_ledger import VulnLedgerReducer

        binary_planners = {
            'binary_symbol_resolver': 'module_resolution_index.csv',
            'heap_layout_planner': 'reclaim_index.csv',
            'runtime_object_forger': 'fake_object_index.csv',
            'remote_oracle_planner': 'oracle_index.csv',
            'binary_exploit_architect': 'binary_exploit_index.csv',
        }
        # 1) All 5 binary planning experts mount _NOTES_OPT while Class-B review_* stay isolated
        for eid, csv_name in binary_planners.items():
            contract = EXPERT_IO_REGISTRY[eid]
            opt_types = {p.port_type for p in contract.inputs if not p.required}
            self.assertIn(PortType.SHARED_PRODUCT_NOTES, opt_types, f'{eid} missing _NOTES_OPT')
            # Non-empty CSV MUST trigger positive findings -> Class-B review_falsifier blind review!
            self.assertTrue(
                has_positive_findings(
                    eid,
                    None,
                    [{'relative_path': csv_name, 'content': 'col_a,col_b\nval_1,val_2\n'}],
                    None,
                    'task-wf06',
                ),
                f'{eid} with non-empty {csv_name} failed to trigger blind review',
            )
            self.assertFalse(
                has_positive_findings(
                    eid,
                    None,
                    [{'relative_path': csv_name, 'content': 'col_a,col_b\n'}],
                    None,
                    'task-wf06',
                ),
            )
        for review_eid in (
            'review_reanalyst', 'review_falsifier', 'review_attack_validator',
            'review_oracle', 'review_merge_auditor',
        ):
            contract = EXPERT_IO_REGISTRY[review_eid]
            all_in = {p.port_type for p in contract.inputs}
            self.assertNotIn(PortType.SHARED_PRODUCT_NOTES, all_in, f'{review_eid} must stay blind')

        # 2) link_binary_exploit_artifacts NEVER fabricates unmatched vuln_mem_primitive candidates
        #    and NEVER blanket-reopens unrelated CONDITION_BLOCKED entries!
        repo = Repository(self.root / 'wf06.db')
        self.addCleanup(repo.close)
        store = KernelStore(repo)
        tid = 'task-wf06'
        store.create_task(Task(tid, 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING))
        from plumb.kernel.vuln_ledger import STATE_CONDITION_BLOCKED, STATE_STATIC_CANDIDATE
        VulnLedgerReducer.record_static_candidates(
            store,
            task_id=tid,
            source_expert_id='vuln_mem_primitive',
            delivery_id='del-static-1',
            point_ids=['PT-TARGET', 'PT-OTHER'],
        )
        for pid in ('PT-TARGET', 'PT-OTHER'):
            VulnLedgerReducer.record_dynamic_verdict(
                store,
                task_id=tid,
                source_expert_id='vuln_mem_primitive',
                point_id=pid,
                verdict='condition_blocked',
                delivery_id=f'del-dyn-{pid}',
            )
        # Passing an unmatched point_id 'PT-GHOST' MUST NOT invent a new candidate AND MUST NOT reopen PT-OTHER!
        VulnLedgerReducer.link_binary_exploit_artifacts(
            store,
            task_id=tid,
            producer_expert_id='binary_symbol_resolver',
            delivery_id='del-bin-1',
            summary_meta={'point_ids': ['PT-GHOST', 'PT-TARGET']},
        )
        after = {e.point_id: e for e in VulnLedgerReducer.list_entries(store, tid)}
        self.assertNotIn('PT-GHOST', after)
        self.assertEqual(after['PT-TARGET'].state, STATE_STATIC_CANDIDATE)
        self.assertEqual(after['PT-OTHER'].state, STATE_CONDITION_BLOCKED)

        # WF-B3: empty summary_meta AND empty delivery_id MUST ALSO stay fail-closed (never blanket-reopen PT-OTHER)!
        VulnLedgerReducer.link_binary_exploit_artifacts(
            store,
            task_id=tid,
            producer_expert_id='binary_symbol_resolver',
            delivery_id='',
            summary_meta={},
        )
        after_empty = {e.point_id: e for e in VulnLedgerReducer.list_entries(store, tid)}
        self.assertEqual(after_empty['PT-OTHER'].state, STATE_CONDITION_BLOCKED)


if __name__ == '__main__':
    unittest.main()
