"""Task-17 forensic root-cause & regression-tightening suite.

Covers all 3-team signed-off Task-17 P0/P1/P2 fixes:
1. P0-1: coverage.py tightens CANCELLED filtering to ONLY skip exploratory waits closed by
   exploratory_wait_closed_on_goal_verified (plus host:limited_report), preventing silent
   evaporation of abnormally cancelled research obligations under §4.1.
2. P0-2: report_writer enters explicit transient WAITING(waiting_for='inflight_static_audit')
   when closed 0-candidate StaticCandidateBundle exists alongside in-flight static audits,
   auto-rearming on ANY static producer exit (including blocked/cancelled) and failing closed
   into blocked/port_inputs_unavailable if an in-flight audit produces a positive candidate.
3. P0-3: lab_ssh.py 4 receipt-recovery exits (cancel-timeout probe + 25s grace, transport-error
   probe without claiming succeeded/output_complete, submission-error probe, _PooledSSHLab fresh
   reconnect even when _reused_from_pool=False), LabService bounded 1x inline reconcile_receipt
   probe, runtime_failures non-destructive PAUSING fence for remote-lab-only unconfirmed cleanup,
   and report_cleanup.py aggregating only recorded_only layers while keeping untracked='unknown'.
4. P0-4: adaptive_environment.tool_names excluding plumb_lab_verify for pure static vuln_* experts.
5. P1-1/P1-2: environment_state.invalidate() preserving needs_reverify/invalidated_reason +
   public_summary splitting runtime_env_published vs service_ready; preparation_runner &
   preparation_constraints SSoT archive_extract_disk (64 MiB) + plumb_lab_run guidance;
   and host_tools broadcasting unavailable controller preparation_tools.
6. P1-3/P2: gate.py substantive upstream filtering & baseline-delta repeat guards (deployment_engineer
   and zero-candidate free_auditor/vuln_* with legal target/note/upstream exemptions),
   port_bus planner view zero-candidate/inflight_static projections, and goal.py narrow 5-condition
   batch throttle avoiding 1:1 Lead wakeup churn.
"""

from __future__ import annotations

import ast
from contextlib import contextmanager
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plumb.adapters import lab_ssh
from plumb.adapters.lab_ssh import RUNNER_PROTOCOL, SSHLab, _PooledSSHLab
from plumb.adapters.preparation_runner import MAX_FILE, member_capture_limit_message
from plumb.contracts.adaptive_environment import tool_names
from plumb.contracts.deployment_policy import policy_from_config
from plumb.executor.base import ExecutorError
from plumb.contracts.host_tools import tool_specs
from plumb.contracts.io_registry import PortType
from plumb.contracts.plan import ProposedWorkOrder
from plumb.kernel import IdSequencer, KernelStore, statuses
from plumb.kernel.gates import ACCEPTED
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.limited_report import STAGE as LIMITED_STAGE
from plumb.kernel.material_input_state import (
    INFLIGHT_STATIC_WAIT,
    current_input_blocker,
    reconcile_on_static_producer_exit,
)
from plumb.kernel.port_bus import (
    CAP_HTTP_REACHABLE,
    PACKET_ACCEPTED,
    build_planner_view,
    publish_packet,
)
from plumb.kernel.product_material_admission import bind_product_material_inputs
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.runtime_failures import record_failure, settle_failed_session
from plumb.kernel.store import Stored
from plumb.persistence import environment_state
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import SessionRuntime
from plumb.service import adaptive_environment
from plumb.service.lab import LabService
from plumb.service.preparation_constraints import archive_limit_issue
from plumb.service.public_summary import research_summary
from plumb.workflow.conductor import gate as proposal_gate
from plumb.workflow.conductor.coverage import is_fully_covered, open_criteria
from plumb.workflow.conductor.goal import _dispatch_goal_work, _goal_claim_allowed
from plumb.workflow.dag_engine import ensure_task_port_bus
from plumb.workflow.report_cleanup import recorded_cleanup
from plumb.kernel.runtime_failures import retry_state
from plumb.service.recovery import _finish as finish_recovery
from plumb.service.task_controls import _requeue_paused


class Task17RootCauseFixesTest(unittest.TestCase):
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

    # ------------------------------------------------------------------
    # P0-1: coverage.py tightens CANCELLED skip (no silent evaporation)
    # ------------------------------------------------------------------
    def test_p0_1_coverage_only_skips_goal_closed_exploratory_cancelled(self):
        task_id = 't17-p0-1'
        self._create_task(task_id)
        # wo-265 (blocked) replaced by wo-276 (abnormally CANCELLED by CANCELLING)
        self.store.create_work_order(WorkOrder(
            'wo-265', task_id, 'Audit code exec', ('crit-ce-1',), 'vuln_code_exec',
            status=statuses.BLOCKED, attempts=3,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-276', task_id, 'Audit code exec repl', ('crit-ce-1',), 'vuln_code_exec',
            status=statuses.CANCELLED, attempts=1, replacement_of='wo-265',
        ))
        # Standalone abnormally cancelled wo-281
        self.store.create_work_order(WorkOrder(
            'wo-281', task_id, 'Static review', ('crit-static-1',), 'surface_mapper',
            status=statuses.CANCELLED, attempts=1,
        ))
        # Legitimately closed exploratory wait wo-231 (Task-16 pattern)
        self.store.create_work_order(WorkOrder(
            'wo-231', task_id, 'Exploratory wait', ('crit-exp-1',), 'unauth_identity_harvester',
            status=statuses.CANCELLED, attempts=1,
        ))
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'exploratory_wait_closed_on_goal_verified', 'task_id': task_id,
            'work_order_id': 'wo-231', 'goal_verification_work_order_id': 'wo-goal',
            'goal_verification_delivery_id': 'del-99', 'criteria_marked_met': False,
        })
        # Cancelled host:limited_report wo-258
        self.store.create_work_order(WorkOrder(
            'wo-258', task_id, 'Old snapshot', ('crit-lim-1',), 'report_writer',
            status=statuses.CANCELLED, research_stage=LIMITED_STAGE,
        ))
        gaps = open_criteria(self.store, task_id)
        gap_wos = {row.work_order_id for row in gaps}
        # wo-276 and wo-281 MUST remain visible (no §4.1 silent evaporation!);
        # wo-265 is superseded by wo-276 (no double-count), wo-231 & wo-258 legitimately excluded.
        self.assertEqual(gap_wos, {'wo-276', 'wo-281'})
        self.assertFalse(is_fully_covered(self.store, task_id))

    # ------------------------------------------------------------------
    # P0-2: report_writer inflight_static_audit wait & auto-rearm
    # ------------------------------------------------------------------
    def test_p0_2_report_writer_inflight_static_wait_and_auto_rearm_on_blocked_cancelled_exit(self):
        task_id = 't17-p0-2'
        self._create_task(task_id)
        # Completed 0-candidate static audit wo-274
        self.store.create_work_order(WorkOrder(
            'wo-274', task_id, 'Deser audit', ('ok',), 'vuln_deserialization',
            status=statuses.COMPLETED, attempts=1,
        ))
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_deserialization', work_order_id='wo-274', delivery_id='del-10',
            summary_meta={'candidate_count': 0, 'point_ids': []}, status=PACKET_ACCEPTED,
        )
        # Two in-flight static audits (wo-285 RUNNING, wo-286 PENDING)
        self.store.create_work_order(WorkOrder(
            'wo-285', task_id, 'Code exec', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-286', task_id, 'Route bypass', ('ok',), 'vuln_route_bypass', status=statuses.PENDING, attempts=0,
        ))
        # report_writer wo-284 attempts material binding while wo-285/wo-286 are in-flight
        self.store.create_work_order(WorkOrder(
            'wo-284', task_id, 'Final 0-candidate report', ('report done',), 'report_writer',
            status=statuses.PENDING, attempts=0,
        ))
        bound = bind_product_material_inputs(
            self.store, self.evidence, self.ids, self.store.load_work_order('wo-284'),
        )
        self.assertIsNone(bound)
        wo_284 = self.store.load_work_order('wo-284').record
        self.assertEqual(wo_284.status, statuses.WAITING)
        self.assertEqual(wo_284.waiting_for, INFLIGHT_STATIC_WAIT)
        self.assertIn('wo-285', wo_284.wait_reason)
        self.assertIn('wo-286', wo_284.wait_reason)
        blk = current_input_blocker(self.store, wo_284)
        self.assertEqual(blk['code'], INFLIGHT_STATIC_WAIT)

        # wo-285 exits via BLOCKED (no new accepted packet!) -> wo-284 updates wait_reason to wo-286
        st_285 = self.store.load_work_order('wo-285')
        self.store.save_work_order(Stored(st_285.record.with_status(statuses.BLOCKED), st_285.revision))
        rearmed_1 = reconcile_on_static_producer_exit(
            self.store, self.evidence, self.ids, self.store.load_work_order('wo-285').record,
            reason='wo-285 blocked',
        )
        self.assertEqual(rearmed_1, ())
        wo_284_mid = self.store.load_work_order('wo-284').record
        self.assertEqual(wo_284_mid.status, statuses.WAITING)
        self.assertNotIn('wo-285', wo_284_mid.wait_reason)
        self.assertIn('wo-286', wo_284_mid.wait_reason)

        # wo-286 exits via CANCELLED (still zero new accepted packets!) -> wo-284 AUTO-REARMS to PENDING!
        st_286 = self.store.load_work_order('wo-286')
        self.store.save_work_order(Stored(st_286.record.with_status(statuses.CANCELLED), st_286.revision))
        rearmed_2 = reconcile_on_static_producer_exit(
            self.store, self.evidence, self.ids, self.store.load_work_order('wo-286').record,
            reason='wo-286 cancelled',
        )
        self.assertEqual(rearmed_2, ('wo-284',))
        wo_284_ready = self.store.load_work_order('wo-284').record
        self.assertEqual(wo_284_ready.status, statuses.PENDING)
        self.assertEqual(wo_284_ready.waiting_for, '')

        # Fail-closed check: if a late static audit instead produces a positive candidate,
        # report_writer MUST transition to blocked/port_inputs_unavailable (not jump ahead of dynamic_prober)!
        task_pos = 't17-p0-2-pos'
        self._create_task(task_pos)
        self.store.create_work_order(WorkOrder(
            'wo-s1', task_pos, 'Zero audit', ('ok',), 'vuln_deserialization', status=statuses.COMPLETED, attempts=1,
        ))
        publish_packet(
            self.store, task_id=task_pos, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_deserialization', work_order_id='wo-s1', delivery_id='del-20',
            summary_meta={'candidate_count': 0, 'point_ids': []}, status=PACKET_ACCEPTED,
        )
        self.store.create_work_order(WorkOrder(
            'wo-s2', task_pos, 'Code exec', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-rep', task_pos, 'Report', ('ok',), 'report_writer', status=statuses.PENDING, attempts=0,
        ))
        self.assertIsNone(bind_product_material_inputs(
            self.store, self.evidence, self.ids, self.store.load_work_order('wo-rep'),
        ))
        self.assertEqual(self.store.load_work_order('wo-rep').record.waiting_for, INFLIGHT_STATIC_WAIT)
        # wo-s2 completes with 1 positive candidate!
        st_s2 = self.store.load_work_order('wo-s2')
        self.store.save_work_order(Stored(st_s2.record.with_status(statuses.COMPLETED), st_s2.revision))
        publish_packet(
            self.store, task_id=task_pos, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_code_exec', work_order_id='wo-s2', delivery_id='del-21',
            summary_meta={'candidate_count': 1, 'point_ids': ['pt-rce-1']}, status=PACKET_ACCEPTED,
        )
        rearmed_pos = reconcile_on_static_producer_exit(
            self.store, self.evidence, self.ids, self.store.load_work_order('wo-s2').record,
            reason='wo-s2 completed with candidate',
        )
        self.assertEqual(rearmed_pos, ())
        wo_rep_after = self.store.load_work_order('wo-rep').record
        self.assertEqual(wo_rep_after.status, statuses.BLOCKED)
        self.assertEqual(wo_rep_after.waiting_for, 'port_inputs_unavailable')

    # ------------------------------------------------------------------
    # P0-3: lab_ssh 4 exits, inline reconcile, PAUSING fence, report_cleanup
    # ------------------------------------------------------------------
    def test_p0_3_lab_ssh_receipt_recovery_inline_reconcile_pause_fence_and_report_cleanup(self):
        # (a) Cancellation grace >= 25s
        self.assertGreaterEqual(lab_ssh.REMOTE_CANCELLATION_GRACE_SECONDS, 25.0)

        # (b) Cancel-timeout branch probes final durable receipt (preserving timed_out=True, status='failed')
        class SilentCancelChannel:
            def __init__(self):
                self.sent = []
            def recv_ready(self): return False
            def recv_stderr_ready(self): return False
            def exit_status_ready(self): return False
            def sendall(self, data): self.sent.append(data)

        final_cancel = {
            'runner_protocol': RUNNER_PROTOCOL, 'operation_id': 'lab-15802',
            'event': 'finished', 'exit_code': 143, 'cancelled': True, 'cleanup_confirmed': True,
        }
        state_cancel = {
            'stdout': [], 'stderr': [], 'receipt': None, 'buffer': b'', 'pid': None,
            'decoders': {'stdout': lab_ssh.codecs.getincrementaldecoder('utf-8')('replace'),
                         'stderr': lab_ssh.codecs.getincrementaldecoder('utf-8')('replace')},
        }
        with patch.object(lab_ssh, 'REMOTE_CANCELLATION_GRACE_SECONDS', 0.01):
            res_cancel = lab_ssh._read_frames(
                SilentCancelChannel(), state_cancel, lambda: True, None, lambda: final_cancel,
            )
        self.assertTrue(res_cancel['cleanup_confirmed'])
        self.assertTrue(res_cancel['receipt_recovered_after_cancel'])
        self.assertEqual(res_cancel['status'], 'cancelled')
        self.assertFalse(res_cancel['output_complete'])

        # (c) Transport drop in _read_run probes durable receipt, confirms cleanup, NEVER claims succeeded!
        class BrokenChannel:
            def recv_ready(self): raise OSError('Connection reset by peer')

        final_drop = {
            'runner_protocol': RUNNER_PROTOCOL, 'operation_id': 'lab-15801',
            'event': 'finished', 'exit_code': 0, 'cleanup_confirmed': True,
        }
        res_drop = lab_ssh._read_run(BrokenChannel(), lambda: False, None, receipt_probe=lambda: final_drop)
        self.assertTrue(res_drop['cleanup_confirmed'])
        self.assertTrue(res_drop['receipt_recovered_after_transport_error'])
        self.assertEqual(res_drop['status'], 'failed')
        self.assertFalse(res_drop['output_complete'])
        self.assertIn('Connection reset by peer', res_drop['error'])

        # (d) _PooledSSHLab._sftp & reconcile_receipt reconnect fresh even when _reused_from_pool=False
        pooled = object.__new__(_PooledSSHLab)
        pooled._reused_from_pool = False
        pooled._broken = False
        reconnected = []
        pooled._reconnect_fresh = lambda: reconnected.append(True)
        calls = {'n': 0}

        def flaky_reconcile(self_obj, path):
            calls['n'] += 1
            if calls['n'] == 1:
                raise OSError('EOF')
            return {'event': 'finished', 'cleanup_confirmed': True}

        with patch.object(SSHLab, 'reconcile_receipt', flaky_reconcile):
            rec = pooled.reconcile_receipt('/var/plumb/lab-1.json')
        self.assertEqual(len(reconnected), 1)
        self.assertTrue(rec['cleanup_confirmed'])

        # (d2) SSHLab.bootstrap() failing at exec_request returns structured failure (no NameError!)
        class FailingExecChannel:
            def settimeout(self, _t): pass
            def exec_command(self, _cmd): raise OSError('exec timeout')
            def close(self): pass

        boot_transport = SSHLab(SimpleNamespace(host='127.0.0.1', python='python3'))
        boot_transport.client = SimpleNamespace(
            get_transport=lambda: SimpleNamespace(open_session=lambda timeout=15: FailingExecChannel()),
        )
        boot_res = boot_transport.bootstrap(receipt_path='/var/plumb/boot.json')
        self.assertEqual(boot_res['status'], 'failed')
        self.assertEqual(boot_res['submission_stage'], 'exec_request')
        self.assertFalse(boot_res['cleanup_confirmed'])

        # (e) LabService._reconcile_unconfirmed_cleanup confirms only exact matching finished receipt
        lab_svc = LabService(store=self.store, evidence=self.evidence, ids=self.ids, node_resolver=lambda _n: fake_node)
        fake_node = SimpleNamespace(host='127.0.0.1', port=22, node_id='lab-1', secret=None)
        good_receipt = {
            'runner_protocol': RUNNER_PROTOCOL, 'operation_id': 'lab-99',
            'event': 'finished', 'cleanup_confirmed': True,
        }

        @contextmanager
        def _fake_transport_good(_node):
            yield SimpleNamespace(reconcile_receipt=lambda _p: good_receipt)

        lab_svc._open_transport = _fake_transport_good
        reconciled = lab_svc._reconcile_unconfirmed_cleanup(
            fake_node,
            {'operation_id': 'lab-99', 'receipt_path': '/var/plumb/lab-99.json', 'runner_protocol': RUNNER_PROTOCOL},
            {'status': 'failed', 'cleanup_confirmed': False, 'error': 'stream lost'},
        )
        self.assertTrue(reconciled['cleanup_confirmed'])
        self.assertTrue(reconciled['cleanup_reconciled_inline'])
        self.assertEqual(reconciled['status'], 'failed')

        # Mismatched or missing operation_id / runner_protocol MUST stay fail-closed (cleanup_confirmed=False)!
        for bad_receipt in (
            {**good_receipt, 'operation_id': 'lab-other'},
            {'runner_protocol': RUNNER_PROTOCOL, 'event': 'finished', 'cleanup_confirmed': True},
            {'operation_id': 'lab-99', 'event': 'finished', 'cleanup_confirmed': True},
        ):
            @contextmanager
            def _fake_transport_bad(_node, r=bad_receipt):
                yield SimpleNamespace(reconcile_receipt=lambda _p: r)

            lab_svc._open_transport = _fake_transport_bad
            kept_false = lab_svc._reconcile_unconfirmed_cleanup(
                fake_node,
                {'operation_id': 'lab-99', 'receipt_path': '/var/plumb/lab-99.json', 'runner_protocol': RUNNER_PROTOCOL},
                {'status': 'failed', 'cleanup_confirmed': False, 'error': 'stream lost'},
            )
            self.assertFalse(kept_false['cleanup_confirmed'], bad_receipt)

        # (f) settle_failed_session pauses (PAUSING, NOT CANCELLING) on external-lab-only unconfirmed cleanup,
        # AND after lab cleanup recovery finishes (resume=False), released SESSION_BLOCKED gets
        # recovery_cleanup_confirmed=True and paused sibling requeues cleanly!
        t_pause = 't17-p0-3-pause'
        self._create_task(t_pause)
        self.store.create_work_order(WorkOrder(
            'wo-285', t_pause, 'Audit', ('ok',), 'vuln_code_exec', status=statuses.RUNNING, attempts=1,
        ))
        self.store.create_work_order(WorkOrder(
            'wo-286', t_pause, 'Sibling route audit', ('ok',), 'vuln_route_bypass', status=statuses.PAUSED, attempts=0,
        ))
        self.store.create_session(Session('sess-463', 'wo-285', t_pause, 'expert', statuses.SESSION_RUNNING))
        self.repo.save('lab_operations', 'lab-15801', {
            'operation_id': 'lab-15801', 'task_id': t_pause, 'session_id': 'sess-463',
            'work_order_id': 'wo-285', 'status': 'failed', 'cleanup_confirmed': False,
        }, 0)
        err_lab = ExecutorError(
            'Laboratory execution cleanup is unconfirmed; task remains blocked.',
            cleanup_confirmed=False,
            diagnostics={'error_kind': 'lab_cleanup_unconfirmed', 'local_process_cleanup_confirmed': True},
        )
        with self.store.transaction() as tx:
            st = tx.load_session('sess-463')
            fail = record_failure(tx, st.record, err_lab, 100.0)
            settle_failed_session(tx, st, err_lab, fail)
        self.assertEqual(self.store.load_task(t_pause).record.status, statuses.PAUSING)

        # Simulate remote lab recovery confirming lab-15801, then recovery._finish(resume=False) -> PAUSED
        lab_row, lab_rev = self.repo.load('lab_operations', 'lab-15801')
        self.repo.save('lab_operations', 'lab-15801', {**lab_row, 'status': 'recovered', 'cleanup_confirmed': True}, lab_rev)
        rec_out = finish_recovery(
            self.store, self.evidence, self.ids, t_pause, False, [], {'cleanup_confirmed': True}, 3, 200.0,
        )
        self.assertTrue(rec_out['cleanup_confirmed'])
        self.assertEqual(self.store.load_task(t_pause).record.status, statuses.PAUSED)
        # Released failed session's retry_state MUST now carry recovery_cleanup_confirmed=True!
        rs_285 = retry_state(self.store, t_pause, self.store.load_work_order('wo-285').record)
        self.assertTrue(rs_285 and rs_285.get('recovery_cleanup_confirmed'), rs_285)
        # And /continue _requeue_paused restores sibling wo-286 back to PENDING!
        with self.store.transaction() as tx:
            _requeue_paused(tx, t_pause)
        self.assertEqual(self.store.load_work_order('wo-286').record.status, statuses.PENDING)

        # (g) recorded_cleanup aggregates only recorded_only layers; preserves untracked='unknown'
        t_clean = 't17-p0-3-clean'
        self._create_task(t_clean)
        self.store.create_work_order(WorkOrder(
            'wo-1', t_clean, 'Work', ('ok',), 'extractor', status=statuses.COMPLETED, attempts=1,
        ))
        self.store.create_session(Session('sess-1', 'wo-1', t_clean, 'expert', statuses.SESSION_FINISHED))
        SessionRuntime(self.evidence, t_clean, 'sess-1').append({'phase': 'finished', 'cleanup_confirmed': True})
        self.repo.save('lab_operations', 'lab-1', {
            'task_id': t_clean, 'session_id': 'sess-1', 'status': 'succeeded', 'cleanup_confirmed': True,
        }, 0)
        cl = recorded_cleanup(self.store, self.evidence, t_clean)
        self.assertEqual(cl['status'], 'confirmed')
        self.assertTrue(cl['cleanup_confirmed'])
        self.assertEqual(cl['open_items'], [])
        self.assertEqual(cl['layers']['application_resources']['coverage'], 'no_records')
        self.assertIsNone(cl['layers']['application_resources']['cleanup_confirmed'])
        self.assertEqual(cl['untracked_remote_applications'], 'unknown')

    # ------------------------------------------------------------------
    # P0-4: pure static tool boundary (vuln_* experts must not receive plumb_lab_verify)
    # ------------------------------------------------------------------
    def test_p0_4_vuln_code_exec_conditional_gates_and_static_tool_boundary(self):
        # Pure static vuln_* experts must NOT receive plumb_lab_verify
        grant = {'services': [], 'node': {'allow_setup': True}}
        self.assertNotIn('plumb_lab_verify', tool_names(
            grant, WorkOrder('wo-ce', 't', 'Audit', (), 'vuln_code_exec'),
        ))
        self.assertNotIn('plumb_lab_verify', tool_names(
            grant, WorkOrder('wo-ds', 't', 'Audit', (), 'vuln_deserialization'),
        ))
        self.assertIn('plumb_lab_verify', tool_names(
            grant, WorkOrder('wo-dep', 't', 'Deploy', (), 'deployment_engineer'),
        ))
        self.assertIn('plumb_lab_verify', tool_names(
            grant, WorkOrder('wo-dp', 't', 'Probe', (), 'dynamic_prober'),
        ))

    # ------------------------------------------------------------------
    # P1-1 & P1-2: environment projection & archive limit SSoT
    # ------------------------------------------------------------------
    def test_p1_environment_invalidate_archive_limit_ssot_and_packager_20_expert_isomorphism(self):
        # (a) lead_managed invalidate() keeps needs_reverify/invalidated_reason; public_summary splits
        # runtime_env_published vs service_ready (strictly False until plumb_lab_verify re-passes!)
        task_id = 't17-p1-env'
        self._create_task(task_id)
        self.repo.save('lab_environments', task_id, {
            'task_id': task_id, 'stage': 'readiness', 'status': 'ready',
            'generation': 1, 'material_generation': 1, 'material_ready': False,
            'verification': {'ready': True}, 'evidence_ids': [], 'blockers': [],
            'deployment_policy': policy_from_config(),
        }, 0)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-255',
            capabilities=(CAP_HTTP_REACHABLE,), status=PACKET_ACCEPTED,
        )
        environment_state.invalidate(
            self.store, self.ids, task_id, 'SSH 执行清理未确认，需要重新核验环境。', blocked=True,
        )
        env_summary = research_summary(self.store, task_id)['environment']
        self.assertFalse(env_summary['service_ready'])
        self.assertTrue(env_summary['runtime_env_published'])
        self.assertTrue(env_summary['needs_reverify'])
        self.assertIn('清理未确认', env_summary['invalidated_reason'])
        # Planner view surfaces env_needs_reverify AND gate.py allows legitimate re-verify deployment_engineer!
        pview = build_planner_view(self.store, task_id)
        self.assertTrue(pview['surface_cursor'].get('env_needs_reverify'))
        prop_reverify = ProposedWorkOrder('Reverify env', 'deployment_engineer', 1, ('ready',), operation='research')
        v_rev = proposal_gate.gate_dependencies(
            self.store, task_id, [proposal_gate.ProposalVerdict(prop_reverify, proposal_gate.ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v_rev.disposition, proposal_gate.ACCEPTED)
        # After successful plumb_lab_verify, needs_reverify clears and service_ready flips True
        cur_env = self.repo.load('lab_environments', task_id)
        probed = adaptive_environment.finish_probe(
            cur_env[0], {'tcp': {'port': 8080}}, {'ready': True}, {'evidence_ids': ['obs-v1']}, accepted=True,
        )
        self.repo.save('lab_environments', task_id, probed, cur_env[1])
        env_after = research_summary(self.store, task_id)['environment']
        self.assertTrue(env_after['service_ready'])
        self.assertNotIn('needs_reverify', env_after)

        # (b) Both runtime and precheck archive limit messages mention archive_extract_disk (64 MiB) & plumb_lab_run
        rt_msg = member_capture_limit_message('blobs/sha256/abc', 3741178, MAX_FILE)
        self.assertIn('archive_extract_disk', rt_msg)
        self.assertIn('64 MiB', rt_msg)
        self.assertIn('plumb_lab_run', rt_msg)
        pre_issue = archive_limit_issue(
            {'action_kind': 'archive_extract', 'source_refs': ['obs-1'],
             'parameters': {'path': '/x/a.tar', 'members': ['blobs/sha256/big']}},
            [{'name': 'plumb_lab_material', 'arguments': {'path': '/x/a.tar'},
              'observed': {'material': {'path': '/x/a.tar', 'entries': [{'name': 'blobs/sha256/big', 'bytes': 17688909}]}}}],
        )
        self.assertIsNotNone(pre_issue)
        self.assertIn('archive_extract_disk', pre_issue['message'])
        self.assertIn('plumb_lab_run', pre_issue['message'])

        # Unavailable controller preparation_tools notice is broadcast on plumb_prerequisite_request spec
        specs = tool_specs({
            'services': [],
            'environment_workflow': True,
            'node': {'allow_setup': True},
            'configured_preparation_tools': {},
        })
        prereq_spec = next(s for s in specs if s['name'] == 'plumb_prerequisite_request')
        self.assertIn('cfr', prereq_spec['description'])
        self.assertIn('archive_extract_disk', prereq_spec['description'])

    # ------------------------------------------------------------------
    # P1-3 & P2: gate.py repeat guards, planner view & goal.py narrow batch throttle
    # ------------------------------------------------------------------
    def test_p1_p2_gate_zero_candidate_repeat_guard_planner_view_and_goal_batch_throttle(self):
        task_id = 't17-p1-gate'
        self._create_task(task_id)

        # (a) 2 completed deployment_engineer runs without http_reachable -> 3rd rejected on unchanged baseline
        for idx, wid in enumerate(('wo-10', 'wo-11'), 1):
            self.store.create_work_order(WorkOrder(
                wid, task_id, 'Deploy', ('ok',), 'deployment_engineer', status=statuses.COMPLETED, attempts=1,
            ))
            publish_packet(
                self.store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
                producer_expert_id='deployment_engineer', work_order_id=wid, delivery_id=f'del-{idx}',
                capabilities=(), status=PACKET_ACCEPTED,
            )
        prop_dep = ProposedWorkOrder('Deploy 3', 'deployment_engineer', 1, ('ok',), operation='research')
        v_dep = proposal_gate.gate_dependencies(
            self.store, task_id, [proposal_gate.ProposalVerdict(prop_dep, proposal_gate.ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v_dep.disposition, proposal_gate.REJECTED)
        self.assertIn('Repeated deployment_engineer rejected', v_dep.reason)

        # (b) 2 consecutive 0-candidate free_auditor completions + peer 0-candidate vuln_deserialization
        for wid, eid, did in (
            ('wo-20', 'free_auditor', 'del-20'),
            ('wo-21', 'free_auditor', 'del-21'),
            ('wo-22', 'vuln_deserialization', 'del-22'),
        ):
            self.store.create_work_order(WorkOrder(
                wid, task_id, 'Audit', ('ok',), eid, status=statuses.COMPLETED, attempts=1,
                targets=('subsystem-a',),
            ))
            self.store.append_delivery(did, {
                'delivery_id': did, 'work_order_id': wid, 'session_id': f's-{wid}',
                'attempt': 1, 'disposition': ACCEPTED, 'reason': 'L0 machine checks passed with zero positive claims.',
                'output': {}, 'artifacts': [],
            })
            publish_packet(
                self.store, task_id=task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                producer_expert_id=eid, work_order_id=wid, delivery_id=did,
                summary_meta={'candidate_count': 0, 'point_ids': []}, status=PACKET_ACCEPTED,
            )

        # 3rd free_auditor with ONLY free-text independent_reason (no distinct targets, no new upstream) -> REJECTED!
        prop_fa_spin = ProposedWorkOrder(
            'Free audit 3', 'free_auditor', 1, ('ok',), operation='research',
            independent_reason='try checking residuals again',
        )
        v_spin = proposal_gate.gate_dependencies(
            self.store, task_id, [proposal_gate.ProposalVerdict(prop_fa_spin, proposal_gate.ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v_spin.disposition, proposal_gate.REJECTED)
        self.assertIn('Repeated zero-candidate', v_spin.reason)

        # With distinct non-overlapping structured targets + independent_reason -> ACCEPTED (no false positive)!
        prop_fa_distinct = ProposedWorkOrder(
            'Free audit subsystem B', 'free_auditor', 1, ('ok',), operation='research',
            targets=('subsystem-b',), independent_reason='New unaudited subsystem-b',
        )
        v_distinct = proposal_gate.gate_dependencies(
            self.store, task_id, [proposal_gate.ProposalVerdict(prop_fa_distinct, proposal_gate.ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v_distinct.disposition, proposal_gate.ACCEPTED)

        # Unscoped prior streak (wo.targets == ()) CANNOT be bypassed by stuffing arbitrary targets on round 3!
        t_unscoped = 't17-p1-gate-unscoped'
        self._create_task(t_unscoped)
        for wid, did in (('wo-u1', 'del-101'), ('wo-u2', 'del-102')):
            self.store.create_work_order(WorkOrder(
                wid, t_unscoped, 'Full audit', ('ok',), 'free_auditor', status=statuses.COMPLETED, attempts=1,
            ))
            publish_packet(
                self.store, task_id=t_unscoped, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                producer_expert_id='free_auditor', work_order_id=wid, delivery_id=did,
                summary_meta={'candidate_count': 0, 'point_ids': []}, status=PACKET_ACCEPTED,
            )
        prop_fake_scope = ProposedWorkOrder(
            'Free audit 3', 'free_auditor', 1, ('ok',), operation='research',
            targets=('arbitrary-x',), independent_reason='inventing scope after unscoped full runs',
        )
        v_fake = proposal_gate.gate_dependencies(
            self.store, t_unscoped, [proposal_gate.ProposalVerdict(prop_fake_scope, proposal_gate.ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v_fake.disposition, proposal_gate.REJECTED)

        # (c) build_planner_view projects zero_candidate_static_count, inflight_static_wos & zero_candidate_streak
        self.store.create_work_order(WorkOrder(
            'wo-25', task_id, 'Pending code exec', ('ok',), 'vuln_code_exec', status=statuses.PENDING, attempts=0,
        ))
        view = build_planner_view(self.store, task_id)
        self.assertEqual(view['zero_candidate_static_count'], 3)
        self.assertEqual(view['inflight_static_wos'], ['wo-25'])
        self.assertEqual(view['zero_candidate_streak'], {'free_auditor': 2})

        # (d) Real _dispatch_goal_work() entry point continues dispatching admitted ordinary static work
        # on benign 0-candidate static delta, and stops when a non-result note or report_writer appears!
        observed = frozenset({('result', 'wo-20', 'completed', 'del-20')})
        current_benign = observed | {('result', 'wo-22', 'completed', 'del-22')}
        dispatched_calls = []

        def _fake_dispatch_batch(tid, *, admission_guard=None, **_kw):
            w = self.store.load_work_order('wo-25').record
            allowed = admission_guard(self.store, w) if admission_guard else True
            dispatched_calls.append(allowed)
            return SimpleNamespace(completed=('wo-25',) if allowed else (), active=(), blocked=())

        fake_conductor = SimpleNamespace(
            _store=self.store,
            _kernel=SimpleNamespace(_evidence=self.evidence, has_active=lambda _t: False),
            _supervise_active=lambda _t: None,
            _planning_input_snapshot=lambda _s, _t: current_benign,
            dispatch_batch=_fake_dispatch_batch,
            _supervision_interval_s=300,
        )
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'plan', 'task_id': task_id, 'lead_session_id': 'lead-1',
            'work_results': {'wo-20': {'status': 'completed', 'delivery_id': 'del-20'}},
        })
        pending_static = self.store.load_work_order('wo-25').record
        with patch('plumb.workflow.conductor.goal.enabled', return_value=False), \
             patch('plumb.workflow.conductor.goal._planning_required', return_value=False), \
             patch('plumb.workflow.conductor.goal.unplanned_supervision', return_value=frozenset()), \
             patch('plumb.workflow.conductor.goal.review_before_plan', return_value=False):
            res_dispatch = _dispatch_goal_work(fake_conductor, task_id)
            self.assertTrue(res_dispatch)
            self.assertEqual(dispatched_calls, [True])

            # Non-result item (e.g. operator note) MUST immediately return False!
            fake_conductor._planning_input_snapshot = lambda _s, _t: current_benign | {('note', 'op-1')}
            self.assertFalse(_goal_claim_allowed(
                fake_conductor, self.store, task_id, pending_static, observed, None,
            ))
            # Candidate work being report_writer MUST immediately return False!
            fake_conductor._planning_input_snapshot = lambda _s, _t: current_benign
            rep_wo = WorkOrder('wo-99', task_id, 'Report', ('ok',), 'report_writer', status=statuses.PENDING)
            self.assertFalse(_goal_claim_allowed(
                fake_conductor, self.store, task_id, rep_wo, observed, None,
            ))


if __name__ == '__main__':
    unittest.main()
