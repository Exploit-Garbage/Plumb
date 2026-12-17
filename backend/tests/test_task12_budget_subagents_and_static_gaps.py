"""Regression tests for Task-12 kernel/executor fixes:

1. Expert tool budget governance: upgraded role budgets, local read-only & normal staging
   exemption, 75%/90% soft budget notices, expanded finalization staging headroom (16), and
   non-contradictory exit guidance.
2. Safe ``subagents: true`` wiring across ``expert_policy``, ``session_requests``,
   ``capability_requests``, ``native_goals``, ``app_server``, and ``native_subagent`` (with
   mutual exclusion from ``native_goal``, lab-observation/repair/review guards, graceful serial
   fallback, child tool allowlist/denylist boundaries, and child tool budgets).
3. Honest ``accepted_with_gaps`` PortBus streaming for static audit experts (``vuln_*`` /
   ``free_auditor``) when L0 mechanical checks pass with positive candidates and explicit
   ``open_items``, while keeping mechanical/evidence/zero-candidate/wait/blocked checks fail-closed.
4. Lead ``dependency_kinds`` read-only projection echo normalization in ``contracts/plan.py``
   without weakening unknown-field validation.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from plumb.contracts.delivery import Delivery
from plumb.contracts.executor import CapabilityRequest, FeatureSet, SessionRequest
from plumb.contracts.io_registry import PortType
from plumb.contracts.plan import ProposedWorkOrder, plan_defaults
from plumb.contracts.subagent import SUBAGENT_TOOLS
from plumb.executor.app_server import AppServerExecutor, _Runtime
from plumb.executor.base import ExecutorError
from plumb.executor.host_calls import (
    MAX_EXPERT_READONLY_CALLS,
    MAX_FINALIZATION_STAGING_CALLS,
    answer_tool,
)
from plumb.executor.native_subagent import (
    ALLOWED_CHILD_TOOLS,
    MAX_CHILD_TOOL_CALLS,
    NativeAppServerSubagentRunner,
)
from plumb.executor.tool_profiles import require_capability
from plumb.kernel.agents import prepare_agent
from plumb.kernel.capability_requests import candidate_requests
from plumb.kernel.clock import ManualClock
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.kernel.expert_policy import expert_policy, expert_subagents_enabled
from plumb.kernel.gates import ACCEPTED, BLOCKED, PARTIAL, gate_delivery
from plumb.kernel.ids import IdSequencer
from plumb.kernel.lease import LeaseManager
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.loop import KernelLoop
from plumb.kernel.port_bus import list_packets
from plumb.kernel.port_publication import publish_delivery_ports_and_ledger
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.session_requests import (
    DEFAULT_OTHER_EXPERT_BUDGETS,
    EXPERT_ROLE_BUDGET_DEFAULTS,
    build_request,
    expert_execution_budgets,
)
from plumb.kernel.store import KernelStore


EXPERTS_ROOT = (
    Path(__file__).resolve().parents[1]
    / 'src/plumb/modules/knowledge/content/experts'
)


class _HostToolCapableFakeExecutor:
    supports_host_tools = True

    def preflight(self, request):
        return {'status': 'verified'}


class _NonHostToolFakeExecutor:
    supports_host_tools = False


class Task12BudgetSubagentsAndStaticGapsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = Repository(self.root / 'store.db')
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.clock = ManualClock()
        self.ids = IdSequencer()

    def tearDown(self):
        self._tmp.cleanup()

    def _put_artifact(self, task_id: str, ref_id: str, rel_path: str, content: str, *, evidence_refs=()):
        self.evidence.put(task_id, ref_id, content.encode('utf-8'), kind='accepted_artifact')
        return {
            'relative_path': rel_path,
            'artifact_ref': ref_id,
            'evidence_refs': list(evidence_refs),
        }

    # ------------------------------------------------------------------
    # 1. Expert budget governance, exemptions, soft warnings & exit guidance
    # ------------------------------------------------------------------
    def test_01_expert_budget_defaults_readonly_staging_exemptions_and_soft_notices(self):
        # Upgraded role defaults
        self.assertEqual(EXPERT_ROLE_BUDGET_DEFAULTS['dynamic_prober']['max_tool_calls'], 120)
        self.assertEqual(EXPERT_ROLE_BUDGET_DEFAULTS['dynamic_prober']['max_lab_ops'], 80)
        self.assertEqual(EXPERT_ROLE_BUDGET_DEFAULTS['dynamic_prober']['max_stagnation_turns'], 8)
        self.assertEqual(EXPERT_ROLE_BUDGET_DEFAULTS['vuln_route_bypass']['max_tool_calls'], 200)
        self.assertEqual(EXPERT_ROLE_BUDGET_DEFAULTS['vuln_route_bypass']['timeout_s'], 3600.0)
        self.assertEqual(DEFAULT_OTHER_EXPERT_BUDGETS['max_tool_calls'], 200)
        self.assertGreaterEqual(MAX_FINALIZATION_STAGING_CALLS, 16)

        calls = []

        def fake_call(name, args, call_id):
            calls.append(name)
            return {'status': 'succeeded', 'tool': name}

        req = SessionRequest(
            task_id='task-b1',
            session_dir=str(self.root),
            taskpack_path=str(self.root / 'tp.json'),
            prompt='audit',
            output_schema={'type': 'object'},
            role='expert',
            tool_profile='structured',
            max_tool_calls=10,
            max_lab_ops=10,
            call_tool=fake_call,
        )
        written = []
        transport = SimpleNamespace(write=lambda m: written.append(m), publish=lambda ev: None, raw=[])
        rt = _Runtime(transport, req, 'gpt-test', enable_native_subagents=False)
        rt.state.thread_id = 'th-b1'
        rt.state.turn_id = 'tu-b1'

        def send_tool(tool, cid):
            answer_tool(rt, {
                'id': cid,
                'method': 'item/tool/call',
                'params': {
                    'threadId': 'th-b1', 'turnId': 'tu-b1', 'callId': cid,
                    'tool': tool, 'arguments': {},
                },
            })
            return written[-1]['result'], json.loads(written[-1]['result']['contentItems'][0]['text'])

        # Local read-only tools & normal-phase staging do NOT increment tool_calls_count
        for idx, tool in enumerate(('plumb_session_read', 'plumb_docs_read', 'plumb_observations', 'plumb_artifact_submit_batch')):
            res, body = send_tool(tool, f'ro-{idx}')
            self.assertTrue(res['success'])
            self.assertNotIn('_budget_notice', body)
        self.assertEqual(rt.tool_calls_count, 0)
        self.assertEqual(rt.readonly_tool_calls_count, 3)
        self.assertEqual(rt.normal_staging_calls, 1)

        # Research tool calls 1..7 -> no notice yet; call 8 (80% >= 75%) -> 75% soft notice
        for idx in range(1, 8):
            res, body = send_tool('plumb_lab_run', f'run-{idx}')
            self.assertTrue(res['success'])
            if idx < 7:
                self.assertNotIn('_budget_notice', body)
        # At call 7 (remaining=3 -> countdown / urgent trigger) or call 8 (80%), notice MUST have fired
        notices_seen = [
            json.loads(item['result']['contentItems'][0]['text']).get('_budget_notice', '')
            for item in written
        ]
        self.assertTrue(any('budget notice' in text.lower() for text in notices_seen))

        # Exhaust remaining budget to 10/10
        for idx in range(8, 11):
            res, body = send_tool('plumb_lab_run', f'run-{idx}')
            self.assertTrue(res['success'])
            self.assertIn('_budget_notice', body)
        self.assertEqual(rt.tool_calls_count, 10)

        # 11th research call gets tool_budget_exhausted with non-contradictory status="complete" guidance
        res_over, body_over = send_tool('plumb_lab_run', 'run-over')
        self.assertFalse(res_over['success'])
        self.assertEqual(body_over['status'], 'tool_budget_exhausted')
        self.assertIn('status="complete"', body_over['instruction'])
        self.assertIn('plumb_artifact_submit_batch', body_over['instruction'])

        # Even after exhausting research budget, staging 12 individual artifacts STILL SUCCEEDS!
        for idx in range(12):
            res_st, _ = send_tool('plumb_artifact_submit', f'stage-over-{idx}')
            self.assertTrue(res_st['success'], f'staging call {idx} must succeed under expanded allowance')
        self.assertEqual(rt.finalization_staging_calls, 12)

        # Safety ceiling: excessive read-only calls beyond MAX_EXPERT_READONLY_CALLS eventually count
        rt2 = _Runtime(transport, req, 'gpt-test', enable_native_subagents=False)
        rt2.state.thread_id = 'th-b1'
        rt2.state.turn_id = 'tu-b1'
        rt2.readonly_tool_calls_count = MAX_EXPERT_READONLY_CALLS
        answer_tool(rt2, {
            'id': 'ro-cap',
            'method': 'item/tool/call',
            'params': {
                'threadId': 'th-b1', 'turnId': 'tu-b1', 'callId': 'ro-cap',
                'tool': 'plumb_session_read', 'arguments': {},
            },
        })
        self.assertEqual(rt2.tool_calls_count, 1)

    # ------------------------------------------------------------------
    # 2. subagents: true kernel/executor wiring, safety exclusions & child bounds
    # ------------------------------------------------------------------
    def test_02_subagents_wiring_mutual_exclusion_fallback_and_child_tool_security(self):
        # (A) Frontmatter parsing
        vrb_dir = EXPERTS_ROOT / 'vuln_route_bypass'
        vce_dir = EXPERTS_ROOT / 'vuln_code_exec'
        vdes_dir = EXPERTS_ROOT / 'vuln_deserialization'
        self.assertTrue(expert_subagents_enabled(vrb_dir))
        self.assertTrue(expert_subagents_enabled(vce_dir))
        self.assertFalse(expert_subagents_enabled(vdes_dir))
        self.assertTrue(expert_policy({'path': str(vrb_dir)})['subagents'])
        self.assertTrue(expert_policy({'path': str(vce_dir)})['subagents'])
        self.assertFalse(expert_policy({'path': str(vdes_dir)})['subagents'])

        # (B) build_request & candidate_requests attach 'subagents' and skip 'native_goal'
        task_id = 'task-sub-1'
        self.store.create_task(Task(
            task_id, 'prod-1', 'audit route bypass', 'authorized', 'simulation',
            goal_criteria=('close mf01..mf12',),
        ))
        wo_vrb = WorkOrder(
            'wo-vrb', task_id, 'audit route bypass', ('close mf01..mf12',),
            'vuln_route_bypass', operation='research', research_stage='dag:static_analysis',
        )
        self.store.create_work_order(wo_vrb)
        self.store.create_session(Session('sess-vrb', 'wo-vrb', task_id, 'expert', 'running'))
        prepare_agent(self.store, self.ids, 'sess-vrb', 'vuln_route_bypass')

        def fake_mount(*, product_id):
            return {'experts': [
                {'expert_id': 'vuln_route_bypass', 'path': str(vrb_dir)},
                {'expert_id': 'vuln_code_exec', 'path': str(vce_dir)},
            ]}

        kernel = KernelLoop(
            store=self.store,
            executor=_HostToolCapableFakeExecutor(),
            lease_manager=LeaseManager(self.store, self.clock),
            evidence_store=self.evidence,
            clock=self.clock,
            ids=self.ids,
            mount=fake_mount,
            product_id='prod-1',
        )
        sess_dir = self.root / 'sess-vrb'
        sess_dir.mkdir()
        (sess_dir / 'AGENTS.md').write_text((vrb_dir / 'AGENTS.md').read_text(encoding='utf-8'), encoding='utf-8')
        tp_path = sess_dir / 'taskpack.json'
        tp_path.write_text('{}', encoding='utf-8')

        req = build_request(
            kernel, task_id, 'sess-vrb', sess_dir, tp_path,
            prompt='audit', output_schema={'type': 'object'}, role='expert',
        )
        self.assertIsNotNone(req.capability_request)
        self.assertIn('subagents', req.capability_request.features.required)
        self.assertNotIn('native_goal', req.capability_request.features.required)
        self.assertEqual(req.max_tool_calls, 200)
        self.assertEqual(req.timeout_s, 3600.0)

        # Deterministic require_capability succeeds with subagents feature!
        receipt = require_capability(
            SessionRequest(
                task_id=task_id, session_dir=str(sess_dir), taskpack_path=str(tp_path),
                prompt='audit', output_schema={'type': 'object'}, role='expert',
                tool_profile='structured', capability_request=req.capability_request,
            ),
            executable='codex', model=None, provider=None, transport='app-server',
        )
        self.assertIn('subagents', receipt['features'])
        self.assertTrue(receipt['native_subagents'])

        # candidate_requests (preflight) matches runtime contract (subagents present, native_goal absent)
        candidates = list(candidate_requests(kernel, self.store, wo_vrb))
        author_req = candidates[0][1]
        self.assertIsNotNone(author_req.capability_request)
        self.assertIn('subagents', author_req.capability_request.features.required)
        self.assertNotIn('native_goal', author_req.capability_request.features.required)

        # (C) Safety exclusions: lab_observation_mode, exit_review_for, non-host-tool executor
        task_obs = 'task-sub-obs'
        self.store.create_task(Task(
            task_obs, 'prod-1', 'obs', 'authorized', 'simulation',
            goal_criteria=('c1',), lab_observation={'node_id': 'node-1'},
        ))
        wo_obs = WorkOrder('wo-vrb-obs', task_obs, 'obs', ('c1',), 'vuln_route_bypass', operation='research')
        self.store.create_work_order(wo_obs)
        self.store.create_session(Session('sess-vrb-obs', 'wo-vrb-obs', task_obs, 'expert', 'running'))
        req_obs = build_request(
            kernel, task_obs, 'sess-vrb-obs', sess_dir, tp_path,
            prompt='audit', output_schema={'type': 'object'}, role='expert',
        )
        self.assertFalse(
            req_obs.capability_request and 'subagents' in req_obs.capability_request.features.required
        )

        wo_rev = WorkOrder(
            'wo-vrb-rev', task_id, 'review', ('c1',), 'vuln_route_bypass',
            operation='research', exit_review_for='wo-vrb',
        )
        self.store.create_work_order(wo_rev)
        self.store.create_session(Session('sess-vrb-rev', 'wo-vrb-rev', task_id, 'expert', 'running'))
        req_rev = build_request(
            kernel, task_id, 'sess-vrb-rev', sess_dir, tp_path,
            prompt='review', output_schema={'type': 'object'}, role='expert',
        )
        self.assertFalse(
            req_rev.capability_request and 'subagents' in req_rev.capability_request.features.required
        )

        kernel_no_host = KernelLoop(
            store=self.store,
            executor=_NonHostToolFakeExecutor(),
            lease_manager=LeaseManager(self.store, self.clock),
            evidence_store=self.evidence,
            clock=self.clock,
            ids=self.ids,
            mount=fake_mount,
            product_id='prod-1',
        )
        req_no_host = build_request(
            kernel_no_host, task_id, 'sess-vrb', sess_dir, tp_path,
            prompt='audit', output_schema={'type': 'object'}, role='expert',
        )
        self.assertFalse(
            req_no_host.capability_request and 'subagents' in req_no_host.capability_request.features.required
        )

        # (D) AppServerExecutor.run() graceful serial fallback when subagents receipt is missing
        executor = AppServerExecutor(executable='codex', model='gpt-test', provider=None)
        fallback_calls = []

        def fake_require_cap(r, exe, mod, prov, tr):
            has_sub = bool(r.capability_request and 'subagents' in r.capability_request.features.required)
            fallback_calls.append(has_sub)
            if has_sub:
                raise ExecutorError(
                    'executor_capability_unsupported: missing subagents profile',
                    diagnostics={
                        'error_kind': 'executor_capability_unsupported',
                        'capability_state': 'missing_profile',
                        'missing_features': ['subagents'],
                    },
                )
            return {'status': 'verified', 'features': ['images'], 'native_subagents': False}

        captured_runtime_req = []

        class _StubRuntime:
            def __init__(self, transport, r, model, policy, *, enable_native_subagents=True):
                captured_runtime_req.append((r, enable_native_subagents))
                self.probe_setup = None

            def run(self, prompt):
                return SimpleNamespace(output={'ok': True}, stop_reason=None)

        req_exec = SessionRequest(
            task_id=task_id, session_dir=str(sess_dir), taskpack_path=str(tp_path),
            prompt='audit', output_schema={'type': 'object'}, scope='authorized', role='expert',
            allowed_read_roots=(str(sess_dir),), tool_profile='structured',
            capability_request=CapabilityRequest(
                transport='app-server', features=FeatureSet(required=('subagents',)),
            ),
            dynamic_tools=({'type': 'function', 'name': 'plumb_session_read', 'inputSchema': {'type': 'object'}},),
        )
        with mock.patch('plumb.executor.tool_profiles.require_capability', side_effect=fake_require_cap), \
                mock.patch('plumb.executor.app_server._runtime_type', return_value=_StubRuntime), \
                mock.patch('plumb.executor.app_server._build_args', return_value=('codex', 'app-server')), \
                mock.patch('plumb.executor.app_server.AppServerTransport', return_value=mock.Mock()):
            res = executor.run(req_exec)
        self.assertEqual(res.output, {'ok': True})
        self.assertEqual(fallback_calls, [True, False])
        self.assertIsNone(captured_runtime_req[0][0].capability_request)

        # (E) _Runtime wires SubagentBridge + NativeAppServerSubagentRunner enforces child tool security & budget
        parent_tools = tuple(
            {'type': 'function', 'name': name, 'inputSchema': {'type': 'object'}}
            for name in (
                'plumb_session_read', 'plumb_observations', 'plumb_lab_read', 'plumb_lab_run',
                'plumb_artifact_submit', 'plumb_prerequisite_request', 'plumb_lab_prepare',
            )
        )
        in_tool_observed = []

        def parent_call_tool(name, args, call_id):
            in_tool_observed.append((name, rt.subagent_runner.in_tool_call))
            return {'status': 'succeeded', 'tool': name, 'call_id': call_id}

        req_sub = SessionRequest(
            task_id=task_id, session_dir=str(sess_dir), taskpack_path=str(tp_path),
            prompt='audit', output_schema={'type': 'object'}, role='expert',
            tool_profile='structured',
            capability_request=CapabilityRequest(
                transport='app-server', features=FeatureSet(required=('subagents',)),
            ),
            capability_receipt={'features': ['images', 'subagents']},
            dynamic_tools=parent_tools,
            call_tool=parent_call_tool,
        )
        written = []
        tr = SimpleNamespace(write=lambda m: written.append(m), publish=lambda ev: None, raw=[])
        rt = _Runtime(tr, req_sub, 'gpt-test', enable_native_subagents=True)
        self.assertIsNotNone(rt.subagent_bridge)
        self.assertIsNotNone(rt.subagent_runner)
        declared_names = {spec['name'] for spec in rt.request.dynamic_tools}
        self.assertTrue(set(SUBAGENT_TOOLS).issubset(declared_names))

        # Register a mock running child and test _handle_tool_call allowlist/denylist/budget
        from plumb.executor.native_subagent import _Child

        child = _Child(child_id='child-1', expert_id='vuln_route_bypass', thread_id='child-1',
                       turn_id='cturn-1', status='running')
        rt.subagent_runner.children['child-1'] = child

        def child_call(tool, cid):
            rt.subagent_runner._handle_tool_call(child, {
                'id': cid,
                'method': 'item/tool/call',
                'params': {
                    'threadId': 'child-1', 'turnId': 'cturn-1', 'callId': cid,
                    'tool': tool, 'arguments': {},
                },
            })
            return written[-1]['result']

        # Allowed parent-declared tools succeed & toggle in_tool_call
        for tool in ('plumb_session_read', 'plumb_observations', 'plumb_lab_read', 'plumb_lab_run'):
            self.assertIn(tool, ALLOWED_CHILD_TOOLS)
            self.assertTrue(child_call(tool, f'ok-{tool}')['success'])
        self.assertEqual(in_tool_observed, [
            ('plumb_session_read', True),
            ('plumb_observations', True),
            ('plumb_lab_read', True),
            ('plumb_lab_run', True),
        ])
        self.assertFalse(rt.subagent_runner.in_tool_call)
        # Local read-only tools did not burn child non-readonly budget; lab_read + lab_run counted as 2
        self.assertEqual(child.readonly_calls_count, 2)
        self.assertEqual(child.tool_calls_count, 2)

        # Forbidden tools MUST BE REJECTED even when declared on parent!
        for forbidden in (
            'plumb_artifact_submit', 'plumb_prerequisite_request', 'plumb_lab_prepare',
            'plumb_subagent_spawn', 'plumb_lab_inspect',  # not declared on parent!
        ):
            self.assertFalse(child_call(forbidden, f'bad-{forbidden}')['success'])

        # Child budget exhaustion returns soft refusal instead of running forever
        child.tool_calls_count = MAX_CHILD_TOOL_CALLS
        over_res = child_call('plumb_lab_run', 'child-over')
        self.assertFalse(over_res['success'])
        self.assertIn('tool_budget_exhausted', over_res['contentItems'][0]['text'])

    # ------------------------------------------------------------------
    # 3. Static audit accepted_with_gaps PortBus streaming & fail-closed guards
    # ------------------------------------------------------------------
    def test_03_static_audit_partial_with_candidates_streams_accepted_with_gaps_and_guards_hold(self):
        task_id = 'task-sa-gaps'
        self.store.create_task(Task(task_id, 'prod-1', 'static audit', 'authorized', 'simulation'))
        self.store.append_event(
            self.ids.mint('evt'),
            {'kind': 'dag_task_registered', 'task_id': task_id, 'regime': 'DAG', 'simulation': True},
        )
        self.evidence.put(task_id, 'obs-rce-1', b'ScriptTestServlet evals user script', kind='host_observation')

        gate = {
            'id': 'gate-vuln_code_exec',
            'items': (
                {'id': 'g1', 'assert': 'Source-to-sink trace verified', 'check_kind': 'evidence_ref',
                 'semantic_review_required': False},
                {'id': 'g4', 'assert': 'Verification stub prepared for dynamic_prober', 'check_kind': 'manual',
                 'semantic_review_required': False},
            ),
        }
        wo = WorkOrder(
            'wo-5', task_id, 'audit code exec', ('audit code execution surface',),
            'vuln_code_exec', operation='research', research_stage='dag:static_analysis',
            expert_exit_gate=gate,
        )
        self.store.create_work_order(wo)

        matrix_cols = [
            'coverage_id', 'baseline_key', 'baseline_identifier', 'sub_item_id', 'row_locator',
            'group_id', 'analysis_state', 'result', 'trace_ref', 'class_state', 'class_reason',
            'evidence_refs', 'point_ids', 'gap_ids', 'unresolved_reason', 'makeup_owner', 'next_step',
        ]

        def make_csv(rows):
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(matrix_cols)
            writer.writerows(rows)
            return buf.getvalue()

        matrix_csv = make_csv([[
            'ce01', 'interfaces', 'if-1', 'ce01-script', 'ScriptTestServlet.java:42', 'group-ce01',
            'analyzed', 'candidate', 'trace-1', 'script_eval', 'Nashorn eval of user input',
            json.dumps(['obs-rce-1']), json.dumps(['wo5-script-test-nashorn']), '[]', '', '', '',
        ]])
        recon_json = json.dumps({
            'schema': 'static-audit-reconciliation/v1',
            'traces': [{'trace_id': 'trace-1'}],
            'groups': [{'group_id': 'group-ce01', 'member_coverage_ids': ['ce01']}],
            'gaps': [{'gap_id': 'gap-native-1', 'reason': 'binary helper stripped'}],
            'declared_summary': {'candidate_count': 1, 'unresolved_count': 1},
        })
        point_json = json.dumps({
            'point_id': 'wo5-script-test-nashorn',
            'expert_class_state': 'script_eval',
            'result': 'candidate',
            'endpoint': '/ext/scriptTestServ',
        })
        report_md = '# Analysis Report\nCandidate: wo5-script-test-nashorn\n'
        artifacts = (
            self._put_artifact(task_id, 'ar-matrix', 'coverage_matrix.csv', matrix_csv, evidence_refs=['obs-rce-1']),
            self._put_artifact(task_id, 'ar-recon', 'coverage_reconciliation.json', recon_json, evidence_refs=['obs-rce-1']),
            self._put_artifact(task_id, 'ar-point', 'points/wo5-script-test-nashorn/point.json', point_json, evidence_refs=['obs-rce-1']),
            self._put_artifact(task_id, 'ar-report', 'analysis_report.md', report_md, evidence_refs=['obs-rce-1']),
        )

        # (A) Real wo-5/wo-7 pattern: status="partial" + open_items + g4="unmet" + L0/static_checks 0 errors + candidate
        delivery_partial_with_candidate = Delivery.from_dict({
            'work_order_id': 'wo-5',
            'status': 'partial',
            'findings': ['Found unauth Nashorn RCE candidate wo5-script-test-nashorn'],
            'goal_coverage': [{
                'criterion_id': 'audit code execution surface',
                'verdict': 'unresolved',
                'evidence_ref': ['obs-rce-1'],
                'reason': '17/18 units closed with 1 confirmed static candidate; 1 native helper pending.',
            }],
            'open_items': ['1 native helper unit remains unanalyzed due to binary strip'],
            'exit_gate_coverage': [
                {'gate_id': 'gate-vuln_code_exec', 'item_id': 'g1', 'verdict': 'met',
                 'reason': 'Full source-to-sink trace documented.',
                 'evidence_refs': ['obs-rce-1'], 'artifact_paths': ['coverage_matrix.csv']},
                {'gate_id': 'gate-vuln_code_exec', 'item_id': 'g4', 'verdict': 'unmet',
                 'reason': 'Dynamic verification not yet executed in static phase; stub handed off.',
                 'evidence_refs': ['obs-rce-1'], 'artifact_paths': ['analysis_report.md']},
            ],
            'artifacts': [],
            'artifact_refs': [],
        })
        outcome = gate_delivery(
            delivery_partial_with_candidate, wo.acceptance, self.evidence, task_id, BudgetLedger(),
            expected_work_order_id='wo-5', work_order=wo, artifacts=artifacts, static_checks=(), store=self.store,
        )
        self.assertEqual(outcome.disposition, ACCEPTED, outcome.reason)
        self.assertTrue(outcome.accepted_with_gaps)
        self.assertIn('accepted_with_gaps', outcome.reason)

        # PortBus publication delivers the StaticCandidateBundle immediately to downstream dynamic_prober!
        pkts = publish_delivery_ports_and_ledger(
            self.store, self.evidence, self.ids, wo, 'sess-5', 'del-9', list(artifacts),
        )
        self.assertEqual(len(pkts), 1)
        self.assertEqual(pkts[0]['port_type'], PortType.STATIC_CANDIDATE_BUNDLE.value)
        self.assertTrue(any(p.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value for p in list_packets(self.store, task_id)))

        # (B) Fail-closed guard 1: zero candidates + status="partial" MUST stay PARTIAL!
        zero_matrix = make_csv([[
            'ce01', 'interfaces', 'if-1', 'ce01-script', 'ScriptTestServlet.java:42', 'group-ce01',
            'not_analyzed', 'unresolved', '', 'other', 'pending analysis',
            json.dumps(['obs-rce-1']), '[]', json.dumps(['gap-native-1']), 'not analyzed yet',
            'vuln_code_exec', 'read file',
        ]])
        zero_recon = json.dumps({
            'schema': 'static-audit-reconciliation/v1',
            'traces': [],
            'groups': [{'group_id': 'group-ce01', 'member_coverage_ids': ['ce01']}],
            'gaps': [{'gap_id': 'gap-native-1', 'reason': 'not analyzed yet'}],
            'declared_summary': {'candidate_count': 0, 'unresolved_count': 1},
        })
        zero_artifacts = (
            self._put_artifact(task_id, 'ar-matrix-0', 'coverage_matrix.csv', zero_matrix, evidence_refs=['obs-rce-1']),
            self._put_artifact(task_id, 'ar-recon-0', 'coverage_reconciliation.json', zero_recon, evidence_refs=['obs-rce-1']),
            self._put_artifact(task_id, 'ar-report-0', 'analysis_report.md', '# Analysis Report\nNone\n', evidence_refs=['obs-rce-1']),
        )
        out_zero = gate_delivery(
            delivery_partial_with_candidate, wo.acceptance, self.evidence, task_id, BudgetLedger(),
            expected_work_order_id='wo-5', work_order=wo, artifacts=zero_artifacts, static_checks=(), store=self.store,
        )
        self.assertEqual(out_zero.disposition, PARTIAL)

        # (B2) Fail-closed guard 1b: missing required L0 port file MUST stay PARTIAL!
        out_missing_l0 = gate_delivery(
            delivery_partial_with_candidate, wo.acceptance, self.evidence, task_id, BudgetLedger(),
            expected_work_order_id='wo-5', work_order=wo, artifacts=(artifacts[0], artifacts[3]), static_checks=(), store=self.store,
        )
        self.assertEqual(out_missing_l0.disposition, PARTIAL)

        # (C) Fail-closed guard 2: static_audit mechanical check failure MUST stay PARTIAL!
        failing_static = ({
            'gate_id': 'static_audit', 'item_id': 'expert.bad_trace', 'verdict': 'unmet',
            'reason': 'Trace missing sink anchor.', 'check_kind': 'schema', 'semantic_review_required': False,
        },)
        out_mech = gate_delivery(
            delivery_partial_with_candidate, wo.acceptance, self.evidence, task_id, BudgetLedger(),
            expected_work_order_id='wo-5', work_order=wo, artifacts=artifacts,
            static_checks=failing_static, store=self.store,
        )
        self.assertEqual(out_mech.disposition, PARTIAL)

        # (D) Fail-closed guard 3: g4="unmet" with NO evidence/artifact backing MUST stay PARTIAL!
        unbacked = Delivery.from_dict({
            **delivery_partial_with_candidate.as_dict(),
            'exit_gate_coverage': [
                delivery_partial_with_candidate.exit_gate_coverage[0],
                {'gate_id': 'gate-vuln_code_exec', 'item_id': 'g4', 'verdict': 'unmet',
                 'reason': 'no evidence', 'evidence_refs': [], 'artifact_paths': []},
            ],
        })
        out_unbacked = gate_delivery(
            unbacked, wo.acceptance, self.evidence, task_id, BudgetLedger(),
            expected_work_order_id='wo-5', work_order=wo, artifacts=artifacts, static_checks=(), store=self.store,
        )
        self.assertEqual(out_unbacked.disposition, PARTIAL)

        # (E) Fail-closed guard 4: status="blocked" or "achieved" MUST NOT be promoted!
        out_blocked = gate_delivery(
            Delivery.from_dict({**delivery_partial_with_candidate.as_dict(), 'status': 'blocked'}),
            wo.acceptance, self.evidence, task_id, BudgetLedger(),
            expected_work_order_id='wo-5', work_order=wo, artifacts=artifacts, static_checks=(), store=self.store,
        )
        self.assertEqual(out_blocked.disposition, PARTIAL)
        out_achieved = gate_delivery(
            Delivery.from_dict({**delivery_partial_with_candidate.as_dict(), 'status': 'achieved'}),
            wo.acceptance, self.evidence, task_id, BudgetLedger(),
            expected_work_order_id='wo-5', work_order=wo, artifacts=artifacts, static_checks=(), store=self.store,
        )
        self.assertEqual(out_achieved.disposition, BLOCKED)

        # (F) Fail-closed guard 5: non-PortBus legacy task MUST NOT be promoted!
        legacy_task = 'task-sa-legacy'
        self.store.create_task(Task(legacy_task, 'prod-1', 'legacy audit', 'authorized', 'simulation'))
        self.evidence.put(legacy_task, 'obs-rce-1', b'ScriptTestServlet evals user script', kind='host_observation')
        wo_legacy = WorkOrder(
            'wo-5-legacy', legacy_task, 'audit code exec', ('audit code execution surface',),
            'vuln_code_exec', operation='research', research_stage='product:static_analysis',
            expert_exit_gate=gate,
        )
        self.store.create_work_order(wo_legacy)
        legacy_arts = (
            self._put_artifact(legacy_task, 'ar-matrix-l', 'coverage_matrix.csv', matrix_csv, evidence_refs=['obs-rce-1']),
            self._put_artifact(legacy_task, 'ar-recon-l', 'coverage_reconciliation.json', recon_json, evidence_refs=['obs-rce-1']),
            self._put_artifact(legacy_task, 'ar-report-l', 'analysis_report.md', report_md, evidence_refs=['obs-rce-1']),
        )
        legacy_delivery = Delivery.from_dict({
            **delivery_partial_with_candidate.as_dict(),
            'work_order_id': 'wo-5-legacy',
        })
        out_legacy = gate_delivery(
            legacy_delivery, wo_legacy.acceptance, self.evidence, legacy_task, BudgetLedger(),
            expected_work_order_id='wo-5-legacy', work_order=wo_legacy, artifacts=legacy_arts, static_checks=(), store=self.store,
        )
        self.assertEqual(out_legacy.disposition, PARTIAL)

    # ------------------------------------------------------------------
    # 4. Lead dependency_kinds projection echo wire hygiene
    # ------------------------------------------------------------------
    def test_04_lead_proposal_strips_echoed_dependency_kinds_but_rejects_real_unknown_fields(self):
        raw_proposal = {
            'goal': 'Verify /ext/scriptTestServ candidate dynamically',
            'profile_id': 'dynamic_prober',
            'priority': 1,
            'acceptance': ['Confirm runtime exploitability of /ext/scriptTestServ'],
            'targets': [],
            'operation': 'research',
            'depends_on': ['wo-5'],
            'dependency_kinds': [{'kind': 'accepted_delivery', 'work_order_id': 'wo-5'}],
        }
        parsed = ProposedWorkOrder.from_dict(raw_proposal)
        self.assertEqual(parsed.profile_id, 'dynamic_prober')
        self.assertEqual(parsed.depends_on, ('wo-5',))

        normalized_plan = plan_defaults({
            'next_work_orders': [raw_proposal],
            'stop_recommendation': False,
        })
        self.assertNotIn('dependency_kinds', normalized_plan['next_work_orders'][0])

        # Genuine unknown fields still raise ValueError
        with self.assertRaisesRegex(ValueError, 'unknown fields: invented_field'):
            ProposedWorkOrder.from_dict({**raw_proposal, 'invented_field': 'nope'})

        # Non-list dependency_kinds still raises ValueError
        with self.assertRaisesRegex(ValueError, 'unknown fields: dependency_kinds'):
            ProposedWorkOrder.from_dict({**raw_proposal, 'dependency_kinds': {'malformed': True}})


if __name__ == '__main__':
    unittest.main()
