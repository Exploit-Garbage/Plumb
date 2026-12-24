"""First-principles regressions for chain_analyst role budgets, progress-driven session lease renewal, remote-safe probing ledger, and stateful continuation."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, PortType
from plumb.executor.host_calls import answer_tool
from plumb.executor.subagent_bridge import SubagentBridge
from plumb.executor.session_lease import (
    DEFAULT_MAX_TOTAL_TIMEOUT_S,
    MIN_SOFT_TO_HARD_MARGIN_S,
    effective_max_tool_calls,
    maybe_extend_session_lease,
    record_lease_progress,
)
from plumb.kernel import statuses
from plumb.kernel.port_bus import build_planner_view, publish_packet, resolve_inputs_for_expert
from plumb.kernel.port_gate import extract_packet_capabilities_and_meta
from plumb.kernel.records import Task, WorkOrder
from plumb.kernel.session_requests import EXPERT_ROLE_BUDGET_DEFAULTS
from plumb.kernel.store import KernelStore
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository


def _load_emit_chain_delivery():
    script = (
        Path(__file__).resolve().parents[1]
        / 'src/plumb/modules/knowledge/content/experts/chain_analyst/scripts/emit_chain_delivery.py'
    )
    spec = importlib.util.spec_from_file_location('emit_chain_delivery', script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_fake_runtime(*, auto_extend: bool = True, max_tool_calls: int = 4,
                       lease_step_s: float = 900.0, lease_step_calls: int = 4,
                       max_total_timeout_s: float = 86400.0,
                       started_at: float | None = None,
                       soft_timeout_s: float = 1800.0,
                       timeout_s: float = 2400.0):
    base_started = time.monotonic() if started_at is None else float(started_at)
    published = []
    written = []

    def call_tool(name, args, call_id):
        if args.get('fail'):
            return {'status': 'failed', 'error': 'boom'}
        if args.get('exit_code'):
            return {'status': 'succeeded', 'exit_code': args['exit_code']}
        return {'status': 'succeeded', 'stdout': f'ok:{name}:{args}'}

    request = SimpleNamespace(
        role='expert',
        tool_profile='structured',
        call_tool=call_tool,
        max_tool_calls=max_tool_calls,
        max_lab_ops=None,
        finalization_only=False,
        tool_result_projection=None,
        auto_extend_lease=auto_extend,
        lease_extension_s=lease_step_s,
        lease_extension_tool_calls=lease_step_calls,
        max_total_timeout_s=max_total_timeout_s,
        timeout_s=timeout_s,
    )
    state = SimpleNamespace(
        thread_id='thr-lease',
        turn_id='turn-1',
        completed=None,
        turns={},
        successful_tool_call_ids=set(),
        successful_tool_calls={},
        invalid_tool_calls={},
        invalid_tool_call_counts={},
        publisher=SimpleNamespace(emit=lambda *a, **k: None),
    )
    transport = SimpleNamespace(
        write=written.append,
        publish=published.append,
    )
    runtime = SimpleNamespace(
        request=request,
        state=state,
        transport=transport,
        started_at=base_started,
        _lease_started_at=base_started,
        soft_timeout_s=soft_timeout_s,
        soft_deadline=base_started + soft_timeout_s,
        deadline=base_started + timeout_s,
        tool_calls_count=0,
        lab_op_calls=0,
        stagnation_turns=0,
        finalizing=False,
        in_host_tool_call=False,
        last_turn_activity=base_started,
        _budget_warn_stages={},
        _cancelled=lambda: False,
    )
    return runtime, published, written


class ChainAnalystFirstPrinciplesTest(unittest.TestCase):
    def test_chain_analyst_role_budget_defaults_enable_progress_driven_lease_with_24h_ceiling(self):
        cfg = EXPERT_ROLE_BUDGET_DEFAULTS['chain_analyst']
        self.assertEqual(cfg['soft_timeout_s'], 1800.0)
        self.assertEqual(cfg['timeout_s'], 2400.0)
        self.assertEqual(cfg['max_tool_calls'], 240)
        self.assertIsNone(cfg['max_lab_ops'])
        self.assertTrue(cfg['auto_extend_lease'])
        self.assertEqual(cfg['lease_extension_s'], 900.0)
        self.assertEqual(cfg['lease_extension_tool_calls'], 120)
        self.assertEqual(cfg['max_total_timeout_s'], 86400.0)
        self.assertEqual(DEFAULT_MAX_TOTAL_TIMEOUT_S, 86400.0)

    def test_session_lease_extends_on_new_progress_refuses_stagnation_and_enforces_24h_ceiling(self):
        rt, published, _written = _make_fake_runtime(
            started_at=1000.0,
            soft_timeout_s=1800.0,
            timeout_s=2400.0,
            lease_step_s=900.0,
            max_total_timeout_s=86400.0,
        )

        # No progress yet -> renewal must be refused
        self.assertFalse(maybe_extend_session_lease(rt, trigger='soft_timeout', now=2800.0))
        self.assertEqual(rt.soft_deadline, 2800.0)
        self.assertEqual(rt.deadline, 3400.0)

        # Non-progress / failed / non-zero exit / doc meta-read do not unlock renewal
        self.assertFalse(record_lease_progress(rt, 'plumb_docs_read', {'path': 'AGENTS.md'}, {'status': 'succeeded'}, success=True))
        self.assertFalse(record_lease_progress(rt, 'plumb_lab_run', {'cmd': 'x'}, {'status': 'failed'}, success=False))
        self.assertFalse(record_lease_progress(rt, 'plumb_lab_run', {'cmd': 'x2'}, {'status': 'succeeded', 'exit_code': 1}, success=True))
        self.assertFalse(maybe_extend_session_lease(rt, trigger='soft_timeout', now=2800.0))

        # Genuinely new successful probe unlocks one lease extension
        self.assertTrue(record_lease_progress(rt, 'plumb_lab_run', {'cmd': 'probe-1'}, {'status': 'succeeded', 'exit_code': 0}, success=True))
        # Duplicate identical call does NOT count as additional new progress
        self.assertFalse(record_lease_progress(rt, 'plumb_lab_run', {'cmd': 'probe-1'}, {'status': 'succeeded', 'exit_code': 0}, success=True))

        self.assertTrue(maybe_extend_session_lease(rt, trigger='soft_timeout', now=2800.0))
        self.assertEqual(rt.soft_deadline, 3700.0)
        self.assertEqual(rt.deadline, 4300.0)
        self.assertEqual(rt.lease_extensions_count, 1)
        self.assertEqual(published[-1]['phase'], 'session_lease_extended')
        self.assertEqual(published[-1]['max_total_timeout_s'], 86400.0)

        # Without another new progress event, immediate second extension is refused
        self.assertFalse(maybe_extend_session_lease(rt, trigger='soft_timeout', now=3700.0))

        # With stagnation_turns > 0, even new progress cannot renew
        self.assertTrue(record_lease_progress(rt, 'plumb_lab_run', {'cmd': 'probe-2'}, {'status': 'succeeded'}, success=True))
        rt.stagnation_turns = 1
        self.assertFalse(maybe_extend_session_lease(rt, trigger='soft_timeout', now=3700.0))
        rt.stagnation_turns = 0

        # Approaching the 24h ceiling (1000 + 86400 = 87400): deadlines clamp strictly to 24h cap
        rt.soft_deadline = 86900.0
        rt.deadline = 87200.0
        self.assertTrue(maybe_extend_session_lease(rt, trigger='wall_timeout', now=87000.0))
        self.assertEqual(rt.deadline, 87400.0)
        self.assertLessEqual(rt.soft_deadline, 87400.0 - MIN_SOFT_TO_HARD_MARGIN_S)

        # Once at/past 24h hard ceiling, renewal is unconditionally refused even with fresh progress
        self.assertTrue(record_lease_progress(rt, 'plumb_lab_run', {'cmd': 'probe-3'}, {'status': 'succeeded'}, success=True))
        self.assertFalse(maybe_extend_session_lease(rt, trigger='wall_timeout', now=87400.0))

    def test_host_calls_auto_extends_tool_budget_on_progress_and_stops_when_stagnant(self):
        rt, published, written = _make_fake_runtime(
            auto_extend=True,
            max_tool_calls=8,
            lease_step_calls=8,
            soft_timeout_s=1800.0,
            timeout_s=2400.0,
        )

        def _msg(idx, args):
            return {
                'id': f'rpc-{idx}',
                'method': 'item/tool/call',
                'params': {
                    'threadId': 'thr-lease',
                    'turnId': 'turn-1',
                    'callId': f'call-{idx}',
                    'tool': 'plumb_lab_run',
                    'arguments': args,
                },
            }

        # Calls 1..4 stay below 75% threshold -> no premature lease extension
        for idx in range(1, 5):
            answer_tool(rt, _msg(idx, {'cmd': f'distinct-{idx}'}))
            payload = json.loads(written[-1]['result']['contentItems'][0]['text'])
            self.assertEqual(payload['status'], 'succeeded')
            self.assertNotIn('_budget_notice', payload)
        self.assertEqual(effective_max_tool_calls(rt), 8)
        self.assertEqual(getattr(rt, 'lease_extensions_count', 0), 0)

        # Calls 5..9 continue making distinct successful progress -> crosses 75%/remaining<=3 on call 5/6
        # and seamlessly auto-extends 8 -> 16 with NO tool_budget_exhausted and NO premature _budget_notice.
        for idx in range(5, 10):
            answer_tool(rt, _msg(idx, {'cmd': f'distinct-{idx}'}))
            payload = json.loads(written[-1]['result']['contentItems'][0]['text'])
            self.assertEqual(payload['status'], 'succeeded')
            self.assertNotIn('_budget_notice', payload)

        self.assertEqual(effective_max_tool_calls(rt), 16)
        self.assertEqual(rt.lease_extensions_count, 1)
        self.assertTrue(any(ev.get('phase') == 'session_lease_extended' for ev in published))

        # Calls 6..9 made genuine new progress after the first extension, so failing calls 10..12
        # still earn at most one more window (16 -> 24) for the progress already achieved in 6..9.
        # Once the entire new window (calls 13..24) produces zero new progress, renewal MUST be
        # refused and call 25 MUST trigger tool_budget_exhausted.
        for idx in range(10, 25):
            answer_tool(rt, _msg(idx, {'cmd': 'stuck', 'fail': True}))
        self.assertEqual(effective_max_tool_calls(rt), 24)
        self.assertEqual(rt.lease_extensions_count, 2)

        answer_tool(rt, _msg(25, {'cmd': 'stuck-over', 'fail': True}))
        last_payload = json.loads(written[-1]['result']['contentItems'][0]['text'])
        self.assertEqual(last_payload['status'], 'tool_budget_exhausted')

    def test_emit_chain_delivery_validates_probing_ledger_and_state_graph_without_local_registry(self):
        mod = _load_emit_chain_delivery()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / 'domain_probing_ledger.jsonl'
            ledger.write_text(
                json.dumps({
                    'point_id': 'pt-sq06',
                    'runtime_domain': 'db_session_privs',
                    'closure_evidence_ref': ['host-observation-281', 'host-observation-288'],
                    'runtime_capability_census': 'SESSION_PRIVS checked; USER_JAVA_POLICY denies FilePermission',
                    'falsification_reason': 'ORA-01031 insufficient privileges / JVM policy denies OS exec',
                }) + '\n',
                encoding='utf-8',
            )
            sg = root / 'state_graph.json'
            sg.write_text(
                json.dumps({
                    'facts': [{'id': 'f1', 'summary': 'admin session + CSRF'}],
                    'frontiers': [
                        {'id': 'dbms-java-policy', 'status': 'open'},
                        {'id': 'gdal-argv', 'status': 'pruned'},
                    ],
                }),
                encoding='utf-8',
            )

            # Simulates remote SSH execution where registry_path is None (controller-local inputs/ absent)
            out_dir = root / 'out'
            res = mod.process_chains(
                None, out_dir, registry_path=None, probing_ledger=ledger, state_graph=sg,
            )
            self.assertTrue(res['ok'])
            self.assertEqual(res['conclusion'], 'no-chain')
            self.assertEqual(res['probed_domain_records'], 1)
            self.assertTrue(res.get('state_graph_saved'))
            report_text = (out_dir / 'attack_chain_report.md').read_text(encoding='utf-8')
            self.assertIn('db_session_privs', report_text)
            self.assertIn('host-observation-281', report_text)
            self.assertTrue((out_dir / 'state_graph.json').is_file())

            # Missing explicit --probing-ledger path MUST fail closed even without registry
            with self.assertRaises(mod.ChainDeliveryError):
                mod.process_chains(None, root / 'out_missing', registry_path=None, probing_ledger=root / 'missing.jsonl')

            # Syntax-only falsification MUST fail closed even without registry
            bad_ledger = root / 'bad.jsonl'
            bad_ledger.write_text(
                json.dumps({
                    'point_id': 'pt-sq06',
                    'closure_evidence_ref': ['host-observation-281'],
                    'runtime_capability_census': 'probed scalar subquery',
                    'falsification_reason': 'ORA-00933 syntax error in subquery',
                }) + '\n',
                encoding='utf-8',
            )
            with self.assertRaises(mod.ChainDeliveryError):
                mod.process_chains(None, root / 'out_bad', registry_path=None, probing_ledger=bad_ledger)

    def test_state_graph_checkpoint_flows_through_io_registry_port_gate_and_planner_view(self):
        contract = EXPERT_IO_REGISTRY['chain_analyst']
        self.assertTrue(any(s.name == 'prior_chains' and s.port_type == PortType.ATTACK_CHAIN_SET for s in contract.inputs))
        out_slot = contract.outputs[0]
        self.assertTrue(any(f.path == 'state_graph.json' and not f.required for f in out_slot.files))

        raw = {
            'chain_index.csv': b'chain_id,family_id,secondary_families,auth_mode,chain_status,entry_point,prerequisites,materials_collected,material_usages,final_effect,owner_experts,step_scripts,evidence_refs,runtime_binding_refs,missing_capability,missing_reason,notes\n',
            'attack_chain_report.md': b'# Report\n',
            'state_graph.json': json.dumps({
                'facts': [{'id': 'f1', 'detail': 'DBMS_JAVA resolvable'}],
                'frontiers': [
                    {'id': 'dbms-java-policy', 'status': 'open'},
                    {'id': 'fileset-traversal', 'status': 'open'},
                    {'id': 'gdal-argv', 'status': 'pruned'},
                ],
            }).encode('utf-8'),
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            evidence = EvidenceStore(root / 'evidence')
            evidence.put('task-c', 'art-1', raw['chain_index.csv'], kind='artifact')
            evidence.put('task-c', 'art-2', raw['attack_chain_report.md'], kind='artifact')
            evidence.put('task-c', 'art-3', raw['state_graph.json'], kind='artifact')
            artifacts = [
                {'relative_path': 'chain_index.csv', 'artifact_ref': 'art-1'},
                {'relative_path': 'attack_chain_report.md', 'artifact_ref': 'art-2'},
                {'relative_path': 'state_graph.json', 'artifact_ref': 'art-3'},
            ]
            _caps, meta = extract_packet_capabilities_and_meta('chain_analyst', 'attack_chains', artifacts, evidence, 'task-c')
            self.assertEqual(meta['open_frontiers_count'], 2)
            self.assertEqual(meta['open_frontiers'], ['dbms-java-policy', 'fileset-traversal'])

            store = KernelStore(Repository(root / 'store.db'))
            store.create_task(Task('task-c', 'demo', 'audit', 'authorized', 'simulation_only', status=statuses.RUNNING))
            store.create_work_order(WorkOrder('wo-1', 'task-c', 'probe', ('done',), 'dynamic_prober', status=statuses.COMPLETED))
            publish_packet(
                store, task_id='task-c', port_type=PortType.VALIDATED_VULN_REGISTRY,
                producer_expert_id='dynamic_prober', work_order_id='wo-1',
                summary_meta={'exists_count': 2, 'active_row_count': 2},
            )
            store.create_work_order(WorkOrder('wo-2', 'task-c', 'chain wave 1', ('done',), 'chain_analyst', status=statuses.COMPLETED))
            publish_packet(
                store, task_id='task-c', port_type=PortType.ATTACK_CHAIN_SET,
                producer_expert_id='chain_analyst', work_order_id='wo-2',
                summary_meta=meta,
            )
            bound, missing = resolve_inputs_for_expert(store, 'task-c', 'chain_analyst')
            self.assertEqual(missing, [])
            self.assertEqual(len(bound['prior_chains']), 1)

            view = build_planner_view(store, 'task-c')
            self.assertEqual(view['active_chains'][0]['open_frontiers'], ['dbms-java-policy', 'fileset-traversal'])

    def test_subagent_bridge_syncs_finished_children_and_returns_soft_error_at_capacity(self):
        class _FakeRunner:
            def __init__(self):
                self.children = {}
                self.seq = 0

            def spawn(self, spec):
                self.seq += 1
                cid = f'child-{self.seq}'
                self.children[cid] = {
                    'child_id': cid,
                    'parent_session_id': spec.parent_session_id,
                    'expert_id': spec.expert_id,
                    'status': 'running',
                    'result': None,
                }
                return dict(self.children[cid])

            def peek(self, child_id):
                row = self.children.get(child_id)
                return dict(row) if row is not None else None

            def wait(self, child_id):
                self.children[child_id]['status'] = 'completed'
                self.children[child_id]['result'] = {'text': f'done:{child_id}'}
                return dict(self.children[child_id])

            def stop(self, child_id):
                self.children[child_id]['status'] = 'cancelled'
                return dict(self.children[child_id])

        runner = _FakeRunner()
        bridge = SubagentBridge(
            parent_task_id='task-1',
            parent_session_id='sess-1',
            parent_agent_id='agent-1',
            scope='lab',
            read_roots=('/tmp',),
            receipt={'transport': 'app-server', 'supported': True, 'features': {'subagents': True}},
            runner=runner,
            max_children=2,
        )

        c1 = bridge.spawn(expert_id='vuln_code_exec', prompt='wave 1 a')
        c2 = bridge.spawn(expert_id='vuln_code_exec', prompt='wave 1 b')
        self.assertEqual(c1['status'], 'running')
        self.assertEqual(c2['status'], 'running')

        # At genuine capacity, spawn MUST return a structured soft tool failure instead of crashing parent
        overflow = bridge.spawn(expert_id='vuln_code_exec', prompt='wave 1 c')
        self.assertEqual(overflow['status'], 'failed')
        self.assertEqual(overflow['code'], 'subagent_capacity_exceeded')
        self.assertEqual(overflow['active_child_ids'], ['child-1', 'child-2'])

        # Simulate child-1 finishing asynchronously in the runner without explicit wait()
        runner.children['child-1']['status'] = 'completed'
        runner.children['child-1']['result'] = {'text': 'async-done'}

        # list() and spawn() immediately see child-1 is completed and release its slot
        listed = {row['child_id']: row['status'] for row in bridge.list()}
        self.assertEqual(listed['child-1'], 'completed')
        c3 = bridge.spawn(expert_id='vuln_code_exec', prompt='wave 2 a')
        self.assertEqual(c3['child_id'], 'child-3')
        self.assertEqual(c3['status'], 'running')

        # First wait() on asynchronously completed child-1 returns non-replayed result; second sets replayed=True
        first_wait = bridge.wait('child-1')
        self.assertEqual(first_wait['status'], 'completed')
        self.assertNotIn('replayed', first_wait)
        second_wait = bridge.wait('child-1')
        self.assertTrue(second_wait.get('replayed'))


if __name__ == '__main__':
    unittest.main()
