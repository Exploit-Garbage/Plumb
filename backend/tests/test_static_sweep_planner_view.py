"""Regression tests for breadth-first Stage-5 static sweep projection in port_planner_view."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from plumb.contracts.io_registry import PortType
from plumb.kernel import statuses
from plumb.kernel.ids import IdSequencer
from plumb.kernel.port_bus import MAX_PLANNER_VIEW_BYTES, build_planner_view, publish_packet
from plumb.kernel.records import Task, WorkOrder
from plumb.kernel.store import KernelStore
from plumb.persistence.repository import Repository


class StaticSweepPlannerViewTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = KernelStore(Repository(root / 'store.db'))
        self.ids = IdSequencer(path=root / 'ids.db')

    def _seed_stage4_java_task(self, task_id='task-sweep'):
        self.store.create_task(Task(
            task_id, 'demo-enterprise', 'Audit closed-source Java server',
            'authorized', 'simulation_only', status=statuses.RUNNING,
        ))
        wo_dep = WorkOrder('wo-1', task_id, 'Deploy target', ('ready',), 'deployment_engineer',
                           status=statuses.COMPLETED, research_stage='lab:environment:deployment')
        self.store.create_work_order(wo_dep)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-1',
            delivery_id='del-1', session_id='sess-1',
            capabilities=('container_up', 'http_reachable', 'auth_ready'),
            summary_meta={'server_address': 'http://127.0.0.1:8080/'},
        )
        wo_ext = WorkOrder('wo-2', task_id, 'Extract tree', ('extracted',), 'extractor',
                           status=statuses.COMPLETED)
        self.store.create_work_order(wo_ext)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-2',
            delivery_id='del-2', session_id='sess-2',
            summary_meta={'detected_stacks': ['java', 'war'], 'extracted_root_abs': '/opt/app'},
        )
        wo_cr = WorkOrder('wo-3', task_id, 'Restore source', ('restored',), 'code_restorer',
                          status=statuses.COMPLETED)
        self.store.create_work_order(wo_cr)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RESTORED_SOURCE_TREE,
            producer_expert_id='code_restorer', work_order_id='wo-3',
            delivery_id='del-3', session_id='sess-3',
            summary_meta={'source_root_abs': '/opt/app/src'},
        )
        return task_id

    def _record_accepted_delivery(self, task_id: str, work_order_id: str, delivery_id: str, open_items: list[str]):
        self.store.append_delivery(delivery_id, {
            'delivery_id': delivery_id,
            'task_id': task_id,
            'work_order_id': work_order_id,
            'session_id': f'sess-{work_order_id}',
            'disposition': 'accepted',
            'output': {
                'work_order_id': work_order_id,
                'status': 'complete',
                'open_items': open_items,
            },
        })

    def test_static_sweep_surfaces_signals_handoffs_and_rotates_cred_and_crypto_experts(self):
        task_id = self._seed_stage4_java_task()

        # Before RouteRegistry: static_sweep must stay absent so Lead finishes Stage 4 first.
        pre_routes = build_planner_view(self.store, task_id)
        self.assertNotIn('static_sweep', pre_routes)

        # Stage 4 completes with observed_surface_signals in api_extractor open_items.
        wo_api = WorkOrder('wo-4', task_id, 'Extract routes', ('routes',), 'api_extractor',
                           status=statuses.COMPLETED)
        self.store.create_work_order(wo_api)
        self._record_accepted_delivery(task_id, 'wo-4', 'del-4', [
            'observed_surface_signals: CIP upload/download, SAML SSO sample, LDAP/DB, outbound URL, config credentials',
        ])
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.ROUTE_REGISTRY,
            producer_expert_id='api_extractor', work_order_id='wo-4',
            delivery_id='del-4', session_id='sess-4',
            summary_meta={'interface_count': 404},
        )

        # Wave 1: core Java RCE trio stays recommended first; static_sweep exposes full unrun breadth + signals.
        v_wave1 = build_planner_view(self.store, task_id)
        self.assertEqual(
            v_wave1['recommended_rce_specialists'],
            ['vuln_code_exec', 'vuln_deserialization', 'vuln_route_bypass'],
        )
        sweep1 = v_wave1['static_sweep']
        self.assertEqual(sweep1['completed'], 0)
        self.assertGreaterEqual(sweep1['remaining'], 10)
        self.assertIn('cred_config_hunter', sweep1['unrun'])
        self.assertIn('vuln_crypto_misuse', sweep1['unrun'])
        self.assertIn('vuln_file_access', sweep1['unrun'])
        self.assertIn('sca_analyst', sweep1['unrun'])
        self.assertEqual(len(sweep1.get('signals') or ()), 1)
        self.assertIn('SAML SSO', sweep1['signals'][0])

        # Wave 1 completes (vuln_code_exec, vuln_deserialization, vuln_route_bypass) and emits handoff_exposure[vuln_file_access].
        for wo_id, eid, del_id, items in (
            ('wo-5', 'vuln_route_bypass', 'del-5', []),
            ('wo-6', 'vuln_code_exec', 'del-6', []),
            ('wo-7', 'vuln_deserialization', 'del-7', [
                'handoff_exposure[vuln_file_access]: MailQueue ObjectInputStream requires file-write primitive first.',
            ]),
        ):
            self.store.create_work_order(WorkOrder(wo_id, task_id, f'Audit {eid}', ('done',), eid,
                                                   status=statuses.COMPLETED))
            self._record_accepted_delivery(task_id, wo_id, del_id, items)
            publish_packet(
                self.store, task_id=task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                producer_expert_id=eid, work_order_id=wo_id,
                delivery_id=del_id, session_id=f'sess-{wo_id}',
                summary_meta={'candidate_count': 1 if eid == 'vuln_route_bypass' else 0},
            )

        # Even if dynamic_prober finds 1 non-RCE vulnerability, Wave 2 MUST rotate to handoff + cred_config_hunter + vuln_crypto_misuse!
        self.store.create_work_order(WorkOrder('wo-10', task_id, 'Probe route bypass', ('done',),
                                               'dynamic_prober', status=statuses.COMPLETED))
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.VALIDATED_VULN_REGISTRY,
            producer_expert_id='dynamic_prober', work_order_id='wo-10',
            delivery_id='del-10', session_id='sess-10',
            summary_meta={'exists_count': 1},
        )

        v_wave2 = build_planner_view(self.store, task_id)
        self.assertEqual(
            v_wave2['recommended_rce_specialists'],
            ['vuln_file_access', 'cred_config_hunter', 'vuln_crypto_misuse'],
        )
        sweep2 = v_wave2['static_sweep']
        self.assertEqual(sweep2['completed'], 3)
        self.assertEqual(sweep2['handoff_unrun'], ['vuln_file_access'])
        for done_eid in ('vuln_code_exec', 'vuln_deserialization', 'vuln_route_bypass'):
            self.assertNotIn(done_eid, sweep2['unrun'])

        # Dispatching cred_config_hunter as RUNNING removes it from unrun & recommended immediately so Lead doesn't duplicate it.
        self.store.create_work_order(WorkOrder('wo-11', task_id, 'Hunt creds', ('done',),
                                               'cred_config_hunter', status=statuses.RUNNING))
        v_inflight = build_planner_view(self.store, task_id)
        self.assertNotIn('cred_config_hunter', v_inflight['recommended_rce_specialists'])
        self.assertNotIn('cred_config_hunter', v_inflight['static_sweep']['unrun'])
        self.assertIn('vuln_crypto_misuse', v_inflight['recommended_rce_specialists'])
        self.assertLess(len(json.dumps(v_inflight, ensure_ascii=False).encode('utf-8')), MAX_PLANNER_VIEW_BYTES)

        # End-to-end projection check: lead_knowledge.role_lines MUST expose static_sweep to Lead!
        from plumb.workflow.conductor.lead_knowledge import role_lines
        lines = role_lines(None, None, store=self.store, task_id=task_id)
        view_line = next(ln for ln in lines if ln.startswith('port_planner_view: '))
        self.assertLess(len(view_line.encode('utf-8')), MAX_PLANNER_VIEW_BYTES)
        projected = json.loads(view_line.removeprefix('port_planner_view: '))
        self.assertIn('static_sweep', projected)
        self.assertEqual(projected['static_sweep']['handoff_unrun'], ['vuln_file_access'])
        self.assertIn('vuln_crypto_misuse', projected['static_sweep']['unrun'])
        self.assertIn('sca_analyst', projected['static_sweep']['unrun'])
        self.assertIn('SAML SSO', projected['static_sweep']['signals'][0])


if __name__ == '__main__':
    unittest.main()
