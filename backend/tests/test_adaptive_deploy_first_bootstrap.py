"""Regression tests for T=0 deploy-first bootstrap under adaptive vs parallel_static/read-only lab."""

from __future__ import annotations

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from plumb.runtime_config import RuntimeConfig
from plumb.service.facade import build_service


class AdaptiveDeployFirstBootstrapTest(unittest.TestCase):
    def _make_service(self, *, research_order: str = 'adaptive', include_lab: bool = True, allow_setup: bool = True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        pkg_dir = root / 'pkg'
        pkg_dir.mkdir()
        (pkg_dir / 'app.war').write_bytes(b'PK\x05\x06' + b'\x00' * 18)

        nodes = {}
        research = {
            'read_roots': [str(pkg_dir)],
            'environment_preparation': 'auto',
            'deployment': {
                'allowed_modes': ['container', 'emulation'],
                'research_order': research_order,
            },
        }
        if include_lab:
            nodes['lab'] = {
                'host': '198.51.100.10',
                'user': 'root',
                'port': 22,
                'python': 'python3',
                'remote_root': '/product',
                'product_dir': '/product/demo',
                'allow_setup': allow_setup,
                'dedicated': True,
                'authorized': True,
                'auth': {'password': 'test-only-dummy-password'},
            }
            research['default_node'] = 'lab'

        runtime_cfg = RuntimeConfig(
            workspace=root,
            source=None,
            compute={'nodes': nodes},
            research=research,
        )
        svc = build_service(
            db_path=root / 'state.db',
            evidence_root=root / 'evidence',
            product_id='demo-product',
            executor=SimpleNamespace(run=lambda *a, **k: None),
            mount=lambda **_: {'experts': []},
            with_metering=False,
            runtime_config=runtime_cfg,
        )
        self.addCleanup(svc.shutdown_worker)
        return svc, pkg_dir

    def test_adaptive_with_live_lab_bootstraps_deployment_engineer_first(self):
        svc, pkg_dir = self._make_service(research_order='adaptive', include_lab=True, allow_setup=True)
        started = svc.start_research(
            scope='/product/demo on authorized lab',
            goal='Research demo product for RCE.',
            read_roots=(str(pkg_dir),),
            artifacts=[{'path': str(pkg_dir / 'app.war'), 'artifact_type': 'jar', 'version': '1.0'}],
            regime='DAG',
            max_cycles=1,
        )
        task_id = started['task_id']
        orders = [row.record for row in svc._store.list_work_orders(task_id)]
        self.assertEqual([w.expert_id for w in orders], ['deployment_engineer'])
        self.assertEqual(orders[0].research_stage, 'lab:environment:deployment')
        reg = svc._store.list_events(task_id, kinds=('product_research_registered',))[-1]
        self.assertTrue(reg['has_deployment'])

    def test_parallel_static_with_live_lab_preserves_extractor_bootstrap(self):
        svc, pkg_dir = self._make_service(research_order='parallel_static', include_lab=True, allow_setup=True)
        started = svc.start_research(
            scope='/product/demo on authorized lab',
            goal='Research demo product for RCE.',
            read_roots=(str(pkg_dir),),
            artifacts=[{'path': str(pkg_dir / 'app.war'), 'artifact_type': 'jar', 'version': '1.0'}],
            regime='DAG',
            max_cycles=1,
        )
        task_id = started['task_id']
        orders = [row.record for row in svc._store.list_work_orders(task_id)]
        self.assertEqual([w.expert_id for w in orders], ['extractor'])

    def test_readonly_lab_does_not_force_deployment_engineer(self):
        svc, pkg_dir = self._make_service(research_order='adaptive', include_lab=True, allow_setup=False)
        started = svc.start_research(
            scope='/product/demo read-only lab',
            goal='Research demo product statically.',
            read_roots=(str(pkg_dir),),
            artifacts=[{'path': str(pkg_dir / 'app.war'), 'artifact_type': 'jar', 'version': '1.0'}],
            regime='DAG',
            max_cycles=1,
        )
        task_id = started['task_id']
        orders = [row.record for row in svc._store.list_work_orders(task_id)]
        self.assertEqual([w.expert_id for w in orders], ['extractor'])
        reg = svc._store.list_events(task_id, kinds=('product_research_registered',))[-1]
        self.assertFalse(reg['has_deployment'])

    def test_no_lab_node_preserves_extractor_bootstrap(self):
        svc, pkg_dir = self._make_service(research_order='adaptive', include_lab=False, allow_setup=False)
        started = svc.start_research(
            scope='local source demo',
            goal='Research demo product statically.',
            read_roots=(str(pkg_dir),),
            artifacts=[{'path': str(pkg_dir / 'app.war'), 'artifact_type': 'jar', 'version': '1.0'}],
            regime='DAG',
            max_cycles=1,
        )
        task_id = started['task_id']
        orders = [row.record for row in svc._store.list_work_orders(task_id)]
        self.assertEqual([w.expert_id for w in orders], ['extractor'])
        reg = svc._store.list_events(task_id, kinds=('product_research_registered',))[-1]
        self.assertFalse(reg['has_deployment'])


if __name__ == '__main__':
    unittest.main()
