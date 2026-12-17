"""Every research birth and explicit continuation uses the host material contract."""

from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
    from plumb.api.app import create_app
except ModuleNotFoundError:
    TestClient = None
    create_app = None
from plumb.contracts.io_registry import PortType
from plumb.kernel.port_bus import list_packets, publish_packet
from plumb.kernel.port_publication import has_port_bus
from plumb.kernel.product_material_admission import bind_product_material_inputs
from plumb.kernel.records import WorkOrder
from plumb.kernel.store import Stored
from plumb.service.dialogue_action_start import _start
from plumb.service.facade import build_service
from plumb.workflow.dag_engine import ensure_task_port_bus


class MaterialServiceEntrypointsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.service = build_service(db_path=self.root / 'state.db', evidence_root=self.root / 'evidence',
            product_id='product', executor=SimpleNamespace(run=self.no_execution),
            mount=lambda **_: {'experts': []}, with_metering=False)
        self.addCleanup(self.service.shutdown_worker)

    def no_execution(self, *_args, **_kwargs):
        raise AssertionError('Material-entry regression must not start a model or target research.')

    def start_arguments(self):
        return {'scope': 'authorized local fixture', 'goal': 'Inspect supplied fixture materials',
                'read_roots': (str(self.root),)}

    def assert_bus(self, task_id, max_epochs=1):
        store = self.service._store
        self.assertTrue(has_port_bus(store, task_id))
        self.assertEqual(store._repo.load('dag_epochs', task_id)[0]['max_epochs'], max_epochs)
        packets = list_packets(store, task_id)
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0].port_type, PortType.PRODUCT_PACKAGE_SET.value)
        self.assertEqual(len(store.list_events(task_id, kinds=('dag_port_bus_initialized',))), 1)

    def test_service_start_and_goal_seed_exactly_one_bus_before_status(self):
        for method in (self.service.start, self.service.start_goal):
            with self.subTest(method=method.__name__):
                task_id = method(**self.start_arguments())['task_id']
                self.assert_bus(task_id)
                ensure_task_port_bus(self.service._store, self.service._evidence, self.service._ids, task_id)
                self.assert_bus(task_id)

    def test_api_and_dialogue_share_the_same_initialized_contract(self):
        if TestClient is not None and create_app is not None:
            with TestClient(create_app(self.service)) as client:
                response = client.post('/tasks', json=self.start_arguments())
            self.assertEqual(response.status_code, 200)
            self.assert_bus(response.json()['data']['task_id'])
        for goal_mode in (False, True):
            task_id = self.service._ids.mint('task')
            claim = {'text': 'Inspect supplied fixture materials', 'created_task_id': task_id,
                     'proposal': {'goal': 'Inspect supplied fixture materials'}, 'goal_mode': goal_mode}
            settings = {'scope': 'authorized local fixture', 'read_roots': [str(self.root)], 'max_cycles': 3}
            _start(self.service, claim, settings)
            self.assert_bus(task_id, 3)

    def test_fixed_input_start_does_not_gain_a_dag_material_contract(self):
        task_id = self.service.start(**self.start_arguments(), _research_reform=False)['task_id']
        self.assertFalse(has_port_bus(self.service._store, task_id))
        self.assertIsNone(self.service._store._repo.load('dag_epochs', task_id))

    def test_product_research_preserves_max_cycles_at_initial_material_registration(self):
        task_id = self.service.start_research(**self.start_arguments(),
                                              max_cycles=3, bootstrap=False)['task_id']
        self.assert_bus(task_id, 3)
        registration = self.service._store.list_events(task_id, kinds=('dag_task_registered',))[-1]
        self.assertEqual(registration['max_cycles'], 3)
        ensure_task_port_bus(self.service._store, self.service._evidence,
                             self.service._ids, task_id, max_epochs=99)
        self.assert_bus(task_id, 3)

    def blocked_material_work(self, task_id):
        store = self.service._store
        work = WorkOrder('audit-' + task_id, task_id, 'Read authorized material', ('Record source facts.',),
                         'vuln_code_exec', operation='research')
        store.create_work_order(work)
        self.assertIsNone(bind_product_material_inputs(store, self.service._evidence, self.service._ids,
                                                       store.load_work_order(work.work_order_id)))
        return work.work_order_id

    def publish_material(self, task_id):
        return publish_packet(self.service._store, task_id=task_id, port_type=PortType.EXTRACTED_TREE,
                              producer_expert_id='extractor', work_order_id='fixture-extractor')

    def test_explicit_continue_rearms_material_work_after_paused_stillness(self):
        task_id = self.service.start(**self.start_arguments())['task_id']
        work_id = self.blocked_material_work(task_id)
        self.service.pause(task_id)
        self.publish_material(task_id)
        self.assertEqual(self.service._store.load_task(task_id).record.status, 'paused')
        self.assertEqual(self.service._store.load_work_order(work_id).record.status, 'blocked')
        continued = self.service.continue_task(task_id)
        self.assertEqual(continued['material_rearmed'], [work_id])
        work = self.service._store.load_work_order(work_id).record
        self.assertEqual((work.status, work.attempts), ('pending', 0))

    def test_resume_goal_rechecks_material_only_after_confirmed_takeover(self):
        task_id = self.service.start_goal(**self.start_arguments())['task_id']
        work_id = self.blocked_material_work(task_id)
        store = self.service._store
        task = store.load_task(task_id)
        store.save_task(Stored(replace(task.record, status='blocked'), task.revision))
        self.publish_material(task_id)
        with patch.object(self.service, 'takeover', return_value={'resumed': False}):
            with self.assertRaisesRegex(ValueError, 'cleanup'):
                self.service.resume_goal(task_id)
        self.assertEqual(store.load_work_order(work_id).record.status, 'blocked')

        def cleaned(*_args, **_kwargs):
            task = store.load_task(task_id)
            store.save_task(Stored(replace(task.record, status='running'), task.revision))
            return {'resumed': True}

        with patch.object(self.service, 'takeover', side_effect=cleaned):
            self.service.resume_goal(task_id)
        self.assertEqual(store.load_work_order(work_id).record.status, 'pending')
