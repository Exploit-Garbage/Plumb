import io
import json
import tempfile
import unittest
from dataclasses import replace
import importlib.util
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

from plumb.kernel.ids import IdSequencer
from plumb.kernel.port_publication import _maybe_stream_export_zero_days, export_and_record_zero_days
from plumb.kernel.publication_status import publication_status
from plumb.kernel.records import Task, WorkOrder
from plumb.kernel.store import KernelStore, Stored
from plumb.persistence.repository import Repository


class PublicationDiagnosticsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = KernelStore(Repository(Path(self.directory.name) / 'plumb.db'))
        self.ids = IdSequencer()
        self.store.create_task(Task('task-1', 'product-a', 'research', 'authorized', 'simulation'))
        for index, expert in enumerate(('chain_analyst', 'poc_author', 'report_writer'), 1):
            order = WorkOrder(f'wo-{index}', 'task-1', 'research', ('complete',), expert,
                              status='completed')
            self.store.create_work_order(order)
            self.store.append_delivery(f'del-{index}', {
                'delivery_id': f'del-{index}', 'work_order_id': order.work_order_id,
                'attempt': 0, 'disposition': 'accepted', 'artifacts': [],
            })
        self.work = self.store.load_work_order('wo-3').record

    def tearDown(self):
        self.store._repo.close()
        self.directory.cleanup()

    def publish(self):
        _maybe_stream_export_zero_days(self.store, object(), self.ids, self.work)

    def test_failure_is_visible_once_then_success_and_new_sources_replace_its_projection(self):
        target = 'plumb.kernel.zero_day_exporter.export_zero_day_outputs'
        with patch(target, side_effect=OSError('output directory unavailable')):
            self.publish()
            self.publish()
        self.assertEqual(len(self.store.list_events('task-1', kinds=('zero_day_export_failed',))), 1)
        self.assertEqual(publication_status(self.store, 'task-1')['status'], 'failed')
        result = {'exported_count': 1, 'finding_count': 1, 'findings': [
            {'directory_path': '/published/finding-a', 'poc_sha256': 'existing-opaque-id'}]}
        with patch(target, return_value=result):
            self.publish()
            self.publish()
        self.assertEqual(publication_status(self.store, 'task-1')['status'], 'published')
        self.assertEqual(len(self.store.list_events('task-1', kinds=('zero_day_exported',))), 1)
        def changed_during_export(**_kwargs):
            self.store.create_work_order(WorkOrder('wo-4', 'task-1', 'new report', ('complete',),
                                                   'report_writer', status='completed'))
            self.store.append_delivery('del-4', {
                'delivery_id': 'del-4', 'work_order_id': 'wo-4', 'attempt': 0,
                'disposition': 'accepted', 'artifacts': [],
            })
            return result

        with patch(target, side_effect=changed_during_export):
            self.publish()
        self.assertEqual(publication_status(self.store, 'task-1')['status'], 'outdated')
        event = self.store.list_events('task-1', kinds=('zero_day_exported',))[-1]
        self.assertEqual(event['publication_status'], 'outdated')
        self.assertEqual(event['diagnostics'][0]['code'], 'publication_sources_changed')
        with patch(target, return_value=result):
            self.publish()
        self.assertEqual(publication_status(self.store, 'task-1')['status'], 'published')

    def test_zero_result_keeps_the_exact_reason_without_recording_empty_upstream_ticks(self):
        from plumb.cli.delivery_display import publication_text

        result = {'exported_count': 0, 'finding_count': 0, 'findings': [],
                  'unpublished_rows': [{'poc_id': 'poc-a', 'chain_id': 'chain-a',
                                        'reason': 'PoC has no unique accepted final report mapping'},
                                       {'poc_id': 'poc-b', 'chain_id': 'chain-b',
                                        'code': 'awaiting_review', 'reason': 'Blind replay is still required'}]}
        target = 'plumb.kernel.zero_day_exporter.export_zero_day_outputs'
        with patch(target, return_value=result):
            self.publish()
            self.publish()
        status = publication_status(self.store, 'task-1')
        self.assertEqual(status['status'], 'blocked')
        self.assertEqual(status['diagnostics'], result['unpublished_rows'])
        text = publication_text(status)
        for row in result['unpublished_rows']:
            for value in row.values():
                self.assertIn(value, text)
        self.assertEqual(len(self.store.list_events('task-1', kinds=('zero_day_export_blocked',))), 1)
        self.store.create_task(Task('task-2', 'product-b', 'research', 'authorized', 'simulation'))
        self.work = WorkOrder('wo-early', 'task-2', 'research', ('complete',), 'report_writer')
        with patch(target, return_value={'exported_count': 0, 'finding_count': 0, 'findings': []}):
            self.publish()
        self.assertEqual(self.store.list_events('task-2', kinds=('zero_day_export_blocked',)), [])

        def changed_empty_export(**_kwargs):
            self.store.append_event('late-input', {'kind': 'source_bound', 'task_id': 'task-2'})
            return {'exported_count': 0, 'finding_count': 0, 'findings': []}

        with patch(target, side_effect=changed_empty_export):
            self.publish()
        event = self.store.list_events('task-2', kinds=('zero_day_export_blocked',))[-1]
        self.assertEqual(event['publication_status'], 'outdated')
        self.assertEqual(event['diagnostics'][0]['code'], 'publication_sources_changed')

    @unittest.skipIf(importlib.util.find_spec('fastapi') is None, 'fastapi is not installed')
    def test_api_and_native_cli_retry_publication_without_resuming_or_crossing_product_boundary(self):
        from fastapi.testclient import TestClient
        from plumb.api.app import create_app
        from plumb.cli.main import main
        from plumb.service.facade import build_service

        stored = self.store.load_task('task-1')
        self.store.save_task(Stored(replace(stored.record, status='paused', goal_criteria=('Original Goal',)),
                                   stored.revision))
        self.store.create_task(Task('task-2', 'other-product', 'other', 'authorized', 'simulation'))
        task_before = self.store.load_task('task-1')
        work_before = self.store.list_work_orders('task-1')
        root = Path(self.directory.name)
        service = build_service(db_path=root / 'plumb.db', evidence_root=root / 'evidence',
            executor=object(), product_id='product-a', with_metering=False, mount=object())
        self.addCleanup(service._store._repo.close)
        target = 'plumb.kernel.zero_day_exporter.export_zero_day_outputs'
        with TestClient(create_app(service)) as client:
            with patch(target, side_effect=OSError('disk full')) as export:
                self.assertEqual(client.post('/tasks/task-2/publication/retry').status_code, 404)
                self.assertEqual(client.post('/tasks/task-1/publication/retry', headers={
                    'Origin': 'http://localhost:5173'}).status_code, 403)
                export.assert_not_called()
                response = client.post('/tasks/task-1/publication/retry').json()['data']
            self.assertEqual(response['publication']['status'], 'failed')
            self.assertEqual(response['publication']['diagnostics'][0]['reason'], 'disk full')
        result = {'exported_count': 1, 'finding_count': 1, 'findings': [
            {'directory_path': '/published/finding-a', 'poc_sha256': 'existing-opaque-id'}]}
        output = io.StringIO()
        with patch(target, return_value=result):
            code = main(['retry-publication', 'task-1'], service_factory=lambda _: service,
                        out=output, input_stream=io.StringIO())
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())['data']['publication']['status'], 'published')
        self.assertEqual(self.store.load_task('task-1'), task_before)
        self.assertEqual(self.store.list_work_orders('task-1'), work_before)
        self.assertEqual(self.store.list_decisions('task-1'), [])
        self.assertEqual(self.store._repo.list_collection('sessions'), [])
        self.assertEqual(self.store._repo.list_collection('dispatch_requests'), [])

    def test_explicit_empty_retry_records_the_check_and_preserves_source_change_priority(self):
        self.store.create_task(Task('task-2', 'product-a', 'original', 'authorized', 'simulation',
                                    status='cancelled'))
        target = 'plumb.kernel.zero_day_exporter.export_zero_day_outputs'
        empty = {'exported_count': 0, 'finding_count': 0, 'findings': []}
        with patch(target, return_value=empty):
            for _ in range(2):
                export_and_record_zero_days(self.store, object(), self.ids, 'task-2', record_empty=True)
        status = publication_status(self.store, 'task-2')
        self.assertEqual(status['status'], 'empty')
        self.assertIn('作者来源尚未齐备', status['reason'])
        self.assertEqual(len(self.store.list_events('task-2', kinds=('zero_day_export_blocked',))), 1)

        def changed_during_export(**_kwargs):
            self.store.append_event('new-source', {'kind': 'source_bound', 'task_id': 'task-2'})
            return empty

        with patch(target, side_effect=changed_during_export):
            export_and_record_zero_days(self.store, object(), self.ids, 'task-2', record_empty=True)
        event = self.store.list_events('task-2', kinds=('zero_day_export_blocked',))[-1]
        self.assertEqual(event['publication_status'], 'outdated')
        self.assertEqual(event['diagnostics'][0]['code'], 'publication_sources_changed')
        self.assertEqual(self.store.load_task('task-2').record.status, 'cancelled')


class PublicationRetryCommandTest(unittest.TestCase):
    def test_chat_retry_runs_off_input_thread_and_returns_errors_to_its_original_conversation(self):
        from plumb.cli.terminal_chat import ChatController
        from plumb.cli.terminal_render import Transcript

        entered, release = Event(), Event()

        def retry(task_id):
            entered.set()
            if not release.wait(5):
                raise RuntimeError('Test did not release publication')
            raise OSError('output unavailable for ' + task_id)

        service = SimpleNamespace(retry_publication=retry)
        controller = ChatController(SimpleNamespace(_service=lambda: service))
        controller.conversation = {'task_id': 'task-1'}
        original = controller.transcript
        controller.submit('/retry-publication')
        try:
            self.assertTrue(entered.wait(1))
            with self.assertRaisesRegex(ValueError, '正在检查'):
                controller.submit('/retry-publication')
            controller.conversation = {'task_id': 'task-2'}
            controller.transcript = Transcript()
            self.assertTrue(controller._io_lock.acquire(timeout=1))
            controller._io_lock.release()
        finally:
            release.set()
            controller.publication_worker.join(5)
        self.assertFalse(controller.publication_worker.is_alive())
        self.assertEqual(controller.transcript.visible(), [])
        self.assertTrue(any('output unavailable for task-1' in row.text for row in original.visible()))
