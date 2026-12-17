import io
import json
from html import unescape
from dataclasses import replace
import importlib.util
from pathlib import Path
import posixpath
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import unquote
from zipfile import ZipFile

from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.ids import IdSequencer
from plumb.kernel.records import Task, WorkOrder
from plumb.kernel.store import KernelStore, Stored
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.source_reports import ArtifactNotFound
from plumb.service.stage_deliveries import read_stage_package, stage_deliveries, stage_report


class StageDeliveriesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = KernelStore(Repository(root / 'plumb.db'))
        self.evidence = EvidenceStore(root / 'evidence')
        self.store.create_task(Task('task-1', 'product', 'research', 'authorized',
                                    'simulation_only', status='running'))
        task = self.store.load_task('task-1').record
        self.store.save_budget('task-1', BudgetLedger.from_budget(task.budget).as_dict(), 0)

    def delivery(self, identifier, files, *, expert='report_writer', inputs=(), disposition='accepted'):
        work_id, delivery_id = 'wo-' + identifier, 'del-' + identifier
        self.store.create_work_order(WorkOrder(
            work_id, 'task-1', 'write report', ('done',), expert,
            status='completed' if disposition == 'accepted' else 'blocked',
            attempts=1, inputs=inputs))
        artifacts = []
        for index, (path, content) in enumerate(files.items()):
            reference = f'{identifier}-file-{index}'
            self.evidence.put('task-1', reference, content, kind='expert_artifact')
            artifacts.append({'relative_path': path, 'artifact_ref': reference,
                              'bytes': len(content), 'media_type': 'text/plain'})
        self.store.append_delivery(delivery_id, {
            'delivery_id': delivery_id, 'work_order_id': work_id, 'session_id': 'sess-' + identifier,
            'attempt': 1, 'disposition': disposition, 'reason': disposition,
            'artifacts': artifacts, 'output': {},
        })
        return artifacts

    def packet(self, identifier, status, superseded_by=''):
        packet_id = 'pkt-' + identifier
        self.store._repo.save('port_packets', packet_id, {
            'packet_id': packet_id, 'task_id': 'task-1', 'port_type': 'ProductReportBundle',
            'producer_expert_id': 'report_writer',
            'work_order_id': 'wo-' + identifier, 'delivery_id': 'del-' + identifier,
            'status': status, 'superseded_by': superseded_by,
        }, 0)

    def test_running_task_can_download_report_with_exact_cross_session_attachment(self):
        source = self.delivery('3', {'notes/repro.md': b'original notes\n'}, expert='arch_analyst')
        stored = self.store.load_work_order('wo-3')
        self.store.save_work_order(Stored(replace(stored.record, attempts=2, status='blocked'), stored.revision))
        text = b'# Report\n[Reproduction](notes/repro.md)\n'
        self.delivery('10', {'analysis_report.md': text}, inputs=(source[0]['artifact_ref'],))
        self.store.create_work_order(WorkOrder('wo-other', 'task-1', 'continue research', (), 'arch_analyst'))
        sequence = self.store.event_sequence()
        old_package = self.store.sessions_root / 'stage-deliveries' / 'task-1' / 'del-10.zip'
        old_package.parent.mkdir(parents=True)
        old_package.write_bytes(b'previous immutable package')

        view = stage_report(self.store, self.evidence, 'task-1')[0]
        name, data = read_stage_package(self.store, self.evidence, 'task-1', 'del-10')

        self.assertTrue(Path(view['archive_path']).is_file())
        self.assertEqual(name, 'del-10.zip')
        with ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.read('analysis_report.md'), text)
            self.assertEqual(archive.read('notes/repro.md'), b'original notes\n')
            manifest = json.loads(archive.read('_plumb/manifest.json'))
            self.assertEqual(manifest['issues'], [])
            self.assertTrue(manifest['simulation'])
        self.assertEqual(self.store.load_task('task-1').record.status, 'running')
        self.assertEqual(self.store.event_sequence(), sequence)
        self.assertEqual(read_stage_package(self.store, self.evidence, 'task-1', 'del-10')[1], data)
        self.assertEqual(old_package.read_bytes(), b'previous immutable package')

    def test_superseded_reports_and_unaccepted_submissions_are_not_current_packages(self):
        for identifier in ('20', '21', '22'):
            self.delivery(identifier, {'analysis_report.md': identifier.encode()})
        self.delivery('23', {'analysis_report.md': b'old report without a packet'})
        self.delivery('24', {'analysis_report.md': b'24'}, disposition='partial')
        self.packet('20', 'superseded', 'pkt-21')
        self.packet('21', 'superseded', 'pkt-22')
        self.packet('22', 'accepted')

        rows = stage_deliveries(self.store, 'task-1')

        self.assertEqual([row['delivery_id'] for row in rows], ['del-22'])
        for identifier in ('del-20', 'del-21', 'del-23', 'del-24'):
            with self.assertRaises(ArtifactNotFound):
                read_stage_package(self.store, self.evidence, 'task-1', identifier)

    def test_ambiguous_attachment_versions_remain_separate_without_guessing(self):
        first = self.delivery('1', {'notes/repro.md': b'first'}, expert='arch_analyst')
        second = self.delivery('2', {'notes/repro.md': b'second'}, expert='arch_analyst')
        report = b'[Reproduction](notes/repro.md)\n'
        self.delivery('10', {'analysis_report.md': report},
                      inputs=(first[0]['artifact_ref'], second[0]['artifact_ref']))

        _, data = read_stage_package(self.store, self.evidence, 'task-1', 'del-10')

        with ZipFile(io.BytesIO(data)) as archive:
            self.assertNotIn('notes/repro.md', archive.namelist())
            self.assertEqual(archive.read('analysis_report.md'), report)
            self.assertEqual(archive.read('_plumb/sources/del-1/notes/repro.md'), b'first')
            self.assertEqual(archive.read('_plumb/sources/del-2/notes/repro.md'), b'second')
            manifest = json.loads(archive.read('_plumb/manifest.json'))
            self.assertTrue(any('未在包内解析' in issue for issue in manifest['issues']))
            navigation = archive.read(manifest['navigation_entry']).decode()
            links = re.findall(r'href="([^"]+)"', navigation)
            self.assertEqual(len(links), len(manifest['files']) + 1)
            for link in links:
                target = posixpath.normpath(posixpath.join('_plumb', unquote(unescape(link))))
                self.assertIn(target, archive.namelist())
            self.assertIn('del-1', navigation)
            self.assertIn('del-2', navigation)
            self.assertIn('未在包内解析', navigation)

    def test_limited_report_requires_its_exact_settled_permission_and_current_basis(self):
        from plumb.kernel.limited_report import _create_request, finish_request, source_basis

        ids = IdSequencer()
        request = _create_request(self.store, ids, self.evidence, 'task-1', 'Blocked prerequisites',
                                  source_basis(self.store, 'task-1'))
        stored = self.store.load_work_order(request['work_order_id'])
        self.store.save_work_order(Stored(replace(stored.record, status='completed', attempts=1), stored.revision))
        self.evidence.put('task-1', 'limited-original', b'# Limited report\n', kind='expert_artifact')
        self.store.append_delivery('del-1', {
            'delivery_id': 'del-1', 'work_order_id': request['work_order_id'], 'session_id': 'sess-1',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'Independent review accepted', 'output': {},
            'artifacts': [{'relative_path': 'analysis_report.md', 'artifact_ref': 'limited-original',
                           'bytes': 17, 'media_type': 'text/plain'}],
        })
        self.assertEqual(stage_deliveries(self.store, 'task-1'), [])
        finish_request(self.store, ids, request, 'accepted', delivery_id='del-1')

        row = stage_report(self.store, self.evidence, 'task-1')[0]

        self.assertEqual(row['publication_scope'], 'limited_report')
        self.assertEqual(row['permission_id'], request['request_id'])
        with ZipFile(row['archive_path']) as archive:
            self.assertEqual(archive.read('analysis_report.md'), b'# Limited report\n')
            self.assertIn('有限用途报告', archive.read('_plumb/index.html').decode())
        task = self.store.load_task('task-1')
        self.store.save_task(Stored(replace(task.record, goal='New research requirement'), task.revision))
        self.assertEqual(stage_deliveries(self.store, 'task-1'), [])
        with self.assertRaises(ArtifactNotFound):
            read_stage_package(self.store, self.evidence, 'task-1', 'del-1')
        self.assertTrue(Path(row['archive_path']).exists())

    @unittest.skipIf(importlib.util.find_spec('fastapi') is None, 'fastapi is not installed')
    def test_public_report_status_and_download_share_the_running_task_artifacts(self):
        from fastapi.testclient import TestClient
        from plumb.api.app import create_app
        from plumb.cli.research_summary import summary_lines
        from plumb.cli.terminal_render import report_text
        from plumb.service.facade import build_service

        self.delivery('10', {'analysis_report.md': b'# Accepted stage report\n'})
        stored = self.store.load_task('task-1')
        self.store.save_task(Stored(replace(stored.record, goal_criteria=('original goal',)), stored.revision))
        self.store.create_work_order(WorkOrder('wo-active', 'task-1', 'ongoing research', (), 'arch_analyst',
                                                status='running', attempts=1))
        root = Path(self.temp.name)
        service = build_service(db_path=root / 'plumb.db', evidence_root=root / 'evidence',
                                executor=object(), product_id='product', with_metering=False,
                                mount=lambda _: {'experts': []})
        with TestClient(create_app(service)) as client:
            report = client.get('/tasks/task-1/report').json()['data']
            status = client.get('/tasks/task-1').json()['data']
            download = client.get('/tasks/task-1/stage-deliveries/del-10')
            self.assertEqual(client.get('/tasks/task-1/stage-deliveries/del-unknown').status_code, 404)
        self.assertEqual(download.status_code, 200)
        self.assertEqual(report['status'], 'running')
        self.assertFalse(report['goal']['verified'])
        self.assertIn(report['stage_deliveries'][0]['archive_path'], report_text(report))
        controller = SimpleNamespace(state=status, agents=[], authorization_action=None)
        self.assertTrue(any('已有阶段成果' in line for line in summary_lines(controller)))
        with ZipFile(io.BytesIO(download.content)) as archive:
            self.assertEqual(archive.read('analysis_report.md'), b'# Accepted stage report\n')

    def test_export_io_failure_keeps_the_accepted_files_visible(self):
        self.delivery('10', {'analysis_report.md': b'# Existing report\n'})
        with patch('plumb.service.stage_deliveries.tempfile.mkstemp', side_effect=OSError('disk full')):
            report = stage_report(self.store, self.evidence, 'task-1')[0]
        self.assertEqual(report['package_error'], 'disk full')
        self.assertEqual(report['artifacts'][0]['artifact_ref'], '10-file-0')
        self.assertEqual(self.store.load_task('task-1').record.status, 'running')


if __name__ == '__main__':
    unittest.main()
