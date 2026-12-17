"""Integration test for static-audit rework context assembly."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from plumb.kernel.product_material_index import (
    product_material_index_provenance_problem,
    publish_product_material_index_document,
)
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.session_context import prepare_context
from plumb.kernel.session_prompt import expert_prompt, retry_feedback
from plumb.kernel.statuses import COMPLETED, RUNNING, WAITING
from plumb.kernel.store import KernelStore
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository


PRODUCT = 'fixture-generic-product'
TASK = 'task-rework'
PREP_WORK = 'wo-materials'
PREP_SESSION = 'sess-materials'
PREP_DELIVERY = 'del-1'


def baseline_entry(key, artifact_ref, relative_path, kind):
    source = {
        'task_id': TASK,
        'work_order_id': PREP_WORK,
        'session_id': PREP_SESSION,
        'delivery_id': PREP_DELIVERY,
        'artifact_ref': artifact_ref,
    }
    output = Path('/host') / PRODUCT / TASK / PREP_SESSION / ('out-' + PREP_SESSION) / relative_path
    return {
        'key': key,
        'name': key,
        'type': kind,
        'status': 'available',
        'absolute_path': str(output),
        'source': source,
        'note': '',
        'evidence_refs': [artifact_ref],
    }


class StaticReworkAcceptanceIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = KernelStore(Repository(self.root / 'store.db'))
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.store.create_task(Task(
            TASK, PRODUCT, 'generic static audit', 'authorized', 'simulation_only',
            status=RUNNING))
        self._publish_accepted_materials()

    def tearDown(self):
        self.temp.cleanup()

    def _publish_accepted_materials(self):
        accepted = []
        for artifact_ref, relative_path, content, kind in (
            ('ar-interface-inventory', 'interfaces.csv', 'endpoint,scheme\n1,https\n', 'text/csv'),
            ('ar-attack-surface', 'attack_surface.md', '# generic surface\n', 'text/markdown'),
            ('ar-material-index', 'materials_index.json', '{}', 'application/json'),
        ):
            self.evidence.put(TASK, artifact_ref, content.encode(), kind=kind) \
                if False else self.evidence.put(
                    TASK, artifact_ref, content.encode(), kind='accepted_artifact')
            accepted.append({'relative_path': relative_path, 'artifact_ref': artifact_ref,
                             'evidence_refs': [artifact_ref], 'bytes': len(content),
                             'sha256': _sha256(content)})
        self.store.create_work_order(WorkOrder(
            PREP_WORK, TASK, 'publish accepted static materials', ('materials valid',),
            'api_extractor', status=COMPLETED, attempts=1, operation='research'))
        self.store.create_session(Session(
            PREP_SESSION, PREP_WORK, TASK, 'expert', status=COMPLETED,
            logical_delivery_id=PREP_SESSION))
        self.store.append_delivery(PREP_DELIVERY, {
            'delivery_id': PREP_DELIVERY, 'work_order_id': PREP_WORK,
            'session_id': PREP_SESSION, 'attempt': 1, 'disposition': 'accepted',
            'reason': 'accepted baseline materials', 'output': {
                'findings': ['generic interface and surface materials accepted'],
                'goal_coverage': [{'criterion_id': 'materials valid', 'verdict': 'met',
                                   'evidence_ref': ['ar-material-index'],
                                   'reason': 'baseline is present'}],
            }, 'artifacts': accepted,
        })

        entries = [
            baseline_entry('interface_inventory', 'ar-interface-inventory',
                           'interfaces.csv', 'interface_inventory'),
            baseline_entry('attack_surface', 'ar-attack-surface',
                           'attack_surface.md', 'attack_surface'),
            baseline_entry('materials_index', 'ar-material-index',
                           'materials_index.json', 'source_tree'),
        ]
        document = {'version': 1, 'product_id': PRODUCT, 'entries': entries}
        self.assertEqual('', product_material_index_provenance_problem(
            document, self.store, PRODUCT))
        receipt = publish_product_material_index_document(
            document, sessions_root=self.store.sessions_root, product_id=PRODUCT,
            task_id=TASK, work_order_id=PREP_WORK, session_id=PREP_SESSION,
            delivery_id=PREP_DELIVERY, source='test_fixture')
        self.assertTrue(Path(receipt['index_path']).is_file())

    def _rejected_delivery(self, delivery_id, work_id, session_id):
        reason = '\n'.join(
            f'static_audit_schema.identity: row {index} must cite a host-assigned ID'
            for index in range(900))
        checks = [{
            'gate_id': 'static-audit', 'item_id': 'static_audit_schema.identity',
            'verdict': 'unmet',
            'reason': f'row {index} must cite a host-assigned ID', 'check_kind': 'schema',
        } for index in range(900)]
        coverage = [{
            'criterion_id': f'generic-criterion-{index}', 'verdict': 'unmet',
            'evidence_ref': f'generic-evidence-{index}',
            'reason': f'coverage row {index};' + 'x' * 700,
        } for index in range(900)]
        raw_report = '# complete generic prior audit\n' + ('detailed evidence row\n' * 4_000)
        artifact_ref = 'ar-rejected-prior-report'
        self.evidence.put(TASK, artifact_ref, raw_report.encode(),
                          kind='prior_rejected_audit_report')
        artifact = {
            'relative_path': 'analysis_report.md', 'artifact_ref': artifact_ref,
            'media_type': 'text/markdown', 'bytes': len(raw_report),
            'sha256': _sha256(raw_report),
        }
        return {
            'delivery_id': delivery_id, 'work_order_id': work_id,
            'session_id': session_id, 'attempt': 1,
            'disposition': 'review_required',
            'reason': reason, 'output': {
                'goal_coverage': coverage,
                'open_items': [f'bind generic open item {index};' + 'o' * 600
                               for index in range(600)],
            }, 'artifacts': [artifact], 'checks': checks,
        }

    def _create_author_work(self, expert_id, work_id, session_id, *, attempts=2):
        self.store.create_work_order(WorkOrder(
            work_id, TASK, 'generic static audit work', ('generic criterion',), expert_id,
            status=WAITING if attempts == 1 else RUNNING, attempts=attempts,
            operation='research'))
        self.store.create_session(Session(
            session_id, work_id, TASK, 'expert', status=RUNNING,
            logical_delivery_id=session_id))

    def test_static_experts_receive_a_bounded_rework_and_complete_material_inputs(self):
        agents_root = Path(__file__).resolve().parents[1] / (
            'src/plumb/modules/knowledge/content/experts')
        for expert in ('vuln_code_exec', 'vuln_route_bypass'):
            with self.subTest(expert=expert):
                suffix = 'code' if expert == 'vuln_code_exec' else 'route'
                work_id = f'wo-audit-{suffix}'
                session_id = f'sess-audit-{suffix}'
                delivery_id = f'del-{2 if suffix == "code" else 3}'
                self._create_author_work(expert, work_id, session_id)
                rejected = self._rejected_delivery(delivery_id, work_id, session_id)
                self.store.append_delivery(delivery_id, rejected)
                work = self.store.load_work_order(work_id).record

                root = self.root / expert
                root.mkdir()
                context = prepare_context(
                    work,
                    self.store, self.evidence, root)
                feedback = retry_feedback(self.store, work)
                taskpack = json.dumps({
                    'work_order_id': work_id, 'task_id': TASK,
                    'goal': 'generic static audit work',
                    'delivery_contract_version': 3,
                }, ensure_ascii=False)
                prompt = expert_prompt(taskpack, work, self.store, context=context)

                archive = json.loads((root / 'context/rework/previous_delivery.json')
                                     .read_text(encoding='utf-8'))
                summary = json.loads((root / 'context/rework/summary.json')
                                     .read_text(encoding='utf-8'))

                self.assertEqual(archive, rejected)
                self.assertEqual(len(archive['checks']), 900)
                self.assertIn('row 499 must cite a host-assigned ID', archive['reason'])
                self.assertEqual(len(archive['output']['goal_coverage']), 900)
                self.assertEqual(
                    hashlib.sha256(
                        self.evidence.read_bytes(
                            TASK, archive['artifacts'][0]['artifact_ref'])
                    ).hexdigest(), archive['artifacts'][0]['sha256'])
                self.assertLess(len(json.dumps(summary, ensure_ascii=False)), 32_000)
                self.assertLessEqual(len(prompt), 120_000)
                self.assertLessEqual(len(feedback), 120_000)
                self.assertIn('previous_delivery_id', feedback)
                self.assertIn('Host rework archive', prompt)
                self.assertIn('Read context/rework/summary.json first', prompt)
                self.assertIn('context/product_material_index/index.json', prompt)
                self.assertNotIn('row 899 must cite a host-assigned ID', feedback)
                self.assertNotIn('detailed evidence row\n' * 40, prompt)

                agents = (agents_root / expert / 'AGENTS.md').read_text(encoding='utf-8')
                self.assertIn('## 返工与受限补交纪律', agents)
                self.assertIn('Delivery JSON', agents)
                self.assertIn('`{}`', agents)
                self.assertIn('achieved', agents)

        self.assertTrue(True)


def _sha256(content):
    return hashlib.sha256(content.encode()).hexdigest()


if __name__ == '__main__':
    unittest.main()
