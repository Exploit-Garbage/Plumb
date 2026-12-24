"""The ordinary static-audit review stays bounded by its frozen expert catalog."""

import csv
import io
import json
import re
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from plumb.kernel import statuses
from plumb.kernel.audit_context import prepare_audit_context
from plumb.kernel.delivery_identity import normalize_delivery_output, session_contract
from plumb.kernel.exit_review import _review_order, commit_exit_gate, settle_exit_reviews
from plumb.kernel.gates import GateOutcome, REVIEW_REQUIRED
from plumb.kernel.ids import IdSequencer
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.store import KernelStore, Stored
from plumb.kernel.session_prompt import _exit_directive
from plumb.kernel.session_requests import _request_timeout
from plumb.kernel.static_audit_shared import (
    MATRIX_COLUMNS, STATIC_AUDIT_SCHEMA,
    STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION, STATIC_AUDIT_LIGHT_REQUEST_TIMEOUT_S,
    STATIC_AUDIT_REVIEW_MODE, STATIC_AUDIT_CORE_PROFILE, is_catalog_static_review,
    uses_catalog_static_review,
)
from plumb.kernel.static_audit_validation import bind_static_audit_contract, static_audit_gate_checks
from plumb.kernel.store import KernelStore
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from static_audit_test_support import binding_fixture, bind_published_fixture, checker_source


class _Ids(IdSequencer):
    pass


class StaticCatalogLightReviewTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task = Task('task-light', 'fixture-product', 'audit', 'authorized', 'simulation')
        self.work = WorkOrder('wo-static', self.task.task_id, 'static audit',
                              ('close the declared catalog',), 'vuln_code_exec',
                              operation='research')
        self.work = bind_static_audit_contract(
            self.work, coverage_policy={'version': 1, 'unit': 'semantic_unit',
                                        'required_sub_item_ids': ['ce01', 'ce02']},
            checker_source=checker_source(self.work.expert_id))

    def tearDown(self):
        self.temp.cleanup()

    def test_new_static_contract_is_frozen_to_the_light_catalog_review(self):
        static = self.work.artifact_contract['static_audit']
        self.assertEqual(static['acceptance_profile'], STATIC_AUDIT_CORE_PROFILE)
        self.assertEqual(static['review_mode'], STATIC_AUDIT_REVIEW_MODE)
        self.assertTrue(uses_catalog_static_review(self.work))

    def test_material_binding_is_preserved_without_cross_class_integrity(self):
        baseline = self.root / 'interfaces.csv'
        baseline.write_text('interface_id\nIF-1\n', encoding='utf-8')
        store, evidence, _ = binding_fixture(self.root, self.task, baseline)
        bound = bind_published_fixture(self.work, store, evidence,
                                       coverage_policy={'version': 1, 'unit': 'semantic_unit',
                                                        'required_sub_item_ids': ['ce01', 'ce02']})
        static = bound.artifact_contract['static_audit']
        self.assertTrue(static['materials_index_ref'])
        self.assertEqual(static['assigned_baseline_identities'][0]['identifier'], 'IF-1')
        self.assertNotIn('cross_class_integrity', static)

    def test_review_order_binds_only_collected_files_and_specialist_reviewer(self):
        artifacts = [{'artifact_ref': 'sess-1-artifact-1'},
                     {'artifact_ref': 'sess-1-artifact-2'}]
        review = _review_order(_Ids(), self.work, 'sess-1', 'del-1', {'goal_coverage': []}, artifacts,
                               store=None)
        self.assertEqual(review.expert_id, 'review_falsifier')
        self.assertEqual(review.production_kind, STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION)
        self.assertEqual(review.inputs, ('sess-1-artifact-1', 'sess-1-artifact-2'))
        self.assertEqual(review.exit_review_for, self.work.work_order_id)
        self.assertEqual(review.exit_review_delivery, 'del-1')
        self.assertTrue(is_catalog_static_review(review))
        self.assertNotIn('local_checker_source', review.goal)

    def test_light_prompt_and_request_use_the_bounded_catalog_deadline(self):
        review = WorkOrder(
            'wo-review', self.task.task_id, 'light review', ('close the declared catalog',),
            'conductor', operation='read', exit_review_for='wo-static',
            exit_review_attempt=1, exit_review_delivery='del-1',
            exit_review_artifact_refs=('sess-1-artifact-1',),
            production_kind=STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION,
            inputs=('sess-1-artifact-1',))
        directive = _exit_directive(review)
        self.assertIn('Lightweight static-audit catalog acceptance', directive)
        self.assertIn('Do not re-audit product source', directive)
        self.assertIn('acceptance-level sanity check', directive)
        self.assertIn('Minor count drift or long-tail detail belongs in open_items', directive)
        self.assertNotIn('Original exit audit', directive)

        store, baseline = self._review_store(review)
        self.assertEqual(_request_timeout(store, 'sess-review'),
                         STATIC_AUDIT_LIGHT_REQUEST_TIMEOUT_S)

    def test_audit_context_conveys_host_check_result_without_large_checker_source(self):
        store, baseline = self._review_store(self._review_order_fixture(self.root))
        with tempfile.TemporaryDirectory() as directory:
            context = prepare_audit_context(
                self._review_order_fixture(Path(directory)), store, Path(directory),
                evidence=EvidenceStore(Path(directory) / 'evidence'))
            self.assertEqual(context['source_review_mode'], STATIC_AUDIT_REVIEW_MODE)
            self.assertEqual(context['source_machine_check_result']['machine_complete'], True)
            self.assertIn('coverage_policy', context['source_static_contract'])
            self.assertNotIn('source_artifact_contract', context)
            self.assertNotIn('local_checker_source', json.dumps(context))
            self.assertEqual(context['source_dependency_inputs'], [])

    def _review_store(self, review):
        store = KernelStore(Repository(self.root / 'review-store.db'))
        store.create_task(self.task)
        source = WorkOrder('wo-static', self.task.task_id, 'static audit', (), 'vuln_code_exec',
                           operation='research', status='completed',
                           artifact_contract=self.work.artifact_contract)
        store.create_work_order(source)
        store.create_session(Session('sess-source', 'wo-static', self.task.task_id, 'expert',
                                     'finished'))
        store.create_work_order(review)
        store.create_session(Session('sess-review', review.work_order_id, self.task.task_id,
                                     'expert', 'finished'))
        store.append_delivery('del-1', {
            'delivery_id': 'del-1', 'session_id': 'sess-source', 'work_order_id': 'wo-static',
            'attempt': 1, 'disposition': 'review_required', 'reason': 'machine checks passed',
            'delivery_contract_version': 3,
            'acceptance_items': [{'id': 'c1', 'text': 'close the declared catalog'}],
            'raw_output': {'goal_coverage': [{'criterion_id': 'c1', 'verdict': 'met',
                                              'evidence_ref': ['sess-1-artifact-1'],
                                              'reason': 'closed'}]},
            'artifacts': [{'relative_path': 'analysis_report.md', 'artifact_ref': 'sess-1-artifact-1'}],
            'checks': [{'gate_id': 'artifacts', 'item_id': 'analysis_report.md', 'verdict': 'met'}],
        })
        return store, None

    def _review_order_fixture(self, root):
        return WorkOrder('wo-review', self.task.task_id, 'light review',
                         ('close the declared catalog',), 'conductor', operation='read',
                         exit_review_for='wo-static', exit_review_attempt=1,
                         exit_review_delivery='del-1',
                         exit_review_artifact_refs=('sess-1-artifact-1',),
                         production_kind=STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION,
                         inputs=('sess-1-artifact-1',))


if __name__ == '__main__':
    unittest.main()


class _CodeExecLightReviewIntegrationTest(unittest.TestCase):
    """The ordinary code-exec audit can pass machine checks and a bounded review end-to-end."""

    UNITS = (
        'exec-process-boundary',
        'exec-eval-boundary',
        'exec-load-dispatch-boundary',
        'exec-deferred-boundary',
    )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.task = Task('task-code-exec-e2e', 'fixture-product', 'static audit',
                         'authorized', 'simulation')
        self.baseline = self.root / 'interfaces.csv'
        self.baseline.write_text(
            'interface_id,protocol,listen_or_entry_path\nif-1,http,GET /anchor\n',
            encoding='utf-8')
        self.store, self.evidence, _ = binding_fixture(self.root, self.task, self.baseline)
        stored_task = self.store.load_task(self.task.task_id)
        self.store.save_task(Stored(stored_task.record.with_status(statuses.RUNNING), stored_task.revision))
        self.evidence.put(self.task.task_id, 'e1', b'a generic source observation',
                          kind='original_observation')
        self.work = WorkOrder(
            'wo-code-exec', self.task.task_id, 'code-execution static audit',
            ('close the declared code-execution catalog',), 'vuln_code_exec',
            operation='research', attempts=1)
        self.work = bind_published_fixture(
            self.work, self.store, self.evidence,
            coverage_policy={'version': 1, 'unit': 'semantic_unit',
                             'required_sub_item_ids': list(self.UNITS)})
        self.ids = IdSequencer()
        self.ids.seed('evt', 1_000)
        self.ids.seed('wo', 2_000)
        self.ids.seed('del', 3_000)

    def test_valid_code_exec_delivery_reaches_lead_acceptance_without_source_reaudit(self):
        documents = self._documents()
        artifacts = self._artifacts(documents)
        machine_checks = static_audit_gate_checks(
            self.work, artifacts, self.evidence, self.task.task_id)
        self.assertEqual(machine_checks, ())

        cache = self.store
        cache.create_work_order(self.work)
        contract = session_contract(self.work)
        cache.create_session(Session(
            'sess-code-exec', self.work.work_order_id, self.task.task_id, 'expert',
            status='finished', delivery_contract_version=contract['delivery_contract_version'],
            acceptance_items=contract['acceptance_items'],
            logical_delivery_id='sess-code-exec', delivery_round=1))
        output = normalize_delivery_output({
            'work_order_id': self.work.work_order_id,
            'goal_coverage': [
                {'criterion_id': 'c1', 'verdict': 'met',
                 'evidence_ref': [row['artifact_ref'] for row in artifacts],
                 'reason': 'every declared semantic unit is closed with a trace'}
            ],
            'exit_gate_coverage': [],
        }, self.work, cache.load_session('sess-code-exec').record)
        delivery = {
            'delivery_id': 'del-99', 'session_id': 'sess-code-exec',
            'work_order_id': self.work.work_order_id, 'attempt': 1,
            'disposition': 'review_required',
            'reason': 'Mechanical checks passed; independent exit review is pending.',
            'output': output, 'artifacts': list(artifacts),
            'delivery_contract_version': contract['delivery_contract_version'],
            'acceptance_items': list(contract['acceptance_items']),
            'checks': [{'gate_id': 'static-audit', 'item_id': 'machine.complete',
                        'verdict': 'met', 'reason': 'frozen checks passed',
                        'check_kind': 'schema'}],
        }
        cache.append_delivery(delivery['delivery_id'], delivery)

        source = cache.load_work_order(self.work.work_order_id).record
        self.assertTrue(commit_exit_gate(
            cache, self.ids, source, 'sess-code-exec', 'del-99', output,
            artifacts, GateOutcome(REVIEW_REQUIRED, 'host checks passed')))
        source = cache.load_work_order(self.work.work_order_id).record
        self.assertEqual(source.status, statuses.WAITING)
        self.assertEqual(source.waiting_for, 'exit_gate_review')
        review = next(row.record for row in cache.list_work_orders(self.task.task_id)
                      if row.record.exit_review_for == self.work.work_order_id)
        self.assertEqual(review.expert_id, 'review_falsifier')
        self.assertTrue(is_catalog_static_review(review))
        self.assertNotIn('local_checker_source', review.goal)

        review_contract = session_contract(review)
        cache.save_work_order(Stored(replace(review, status=statuses.COMPLETED, attempts=1),
                                     cache.load_work_order(review.work_order_id).revision))
        cache.create_session(Session(
            'sess-light-review', review.work_order_id, self.task.task_id, 'expert',
            status='finished', delivery_contract_version=review_contract['delivery_contract_version'],
            acceptance_items=review_contract['acceptance_items'],
            logical_delivery_id='sess-light-review', delivery_round=1))
        review_output = normalize_delivery_output({
            'work_order_id': review.work_order_id,
            'goal_coverage': [
                {'criterion_id': 'c1', 'verdict': 'met',
                 'evidence_ref': [row['artifact_ref'] for row in artifacts],
                 'reason': 'the host-checked submitted catalog is internally complete'}
            ],
            'exit_gate_coverage': [],
        }, review, cache.load_session('sess-light-review').record)
        cache.append_delivery('del-100', {
            'delivery_id': 'del-100', 'session_id': 'sess-light-review',
            'work_order_id': review.work_order_id, 'attempt': 1,
            'disposition': 'accepted',
            'reason': 'Independent audit found every original criterion met.',
            'output': review_output, 'artifacts': [],
            'delivery_contract_version': review_contract['delivery_contract_version'],
            'acceptance_items': list(review_contract['acceptance_items']),
        })

        settle_exit_reviews(cache, self.ids, self.task.task_id,
                            evidence=EvidenceStore(self.root / 'review-evidence'))

        settled_source = cache.load_work_order(self.work.work_order_id).record
        self.assertEqual(settled_source.status, statuses.COMPLETED)
        event = next(row for row in cache.list_events(self.task.task_id)
                     if row.get('kind') == 'expert_exit_review_settled'
                     and row.get('review_work_order_id') == review.work_order_id)
        self.assertTrue(event['accepted'])
        self.assertEqual(event['source_delivery_id'], 'del-99')
        self.assertEqual(event['review_delivery_id'], 'del-100')

    def _documents(self):
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=MATRIX_COLUMNS, lineterminator='\n')
        writer.writeheader()
        for unit in self.UNITS:
            writer.writerow({
                'coverage_id': f'c-{unit}', 'baseline_key': 'interfaces',
                'baseline_identifier': 'if-1', 'sub_item_id': unit,
                'row_locator': 'analysis_report.md#semantic-sink-coverage',
                'group_id': '', 'analysis_state': 'analyzed',
                'result': 'not_applicable', 'trace_ref': f't-{unit}',
                'class_state': 'other',
                'class_reason': 'no user-controlled execution sink was found',
                'evidence_refs': '["e1"]', 'point_ids': '[]', 'gap_ids': '[]',
                'unresolved_reason': '', 'makeup_owner': '', 'next_step': '',
            })
        traces = [{
            'trace_id': f't-{unit}', 'kind': 'applicability_trace',
            'stop_state': 'not_applicable',
            'hops': [{'location': 'src/generic/Audit.java:12',
                      'action': 'review the semantic sink class'}],
            'entry_refs': [{'key': 'interfaces', 'identifier': 'if-1'}], 'gap_ids': [],
        } for unit in self.UNITS]
        reconciliation = {
            'schema': STATIC_AUDIT_SCHEMA, 'traces': traces, 'groups': [], 'gaps': [],
            'declared_summary': {
                'baseline_identity_count': 1, 'matrix_identity_count': 1,
                'missing_identity_count': 0, 'synthetic_identity_count': 0,
                'analyzed_identity_count': 1, 'closed_identity_count': 1,
                'unresolved_row_count': 0, 'candidate_point_count': 0,
            },
        }
        summary = {
            'schema': STATIC_AUDIT_SCHEMA, 'vulnerability_found': 'no',
            'vulnerability_count': 0, 'confirmed_vulnerability_count': 0,
            'full_analysis_status': 'complete', 'interface_analysis_status': '1/1',
            'interface_denominator': 1, 'interface_closed_count': 1,
            'non_interface_surface_analysis_status': '0/0', 'top_gaps': [],
            'semantic_unit_analysis_status': f'{len(self.UNITS)}/{len(self.UNITS)}',
            'semantic_unit_denominator': len(self.UNITS),
            'semantic_unit_closed_count': len(self.UNITS),
        }
        sections = ['# generic static audit', '',
                    '```json static-audit-summary',
                    json.dumps(summary, ensure_ascii=False), '```', '',
                    '## Semantic sink coverage', '']
        for unit in self.UNITS:
            sections.extend([
                f'### semantic_unit: {unit}', 'sweep_scope: source, configuration, restored materials',
                'sinks_reviewed: 0', 'traced_sinks: 0', 'excluded_sinks: 0',
                'trace_orphans: 0', 'conclusion: not_applicable', '',
            ])
        return {
            'analysis_report.md': '\n'.join(sections),
            'coverage_matrix.csv': buffer.getvalue(),
            'coverage_reconciliation.json': json.dumps(reconciliation, ensure_ascii=False),
        }

    def _artifacts(self, documents):
        rows = []
        for index, (relative_path, text) in enumerate(documents.items(), 1):
            if relative_path == 'analysis_report.md':
                # The spectra-style marker used by the fixture is also valid JSON after extraction.
                match = re.search(r'```json static-audit-summary\s*\n(.*?)\n```',
                                  text, flags=re.DOTALL)
                if not match:
                    raise AssertionError('fixture report lacks static-audit-summary')
                json.loads(match.group(1))
            reference = f'code-exec-artifact-{index}'
            self.evidence.put(self.task.task_id, reference, text.encode('utf-8'),
                              kind='static_audit_artifact')
            rows.append({'relative_path': relative_path, 'artifact_ref': reference,
                         'media_type': 'text/plain', 'evidence_refs': []})
        return tuple(rows)
