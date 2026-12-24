"""Regression tests for the static vuln cross-artifact machine gate."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import tempfile
import unittest

from plumb.kernel.records import Session, Task, WorkOrder, replace
from plumb.kernel.ids import IdSequencer
from plumb.kernel.work_replacement import replacement_profile_entry
from plumb.kernel.static_audit_contract import _method_family_anchor
from plumb.kernel.static_audit_contract import bind_cross_class_integrity_snapshot
from plumb.kernel.expert_policy import bind_exit_gate, expert_policy
from plumb.kernel.static_audit_validation import (
    MATRIX_COLUMNS, STATIC_AUDIT_SCHEMA, bind_static_audit_contract,
    static_audit_gate_checks,
)
from plumb.kernel.static_audit_points import _has_core_point
from plumb.kernel.static_audit_reconciliation import _group_bindings
from plumb.kernel.static_audit_shared import STATIC_AUDIT_CORE_PROFILE
from plumb.kernel.static_audit_shared import POINT_SECTIONS
from plumb.kernel.static_audit_inputs import _read_baseline
from static_audit_test_support import (
    binding_fixture, bind_published_fixture, checker_source, freeze_gate_materials,
    json_pointer_binding_fixture,
)
from plumb.kernel.product_material_index import ProductMaterialIndexMissing



class MemoryEvidence:
    def __init__(self):
        self.documents = {}

    def put(self, task_id, evidence_id, data, kind='test'):
        self.documents[(task_id, evidence_id)] = data

    def read_bytes(self, task_id, evidence_id):
        return self.documents[(task_id, evidence_id)]

    def exists(self, task_id, evidence_id):
        return (task_id, evidence_id) in self.documents


class StaticAuditMaterialsBindingTest(unittest.TestCase):
    """The host binds the Lead's material index; the Lead never invents local paths."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.product_id = 'generic-web-product'
        self.task = Task('task-generic-static', self.product_id, 'audit', 'authorized', 'simulation')
        self.baseline_path = self.root / 'interfaces.csv'
        self.baseline_path.write_text('interface_id\nif-1\n', encoding='utf-8')
        self.store, self.evidence, self.index_path = binding_fixture(self.root, self.task, self.baseline_path)

    def bind(self, work):
        return bind_published_fixture(work, self.store, self.evidence)

    def tearDown(self):
        self.temp.cleanup()

    def work(self, **overrides):
        values = {
            'work_order_id': 'wo-generic', 'task_id': self.task.task_id,
            'goal': 'audit generic interfaces', 'acceptance': ('close baseline',),
            'expert_id': 'vuln_authz_horizontal', 'operation': 'research',
            'targets': (),
        }
        values.update(overrides)
        return WorkOrder(**values)

    def test_kernel_binds_the_published_product_index_without_a_target(self):
        bound = self.bind(self.work())
        contract = bound.artifact_contract['static_audit']
        self.assertEqual(Path(contract['materials_index_path']).resolve(), self.index_path.resolve())
        self.assertTrue(contract['materials_index_ref'])
        self.assertEqual(contract['materials_binding'], 'accepted-archive/v1')
        self.assertNotIn('materials_index_sha256', contract)
        self.assertNotIn('akana', contract['materials_index_path'])

    def test_non_index_targets_still_bind_the_published_product_index(self):
        work = self.work(targets=(str(self.baseline_path),))
        bound = self.bind(work)
        self.assertEqual(Path(bound.artifact_contract['static_audit']['materials_index_path']).resolve(),
                         self.index_path.resolve())

    def test_kernel_preserves_an_explicit_assigned_baseline_subset(self):
        work = self.work(expert_id='vuln_authz_horizontal', artifact_contract={'static_audit': {
            'assigned_baseline_identities': [{'key': 'interfaces', 'identifier': 'if-1'}],
        }})
        bound = self.bind(work)
        self.assertEqual(bound.artifact_contract['static_audit']['assigned_baseline_identities'], [
            {'key': 'interfaces', 'identifier': 'if-1'},
        ])

    def test_semantic_anchor_can_share_provenance_across_equal_interface_archives(self):
        self.evidence.put(self.task.task_id, 'semantic-routes', b'interface_id\nif-1\nif-2\n', kind='accepted_artifact')
        self.evidence.put(self.task.task_id, 'semantic-network', b'interface_id\nif-1\nif-2\n', kind='accepted_artifact')
        rows = [
            {'key': 'interfaces', 'type': 'interface_inventory',
             'source_task_id': self.task.task_id, 'artifact_ref': 'semantic-routes',
             'required_identity_column': 'interface_id'},
            {'key': 'network-interfaces', 'type': 'interface_inventory',
             'source_task_id': self.task.task_id, 'artifact_ref': 'semantic-network',
             'required_identity_column': 'interface_id'},
        ]
        anchor = _method_family_anchor(self.task.task_id, rows, self.evidence, ())
        self.assertEqual(anchor, [{'key': 'interfaces', 'identifier': 'if-1'}])

    def test_semantic_anchor_still_blocks_divergent_interface_archives(self):
        self.evidence.put(self.task.task_id, 'semantic-routes', b'interface_id\nif-1\nif-2\n', kind='accepted_artifact')
        self.evidence.put(self.task.task_id, 'partial-interfaces', b'interface_id\nif-1\n', kind='accepted_artifact')
        rows = [
            {'key': 'interfaces', 'type': 'interface_inventory',
             'source_task_id': self.task.task_id, 'artifact_ref': 'semantic-routes',
             'required_identity_column': 'interface_id'},
            {'key': 'partial-interfaces', 'type': 'interface_inventory',
             'source_task_id': self.task.task_id, 'artifact_ref': 'partial-interfaces',
             'required_identity_column': 'interface_id'},
        ]
        with self.assertRaisesRegex(ValueError, 'divergent identity sets'):
            _method_family_anchor(self.task.task_id, rows, self.evidence, ())

    def test_method_family_binding_selects_one_accepted_provenance_anchor(self):
        policy = {'version': 1, 'unit': 'method_family',
                  'required_sub_item_ids': ['mf01', 'mf02']}
        bound = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence,
            coverage_policy=policy)
        static_audit = bound.artifact_contract['static_audit']
        self.assertEqual(static_audit['coverage_policy'], policy)
        self.assertEqual(static_audit['assigned_baseline_identities'], [
            {'key': 'interfaces', 'identifier': 'if-1'}])
        self.assertEqual(static_audit['provenance_anchor_role'], 'provenance_only')

    def test_replacement_profile_entry_uses_current_profile_for_coverage_migration(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        source = replace(inherited, work_order_id='wo-profile-source', status='blocked',
                         profile_source_session_id='')
        self.store.create_work_order(source)
        successor = replace(inherited, work_order_id='wo-profile-replacement',
                            replacement_of='wo-profile-source', status='pending',
                            profile_source_session_id='sess-historical')
        current_entry = {
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        }
        self.assertIs(replacement_profile_entry(
            self.store, successor, current_entry), current_entry)

    def test_started_replacement_does_not_rebase_static_coverage(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        policy = expert_policy({
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        })
        replacement = replace(inherited, work_order_id='wo-started', status='running',
                              replacement_of='wo-original')
        self.assertEqual(bind_exit_gate(
            replacement, policy, store=self.store, evidence=self.evidence), replacement)

    def test_replacement_rebases_only_a_changed_static_coverage_policy(self):
        retry = self.work(expert_id='vuln_route_bypass')
        inherited = bind_published_fixture(retry, self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-replacement',
                              replacement_of='wo-original')
        policy = expert_policy({
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        })
        rebound = bind_exit_gate(replacement, policy, store=self.store, evidence=self.evidence)
        static_audit = rebound.artifact_contract['static_audit']
        self.assertEqual(static_audit['coverage_policy'], policy['static_audit_coverage'])
        self.assertIn('mf01', static_audit['coverage_policy']['required_sub_item_ids'])
        self.assertIn('route', static_audit['local_checker_path'])
        self.assertEqual(inherited.artifact_contract['static_audit']['coverage_policy']['unit'],
                         'interface_identity')
        self.assertEqual(static_audit['assigned_baseline_identities'], [
            {'key': 'interfaces', 'identifier': 'if-1'}])
        self.assertEqual(static_audit['provenance_anchor_role'], 'provenance_only')
        self.assertEqual(static_audit['materials_index_ref'],
                         inherited.artifact_contract['static_audit']['materials_index_ref'])
        self.assertEqual(static_audit.get('cross_class_integrity'),
                         inherited.artifact_contract['static_audit'].get('cross_class_integrity'))
        self.assertEqual(static_audit['contract_rebase']['kind'],
                         'static_audit_coverage_policy')

    def test_replacement_rebases_interface_identity_to_semantic_unit(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_code_exec'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-code-exec-replacement',
                              replacement_of='wo-original')
        policy = expert_policy({
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_code_exec',
        })
        rebound = bind_exit_gate(replacement, policy, store=self.store, evidence=self.evidence)
        static_audit = rebound.artifact_contract['static_audit']
        self.assertEqual(static_audit['coverage_policy'], policy['static_audit_coverage'])
        self.assertEqual(static_audit['coverage_policy']['unit'], 'semantic_unit')
        self.assertIn('exec-process-boundary',
                      static_audit['coverage_policy']['required_sub_item_ids'])
        self.assertEqual(static_audit['assigned_baseline_identities'], [
            {'key': 'interfaces', 'identifier': 'if-1'}])
        self.assertEqual(static_audit['provenance_anchor_role'], 'provenance_only')
        self.assertEqual(static_audit['contract_rebase']['kind'],
                         'static_audit_coverage_policy')

    def test_replacement_profile_entry_selects_current_profile_for_coverage_migration(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        source = replace(inherited, work_order_id='wo-profile-source', status='blocked')
        self.store.create_work_order(source)
        successor = replace(inherited, work_order_id='wo-profile-replacement',
                            replacement_of='wo-profile-source', status='pending',
                            profile_source_session_id='sess-historical')
        current_entry = {
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        }
        self.assertIs(replacement_profile_entry(
            self.store, successor, current_entry), current_entry)

    def test_replacement_rebase_requires_attempt_zero(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-attempted',
                              replacement_of='wo-original', attempts=1)
        policy = expert_policy({
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        })
        result = bind_exit_gate(replacement, policy, store=self.store, evidence=self.evidence)
        self.assertEqual(result, replacement)

    def test_replacement_rebase_requires_no_execution_session(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-executed-replacement',
                              replacement_of='wo-original')
        self.store.create_work_order(replacement)
        self.store.create_session(Session(
            'sess-executed-replacement', replacement.work_order_id,
            self.task.task_id, 'expert', 'completed'))
        policy = expert_policy({
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        })
        stored = replace(self.store.load_work_order(replacement.work_order_id).record,
                         replacement_of='wo-original')
        result = bind_exit_gate(stored, policy, store=self.store, evidence=self.evidence)
        self.assertEqual(result, stored)

    def test_replacement_rebase_requires_a_nonempty_checker(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-checker-missing',
                              replacement_of='wo-original')
        policy = {'profile_path': '/tmp/expert-profile', 'static_audit_coverage': {
            'version': 1, 'unit': 'method_family', 'required_sub_item_ids': ['mf01']},
            'static_audit_checker_source': None}
        with self.assertRaisesRegex(ValueError, 'nonempty static audit checker'):
            bind_exit_gate(replacement, policy, store=self.store, evidence=self.evidence)

    def test_replacement_rebase_requires_frozen_materials_evidence(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-no-evidence',
                              replacement_of='wo-original')
        policy = expert_policy({
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        })
        with self.assertRaisesRegex(ValueError, 'frozen materials evidence'):
            bind_exit_gate(replacement, policy, store=self.store)

    def test_replacement_rebase_freezes_profile_for_dispatch_and_retry(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-profile-frozen',
                              replacement_of='wo-original',
                              profile_source_session_id='sess-historical')
        current_entry = {
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        }
        policy = expert_policy(current_entry)
        rebound = bind_exit_gate(replacement, policy, store=self.store, evidence=self.evidence)
        expected = Path(rebound.artifact_contract['static_audit']['contract_rebase']['profile_path'])
        running = replace(rebound, status='running', attempts=1)
        selected = replacement_profile_entry(self.store, running, current_entry)
        self.assertEqual(Path(selected['path']), expected)
        changed_entry = {**current_entry, 'path': Path(__file__).resolve().parent / 'other-expert'}
        selected = replacement_profile_entry(self.store, running, changed_entry)
        self.assertEqual(Path(selected['path']), expected)

    def test_rebased_profile_is_used_even_without_historical_profile_source(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-profile-frozen-no-source',
                              replacement_of='wo-original', profile_source_session_id='')
        current_entry = {
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        }
        rebound = bind_exit_gate(
            replacement, expert_policy(current_entry), store=self.store, evidence=self.evidence)
        expected = Path(rebound.artifact_contract['static_audit']['contract_rebase']['profile_path'])
        changed_entry = {**current_entry, 'path': Path(__file__).resolve().parent / 'other-expert'}
        selected = replacement_profile_entry(
            self.store, replace(rebound, status='running', attempts=1), changed_entry)
        self.assertEqual(Path(selected['path']), expected)

    def test_started_replacement_falls_back_without_reading_changed_current_profile(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-started-current-missing',
                              replacement_of='wo-original', status='running', attempts=1,
                              profile_source_session_id='sess-historical')
        self.store.create_work_order(replacement)
        changed_entry = {'path': Path(__file__).resolve().parent / 'missing-current-profile'}
        selected = replacement_profile_entry(
            self.store, self.store.load_work_order(replacement.work_order_id).record,
            changed_entry)
        self.assertIn('sess-historical', selected['path'])

    def test_started_replacement_without_rebase_keeps_historical_profile(self):
        inherited = bind_published_fixture(
            self.work(expert_id='vuln_route_bypass'), self.store, self.evidence)
        replacement = replace(inherited, work_order_id='wo-no-rebase-running',
                              replacement_of='wo-original', status='running', attempts=1,
                              profile_source_session_id='sess-historical')
        current_entry = {
            'path': Path(__file__).resolve().parents[1]
                / 'src/plumb/modules/knowledge/content/experts/vuln_route_bypass',
        }
        selected = replacement_profile_entry(self.store, replacement, current_entry)
        self.assertNotEqual(Path(selected['path']), Path(current_entry['path']))
        self.assertIn('sess-historical', selected['path'])

    def test_repeated_assigned_baseline_identity_is_rejected_at_binding(self):
        work = self.work(expert_id='vuln_authz_horizontal', artifact_contract={'static_audit': {
            'assigned_baseline_identities': [
                {'key': 'interfaces', 'identifier': 'if-1'},
                {'key': 'interfaces', 'identifier': 'if-1'},
            ],
        }})
        with self.assertRaisesRegex(ValueError, 'repeated'):
            self.bind(work)

    def test_missing_published_index_fails_before_dispatch(self):
        self.index_path.unlink()
        with self.assertRaises(ProductMaterialIndexMissing) as raised:
            self.bind(self.work())
        self.assertIn(self.product_id, str(raised.exception))
        self.assertIn('plan/v1.materials_index', str(raised.exception))

    def test_registry_pointer_resolves_unique_identity_csv_from_accepted_delivery(self):
        csv_path = self.root / 'network_interfaces.csv'
        csv_path.write_text('interface_id,entry\nif-006,/ext/generic\n', encoding='utf-8')
        self.store, self.evidence, self.index_path = json_pointer_binding_fixture(
            self.root, self.task, csv_path)
        bound = self.bind(self.work())
        interface = next(row for row in bound.artifact_contract['static_audit']['materials_baselines']
                        if row['type'] == 'interface_inventory')
        self.assertEqual(interface['artifact_ref'], 'accepted-interfaces')
        self.assertEqual(interface['relative_path'], 'network_interfaces.csv')
        self.assertEqual(interface['index_artifact_ref'], 'accepted-routes')
        self.assertEqual(interface['required_identity_column'], 'interface_id')
        self.assertEqual(interface['selection_reason'], 'unique_identity_csv_in_index_delivery')
        baseline, problems = _read_baseline(bound.artifact_contract['static_audit'], self.evidence)
        self.assertEqual(problems, [])
        self.assertIn('interfaces|if-006', baseline)

    def test_multiple_identity_csvs_in_delivery_are_ambiguous(self):
        csv_path = self.root / 'network_interfaces.csv'
        csv_path.write_text('interface_id\nif-1\n', encoding='utf-8')
        second = self.root / 'interfaces_partial.csv'
        second.write_text('interface_id\nif-1\n', encoding='utf-8')
        self.store, self.evidence, self.index_path = json_pointer_binding_fixture(
            self.root, self.task, csv_path, extra_artifacts=(
                {'relative_path': 'interfaces_partial.csv',
                 'artifact_ref': 'accepted-interfaces-2'},
            ))
        self.evidence.put(self.task.task_id, 'accepted-interfaces-2',
                          second.read_bytes(), kind='accepted_artifact')
        with self.assertRaisesRegex(ValueError, 'multiple matching identity CSV archives'):
            self.bind(self.work())

    def test_invalid_index_csv_beats_a_valid_sibling_csv(self):
        csv_path = self.root / 'network_interfaces.csv'
        csv_path.write_text('entry\nif-1\n', encoding='utf-8')
        valid_sibling = self.root / 'valid_sibling.csv'
        valid_sibling.write_text('interface_id\nif-1\n', encoding='utf-8')
        self.evidence.put(self.task.task_id, 'accepted-interfaces-2',
                          valid_sibling.read_bytes(), kind='accepted_artifact')
        self.store, self.evidence, self.index_path = json_pointer_binding_fixture(
            self.root, self.task, csv_path, registry_ids=('if-1',), extra_artifacts=(
                {'relative_path': 'valid_sibling.csv',
                 'artifact_ref': 'accepted-interfaces-2'},
            ))
        index = json.loads(self.index_path.read_text(encoding='utf-8'))
        interfaces = next(row for row in index['entries'] if row['key'] == 'interfaces')
        interfaces['source']['artifact_ref'] = 'accepted-interfaces'
        interfaces['absolute_path'] = str(csv_path)
        self.index_path.write_text(json.dumps(index), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'invalid identity CSV'):
            self.bind(self.work())

    def test_unique_csv_subset_is_not_a_matching_route_registry_scope(self):
        csv_path = self.root / 'network_interfaces.csv'
        csv_path.write_text('interface_id\nif-1\n', encoding='utf-8')
        self.store, self.evidence, self.index_path = json_pointer_binding_fixture(
            self.root, self.task, csv_path, registry_ids=('if-1', 'if-2'))
        with self.assertRaisesRegex(ValueError, 'identity scope matches'):
            self.bind(self.work())

    def test_empty_targets_do_not_silently_bind_live_materials(self):
        bound = bind_static_audit_contract(self.work(), checker_source=checker_source('vuln_authz_horizontal'))
        baseline, problems = _read_baseline(bound.artifact_contract['static_audit'], self.evidence)
        self.assertEqual(baseline, {})
        self.assertEqual([problem['code'] for problem in problems], ['input.materials_missing'])


class StaticAuditGateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.baseline_path = self.root / 'network_interfaces.csv'
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\ni1,http,GET /a\n', encoding='utf-8')
        self.materials_path = self.root / 'materials' / 'index.json'
        self.materials_path.parent.mkdir()
        self.materials_path.write_text(json.dumps({'entries': [
            {'key': 'baseline', 'type': 'interface_inventory',
             'absolute_path': str(self.baseline_path), 'status': 'available'}]}), encoding='utf-8')
        self.task_id = 'task-static-test'
        self.evidence = MemoryEvidence()
        self.evidence.put(self.task_id, 'e1', b'fixture original observation')
        self.binding_sequence = 0

    def tearDown(self):
        self.temp.cleanup()

    def work(self, expert='vuln_authz_horizontal', coverage_policy=None):
        work = WorkOrder(
            work_order_id='wo-test', task_id=self.task_id, goal='static audit',
            acceptance=('close baseline',), expert_id=expert, operation='research',
            targets=(str(self.materials_path),))
        bound = bind_static_audit_contract(work, checker_source=checker_source(expert),
                                           coverage_policy=coverage_policy)
        self.binding_sequence += 1
        bound = freeze_gate_materials(bound, self.materials_path, self.evidence, self.binding_sequence)
        self.assertTrue(bound.artifact_contract['static_audit']['schema'])
        self.assertEqual(bound.artifact_contract['static_audit']['acceptance_profile'],
                         STATIC_AUDIT_CORE_PROFILE)
        self.assertIn('analysis_report.md', bound.artifact_contract['required_paths'])
        self.assertEqual(bound.artifact_contract['csv_columns']['coverage_matrix.csv'],
                         list(MATRIX_COLUMNS))
        return bound

    def test_candidate_core_rejects_blank_structured_facts(self):
        core = {
            'interface': {'method': 'GET', 'path_or_symbol': '/a', 'location': 'src/A.java:12'},
            'controlled_inputs': [{'name': 'object_id'}],
            'sink': {'location': 'src/A.java:20', 'type': 'object access boundary'},
        }
        self.assertTrue(_has_core_point(core))

        blank_entry = {**core, 'interface': {
            'method': 'GET', 'path_or_symbol': '', 'location': 'src/A.java:12'}}
        self.assertFalse(_has_core_point(blank_entry))

        blank_input = {**core, 'controlled_inputs': [{'name': ''}]}
        self.assertFalse(_has_core_point(blank_input))

        blank_sink = {**core, 'sink': {'location': '', 'type': 'evaluator'}}
        self.assertFalse(_has_core_point(blank_sink))

        complete_method = {
            'route_bypass_method': {
                'method_id': 'path-relative-segment',
                'request_transformation': 'raw access scope then canonical dispatch',
                'scope_crossing': {
                    'access_plane_scope': '/public/*',
                    'protected_dispatch_scope': '/protected/target',
                },
            },
        }
        self.assertTrue(_has_core_point(complete_method))

        blank_crossing = {
            'route_bypass_method': {
                'method_id': 'path-relative-segment',
                'request_transformation': 'raw access scope then canonical dispatch',
                'scope_crossing': {'access_plane_scope': '', 'protected_dispatch_scope': ''},
            },
        }
        self.assertFalse(_has_core_point(blank_crossing))

    def test_group_binding_mismatch_is_advisory_only_for_a_single_member(self):
        problems = []
        _group_bindings({'member_bindings': {}}, 'g1', ['c1'], '/groups/1', problems)
        self.assertEqual(problems[0]['problem_severity'], 'advisory')

    def test_multi_member_group_binding_mismatch_remains_blocking(self):
        problems = []
        _group_bindings({'member_bindings': {}}, 'g1', ['c1', 'c2'], '/groups/1', problems)
        self.assertEqual(problems[0]['problem_severity'], 'blocking')

    def artifacts(self, work, documents, binary_paths=()):
        rows = []
        for index, (relative_path, content) in enumerate(documents.items(), 1):
            reference = f'artifact-{index}'
            self.evidence.put(self.task_id, reference, content.encode())
            rows.append({'relative_path': relative_path, 'artifact_ref': reference,
                         'media_type': 'text/plain', 'evidence_refs': [],
                         'binary': relative_path in binary_paths})
        return rows

    def csv_row(self, **overrides):
        value = {
            'coverage_id': 'c1', 'baseline_key': 'baseline', 'baseline_identifier': 'i1',
            'sub_item_id': 'unit-1', 'row_locator': 'src/A.java:12', 'group_id': '',
            'analysis_state': 'analyzed', 'result': 'not_applicable', 'trace_ref': 't1',
            'class_state': 'no_object_boundary',
            'class_reason': 'the method consumes a platform-shared collection with no owner column',
            'evidence_refs': '["e1"]', 'point_ids': '[]', 'gap_ids': '[]',
            'unresolved_reason': '', 'makeup_owner': '', 'next_step': '',
        }
        value.update(overrides)
        header = ','.join(MATRIX_COLUMNS)
        return header + '\n' + ','.join(value[column] for column in MATRIX_COLUMNS) + '\n'

    def trace(self, trace_id='t1', kind='applicability_trace', stop='not_applicable'):
        return {'trace_id': trace_id, 'kind': kind, 'stop_state': stop,
                'hops': [{'location': 'src/A.java:12',
                          'action': 'resolve method arguments and downstream object binding'}],
                'entry_refs': [{'key': 'baseline', 'identifier': 'i1'}], 'gap_ids': []}

    def reconciliation(self, traces=(), profiles=None, overrides=None):
        summary = profiles if profiles is not None else {
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 0,
        }
        document = {'schema': STATIC_AUDIT_SCHEMA, 'traces': list(traces), 'groups': [],
                    'gaps': [], 'declared_summary': summary}
        document.update(overrides or {})
        return document

    def report(self, **overrides):
        summary = {
            'schema': STATIC_AUDIT_SCHEMA, 'vulnerability_found': 'no',
            'vulnerability_count': 0, 'confirmed_vulnerability_count': 0,
            'full_analysis_status': 'complete', 'interface_analysis_status': '1/1',
            'interface_denominator': 1,
            'interface_closed_count': 1, 'non_interface_surface_analysis_status': '0/0',
            'top_gaps': [],
        }
        summary.update(overrides)
        return ('# static audit\n\n```json static-audit-summary\n'
                + json.dumps(summary, ensure_ascii=False) + '\n```\n')

    def point_audit_report(self):
        return '\n'.join(f'## {section}' for section in POINT_SECTIONS)

    def point_chain(self, status='candidate', stop='entry'):
        lines = [
            'entry_point: src/A.java:12 | accepted baseline entry',
            'source_input: request | request-supplied object identity',
            'sanitizer_or_bypass: none | no owner rewriting interposed',
            'controlled_data_path: src/A.java:12 | consume the object key',
            'sink: src/A.java:12 | object access boundary',
            'execution_context: request | authenticated call',
            'observable_side_effect: response | result or rejection',
            'downstream_impact_boundary: object | scoped resource boundary',
            'next_expert_or_verification: dynamic_prober | verify the result',
            'blocking_controls: src/A.java:20 | gate and enforcement state',
            'confirmed: false',
            'machine_observed: absent',
            f'status: {status}',
            f'reverse_trace:',
            f'  stop_state: {stop}',
        ]
        return '\n'.join(lines) + '\n'

    def minimal_document_set(self, matrix=None, reconciliation=None, report=None):
        matrix = self.csv_row() if matrix is None else matrix
        reconciliation = (self.reconciliation([self.trace()])
                          if reconciliation is None else reconciliation)
        report = self.report() if report is None else report
        return {'analysis_report.md': report, 'coverage_matrix.csv': matrix,
                'coverage_reconciliation.json': json.dumps(reconciliation, ensure_ascii=False)}

    def problems(self, work, documents):
        artifacts = self.artifacts(work, documents)
        return [check['item_id'] for check in static_audit_gate_checks(
            work, artifacts, self.evidence, self.task_id)]

    FAMILY_IDS = tuple(f'mf{number:02d}' for number in range(1, 13))

    def method_family_work(self):
        work = self.work('vuln_authz_horizontal', {
            'version': 1, 'unit': 'method_family',
            'required_sub_item_ids': list(self.FAMILY_IDS),
        })
        contract = work.artifact_contract
        contract['static_audit']['assigned_baseline_identities'] = [
            {'key': 'baseline', 'identifier': 'i1'}]
        contract['static_audit']['provenance_anchor_role'] = 'provenance_only'
        return replace(work, artifact_contract=contract)

    def method_family_documents(self, family_ids=None, baseline_identifier='i1'):
        family_ids = list(self.FAMILY_IDS if family_ids is None else family_ids)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=MATRIX_COLUMNS, lineterminator='\n')
        writer.writeheader()
        for family_id in family_ids:
            writer.writerow({
                'coverage_id': f'c-{family_id}', 'baseline_key': 'baseline',
                'baseline_identifier': baseline_identifier, 'sub_item_id': family_id,
                'row_locator': 'src/A.java:12', 'group_id': '',
                'analysis_state': 'analyzed', 'result': 'not_applicable',
                'trace_ref': f't-{family_id}', 'class_state': 'no_object_boundary',
                'class_reason': 'the method consumes a platform-shared collection with no owner column',
                'evidence_refs': '["e1"]', 'point_ids': '[]', 'gap_ids': '[]',
                'unresolved_reason': '', 'makeup_owner': '', 'next_step': '',
            })
        traces = [self.trace(f't-{family_id}') for family_id in family_ids]
        reconciliation = self.reconciliation(traces, {
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 0,
        })
        return {'analysis_report.md': self.report(
                semantic_unit_analysis_status=f'{len(self.FAMILY_IDS)}/{len(self.FAMILY_IDS)}',
                semantic_unit_denominator=len(self.FAMILY_IDS),
                semantic_unit_closed_count=len(self.FAMILY_IDS)),
                'coverage_matrix.csv': buffer.getvalue(),
                'coverage_reconciliation.json': json.dumps(reconciliation, ensure_ascii=False)}

    CODE_EXEC_SINK_IDS = (
        'exec-process-boundary',
        'exec-eval-boundary',
        'exec-load-dispatch-boundary',
        'exec-deferred-boundary',
    )

    def code_exec_semantic_work(self):
        work = self.work('vuln_code_exec', {
            'version': 1, 'unit': 'semantic_unit',
            'required_sub_item_ids': list(self.CODE_EXEC_SINK_IDS),
        })
        contract = work.artifact_contract
        contract['static_audit']['assigned_baseline_identities'] = [
            {'key': 'baseline', 'identifier': 'i1'}]
        contract['static_audit']['provenance_anchor_role'] = 'provenance_only'
        return replace(work, artifact_contract=contract)

    def code_exec_semantic_documents(self, unit_ids=None, baseline_identifier='i1'):
        unit_ids = list(self.CODE_EXEC_SINK_IDS if unit_ids is None else unit_ids)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=MATRIX_COLUMNS, lineterminator='\n')
        writer.writeheader()
        for unit_id in unit_ids:
            writer.writerow({
                'coverage_id': f'c-{unit_id}', 'baseline_key': 'baseline',
                'baseline_identifier': baseline_identifier, 'sub_item_id': unit_id,
                'row_locator': 'analysis_report.md#semantic-sink-coverage',
                'group_id': '', 'analysis_state': 'analyzed',
                'result': 'not_applicable', 'trace_ref': f't-{unit_id}',
                'class_state': 'other',
                'class_reason': 'the semantic sink sweep found no source-controlled execution call',
                'evidence_refs': '["e1"]', 'point_ids': '[]', 'gap_ids': '[]',
                'unresolved_reason': '', 'makeup_owner': '', 'next_step': '',
            })
        traces = [self.trace(f't-{unit_id}') for unit_id in unit_ids]
        reconciliation = self.reconciliation(traces, {
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 0,
        })
        sections = ['\n## Semantic sink coverage\n']
        for unit_id in unit_ids:
            sections.append(
                '### semantic_unit: ' + unit_id + '\n'
                'sweep_scope: source, configuration, restored materials\n'
                'sinks_reviewed: 0\ntraced_sinks: 0\nexcluded_sinks: 0\n'
                'trace_orphans: 0\nconclusion: not_applicable\n\n')
        report = self.report(
            semantic_unit_analysis_status=f'{len(self.CODE_EXEC_SINK_IDS)}/{len(self.CODE_EXEC_SINK_IDS)}',
            semantic_unit_denominator=len(self.CODE_EXEC_SINK_IDS),
            semantic_unit_closed_count=len(self.CODE_EXEC_SINK_IDS))
        return {
            'analysis_report.md': report + ''.join(sections),
            'coverage_matrix.csv': buffer.getvalue(),
            'coverage_reconciliation.json': json.dumps(reconciliation, ensure_ascii=False),
        }

    def test_code_exec_semantic_unit_accepts_eighteen_sink_rows(self):
        self.assertEqual(self.problems(
            self.code_exec_semantic_work(), self.code_exec_semantic_documents()), [])

    def test_code_exec_semantic_missing_unit_is_rejected(self):
        work = self.code_exec_semantic_work()
        documents = self.code_exec_semantic_documents(self.CODE_EXEC_SINK_IDS[:-1])
        problems = self.problems(work, documents)
        self.assertIn('matrix.semantic_unit_missing', problems)
        self.assertIn('expert.semantic_row_set', problems)

    def test_code_exec_semantic_unknown_unit_is_rejected(self):
        work = self.code_exec_semantic_work()
        documents = self.code_exec_semantic_documents((*self.CODE_EXEC_SINK_IDS, 'ce19-unknown'))
        problems = self.problems(work, documents)
        self.assertIn('matrix.semantic_unit_unknown', problems)
        self.assertIn('expert.semantic_row_set', problems)


    def code_exec_semantic_candidate_documents(self):
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\n'
            'i1,http,GET /anchor\ni2,http,GET /one\ni3,http,GET /two\n', encoding='utf-8')
        documents = self.code_exec_semantic_documents(baseline_identifier='i1')
        matrix_rows = list(csv.DictReader(io.StringIO(documents['coverage_matrix.csv'])))
        matrix_rows[0]['result'] = 'candidate'
        matrix_rows[0]['class_state'] = 'other'
        matrix_rows[0]['class_reason'] = 'two located execution sinks reach two accepted entries'
        matrix_rows[0]['point_ids'] = '["p1", "p2"]'
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=MATRIX_COLUMNS, lineterminator='\n')
        writer.writeheader()
        writer.writerows(matrix_rows)
        documents['coverage_matrix.csv'] = buffer.getvalue()

        reconciliation = json.loads(documents['coverage_reconciliation.json'])
        for index, point in enumerate(('p1', 'p2'), 1):
            trace_id = f'point-{point}'
            trace = self.trace(trace_id, kind='reverse_trace', stop='entry')
            trace['entry_refs'] = [
                {'key': 'baseline', 'identifier': f'i{index + 1}'}]
            reconciliation['traces'].append(trace)
        reconciliation['declared_summary']['candidate_point_count'] = 2
        documents['coverage_reconciliation.json'] = json.dumps(reconciliation)

        report_lines = documents['analysis_report.md'].splitlines()
        first = report_lines.index('### semantic_unit: exec-process-boundary')
        report_lines[first + 2] = 'sinks_reviewed: 2'
        report_lines[first + 3] = 'traced_sinks: 2'
        report_lines[first + 4] = 'excluded_sinks: 0'
        report_lines[first + 6] = 'conclusion: candidate'
        summary_index = next(index for index, line in enumerate(report_lines)
                            if line.startswith('{"schema":'))
        summary = json.loads(report_lines[summary_index])
        summary.update(vulnerability_found='yes', vulnerability_count=2)
        report_lines[summary_index] = json.dumps(summary, ensure_ascii=False)
        documents['analysis_report.md'] = '\n'.join(report_lines) + '\n'

        for point_id, interface_id, trace_id in (
                ('p1', 'i2', 'point-p1'), ('p2', 'i3', 'point-p2')):
            point = {
                'point_id': point_id, 'expert_id': 'vuln_code_exec',
                'coverage_ids': ['c-exec-process-boundary'], 'expert_class_state': 'other',
                'baselines': [{'key': 'baseline', 'identifier': interface_id}],
                'trace_ref': trace_id, 'auth_precondition': 'anonymous',
                'blocking_controls': [], 'blocking_control_coverage': 'unclear',
                'blocking_controls_absence_reason': 'static capability audit does not judge access',
                'evidence_refs': ['e1'], 'coverage_status': 'candidate', 'state': 'included',
                'trigger_style': 'request', 'burp_request_file': ['request.burp'],
                'controlled_inputs': [
                    {'name': 'payload', 'request_part': 'query', 'required': True,
                     'request_locator': 'payload', 'evidence_refs': ['e1']},
                ],
            }
            documents[f'points/{point_id}/audit_report.md'] = self.point_audit_report()
            documents[f'points/{point_id}/request.burp'] = (
                'GET /one?payload=controlled HTTP/1.1\r\nHost: fixture\r\n\r\n')
            documents[f'points/{point_id}/trigger.md'] = (
                'trigger_style: request\ntrigger_preconditions: direct parameter reaches sink\n'
                'environment_requirements: restored static materials only\n'
                'authorization_requirements: not judged by this expert\n')
            documents[f'points/{point_id}/chain.md'] = self.point_chain()
            documents[f'points/{point_id}/expected_response.md'] = 'expected response delta\n'
            documents[f'points/{point_id}/point.json'] = json.dumps(point)
        return documents

    def test_code_exec_semantic_candidates_keep_independent_traces(self):
        documents = self.code_exec_semantic_candidate_documents()
        work = self.code_exec_semantic_work()
        self.assertEqual(self.problems(work, documents), [])

    def test_code_exec_semantic_second_candidate_cannot_be_dropped(self):
        documents = self.code_exec_semantic_candidate_documents()
        work = self.code_exec_semantic_work()
        for path in list(documents):
            if path.startswith('points/p2/'):
                del documents[path]
        row = list(csv.DictReader(io.StringIO(documents['coverage_matrix.csv'])))[0]
        row['point_ids'] = '["p1"]'
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=MATRIX_COLUMNS, lineterminator='\n')
        writer.writeheader()
        writer.writerows(list(csv.DictReader(io.StringIO(documents['coverage_matrix.csv']))))
        documents['coverage_matrix.csv'] = buffer.getvalue()
        self.assertIn('point.missing', self.problems(work, documents))

    def test_code_exec_sink_difference_cannot_disappear(self):
        documents = self.code_exec_semantic_documents()
        report_lines = documents['analysis_report.md'].splitlines()
        first = report_lines.index('### semantic_unit: exec-process-boundary')
        report_lines[first + 2] = 'sinks_reviewed: 2'
        report_lines[first + 3] = 'traced_sinks: 1'
        documents['analysis_report.md'] = '\n'.join(report_lines) + '\n'
        self.assertIn('expert.semantic_report_count_domain', self.problems(
            self.code_exec_semantic_work(), documents))

    def test_code_exec_excluded_sink_count_must_reconcile(self):
        documents = self.code_exec_semantic_documents()
        report_lines = documents['analysis_report.md'].splitlines()
        first = report_lines.index('### semantic_unit: exec-process-boundary')
        report_lines[first + 2] = 'sinks_reviewed: 2'
        report_lines[first + 3] = 'traced_sinks: 0'
        report_lines[first + 4] = 'excluded_sinks: 2'
        documents['analysis_report.md'] = '\n'.join(report_lines) + '\n'
        self.assertEqual(self.problems(self.code_exec_semantic_work(), documents), [])

    def test_code_exec_semantic_report_counts_are_required(self):
        work = self.code_exec_semantic_work()
        documents = self.code_exec_semantic_documents()
        documents['analysis_report.md'] = documents['analysis_report.md'].replace(
            'semantic_unit_analysis_status', 'semantic_unit_status')
        self.assertIn('report.field_missing', self.problems(work, documents))

    def test_code_exec_semantic_stats_do_not_use_interface_denominator(self):
        work = self.code_exec_semantic_work()
        documents = self.code_exec_semantic_documents()
        documents['analysis_report.md'] = documents['analysis_report.md'].replace(
            '"semantic_unit_denominator": 4', '"semantic_unit_denominator":3255')
        self.assertIn('report.semantic_unit_mismatch', self.problems(work, documents))

    def test_valid_zero_candidate_contract_passes(self):
        self.assertEqual(self.problems(self.work(), self.minimal_document_set()), [])

    def test_method_family_contract_accepts_one_identity_with_twelve_family_rows(self):
        self.assertEqual(self.problems(self.method_family_work(), self.method_family_documents()), [])

    def test_method_family_missing_family_is_rejected(self):
        work = self.method_family_work()
        documents = self.method_family_documents(self.FAMILY_IDS[:-1])
        self.assertIn('matrix.method_family_missing', self.problems(work, documents))

    def test_method_family_duplicate_family_is_rejected(self):
        work = self.method_family_work()
        documents = self.method_family_documents((*self.FAMILY_IDS, 'mf01'))
        self.assertIn('matrix.method_family_duplicate', self.problems(work, documents))

    def test_method_family_unknown_family_is_rejected(self):
        work = self.method_family_work()
        documents = self.method_family_documents((*self.FAMILY_IDS, 'mf13'))
        self.assertIn('matrix.method_family_unknown', self.problems(work, documents))

    def test_method_family_blank_family_is_rejected(self):
        work = self.method_family_work()
        documents = self.method_family_documents((*self.FAMILY_IDS, ''))
        problems = self.problems(work, documents)
        self.assertIn('matrix.method_family_row_count', problems)
        self.assertIn('matrix.method_family_blank', problems)

    def test_method_family_trace_may_cite_another_accepted_interface(self):
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\ni1,http,GET /a\ni2,http,GET /b\n',
            encoding='utf-8')
        documents = self.method_family_documents()
        reconciliation = json.loads(documents['coverage_reconciliation.json'])
        reconciliation['traces'][0]['entry_refs'] = [{'key': 'baseline', 'identifier': 'i2'}]
        documents['coverage_reconciliation.json'] = json.dumps(reconciliation, ensure_ascii=False)
        problems = self.problems(self.method_family_work(), documents)
        self.assertNotIn('trace.entry_identity', problems)

    def test_method_family_matrix_cannot_replace_the_provenance_anchor(self):
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\ni1,http,GET /a\ni2,http,GET /b\n',
            encoding='utf-8')
        documents = self.method_family_documents(
            baseline_identifier='i2')
        problems = self.problems(self.method_family_work(), documents)
        self.assertIn('matrix.method_family_anchor_mismatch', problems)

    def test_method_family_report_denominator_uses_one_provenance_anchor(self):
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\ni1,http,GET /a\ni2,http,GET /b\n',
            encoding='utf-8')
        documents = self.method_family_documents()
        documents['analysis_report.md'] = self.report(
            interface_denominator=2, interface_closed_count=2,
            interface_analysis_status='2/2')
        problems = self.problems(self.method_family_work(), documents)
        self.assertIn('report.interface_denominator', problems)
        self.assertIn('report.interface_closed', problems)
        self.assertIn('report.interface_status', problems)

    def test_method_family_auto_anchor_requires_one_interface_inventory(self):
        rows = []
        for number, key in enumerate(('interfaces', 'routes'), 1):
            reference = f'inventory-{number}'
            self.evidence.put(self.task_id, reference,
                              f'interface_id\n{key}-if-1\n'.encode())
            rows.append({'key': key, 'type': 'interface_inventory',
                         'source_task_id': self.task_id, 'artifact_ref': reference,
                         'required_identity_column': 'interface_id'})
        with self.assertRaisesRegex(ValueError, 'multiple accepted interface inventories'):
            _method_family_anchor(self.task_id, rows, self.evidence, ())
        self.assertEqual(_method_family_anchor(
            self.task_id, rows, self.evidence,
            [{'key': 'interfaces', 'identifier': 'interfaces-if-1'}]),
            [{'key': 'interfaces', 'identifier': 'interfaces-if-1'}])

    def test_method_family_explicit_anchor_must_be_an_accepted_interface(self):
        self.evidence.put(self.task_id, 'interfaces', b'interface_id\ni1\n')
        self.evidence.put(self.task_id, 'surface', b'surface_id\ns1\n')
        rows = [
            {'key': 'interfaces', 'type': 'interface_inventory', 'source_task_id': self.task_id,
             'artifact_ref': 'interfaces', 'required_identity_column': 'interface_id'},
            {'key': 'surface', 'type': 'attack_surface', 'source_task_id': self.task_id,
             'artifact_ref': 'surface', 'required_identity_column': 'surface_id'},
        ]
        for assignment in (
                [{'key': 'interfaces', 'identifier': 'missing'}],
                [{'key': 'surface', 'identifier': 's1'}],
        ):
            with self.subTest(assignment=assignment):
                with self.assertRaisesRegex(ValueError, 'accepted interface_inventory'):
                    _method_family_anchor(self.task_id, rows, self.evidence, assignment)

    def test_method_family_gate_is_opt_in_for_interface_identity_work(self):
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\ni1,http,GET /a\ni2,http,GET /b\n',
            encoding='utf-8')
        problems = self.problems(self.work(), self.method_family_documents())
        self.assertIn('baseline.missing_identity', problems)

    def test_same_host_reachability_is_not_a_static_refutation(self):
        matrix = self.csv_row(class_reason='same-host-only; no external ingress mapping')
        problems = self.problems(self.work(), self.minimal_document_set(matrix=matrix))
        self.assertIn('matrix.reachability_as_refutation', problems)

    def test_auth_and_multilingual_reachability_are_not_static_refutations(self):
        for reason, problem_id in (
            ('requires authentication; all interfaces return 401',
             'matrix.auth_as_refutation'),
            ('需认证；仅管理员 可访问',
             'matrix.auth_as_refutation'),
            ('同主机；默认回环；无网关映射',
             'matrix.reachability_as_refutation'),
            ('requires authorization; unpublished interface',
             'matrix.auth_as_refutation'),
            ('授权前置；需授权访问',
             'matrix.auth_as_refutation'),
            ('unix socket binding; 未发布',
             'matrix.reachability_as_refutation'),
            ('unix_socket; 无网关映射',
             'matrix.reachability_as_refutation'),
        ):
            with self.subTest(reason=reason):
                matrix = self.csv_row(class_reason=reason)
                problems = self.problems(self.work(), self.minimal_document_set(matrix=matrix))
                self.assertIn(problem_id, problems)

    def test_missing_baseline_identity_is_rejected(self):
        matrix_path = self.root / 'interfaces-full.csv'
        matrix_path.write_text('interface_id\ni1\ni2\n', encoding='utf-8')
        self.materials_path.write_text(json.dumps({'entries': [
            {'key': 'baseline', 'type': 'interface_inventory',
             'absolute_path': str(matrix_path), 'status': 'available'}]}), encoding='utf-8')
        reconciliation = self.reconciliation(profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 0,
        })
        problems = self.problems(self.work(), self.minimal_document_set(
            reconciliation=reconciliation))
        self.assertIn('baseline.missing_identity', problems)

    def test_assigned_baseline_subset_is_the_only_required_denominator(self):
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\ni1,http,GET /a\ni2,http,GET /b\n',
            encoding='utf-8')
        work = self.work()
        contract = work.artifact_contract
        contract['static_audit']['assigned_baseline_identities'] = [
            {'key': 'baseline', 'identifier': 'i2'}]
        work = replace(work, artifact_contract=contract)
        matrix = self.csv_row(baseline_identifier='i2')
        trace = self.trace()
        trace['entry_refs'] = [{'key': 'baseline', 'identifier': 'i2'}]
        documents = self.minimal_document_set(matrix=matrix, reconciliation=self.reconciliation([trace]))
        self.assertEqual(self.problems(work, documents), [])

    def test_assigned_baseline_missing_identity_is_rejected(self):
        work = self.work()
        contract = work.artifact_contract
        contract['static_audit']['assigned_baseline_identities'] = [
            {'key': 'baseline', 'identifier': 'does-not-exist'}]
        work = replace(work, artifact_contract=contract)
        problems = self.problems(work, self.minimal_document_set())
        self.assertIn('input.assigned_baseline_missing', problems)

    def test_superseded_baseline_identity_is_not_an_audit_denominator(self):
        superseded_path = self.root / 'legacy-network-interfaces.csv'
        superseded_path.write_text('interface_id,protocol\nold,http\n', encoding='utf-8')
        self.materials_path.write_text(json.dumps({'entries': [
            {'key': 'baseline', 'type': 'interface_inventory',
             'absolute_path': str(self.baseline_path), 'status': 'available'},
            {'key': 'legacy_baseline', 'type': 'interface_inventory',
             'absolute_path': str(superseded_path), 'status': 'superseded'}]}),
            encoding='utf-8')
        self.assertEqual(self.problems(self.work(), self.minimal_document_set()), [])

    def test_dangling_matrix_trace_is_rejected(self):
        matrix = self.csv_row(trace_ref='does-not-exist')
        problems = self.problems(self.work(), self.minimal_document_set(matrix=matrix))
        self.assertIn('matrix.trace_ref', problems)

    def test_empty_trace_set_cannot_support_a_candidate(self):
        matrix = self.csv_row(result='candidate', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='request id reaches a scoped read',
                              point_ids='["p1"]')
        reconciliation = self.reconciliation([], profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 1,
        })
        report = self.report(vulnerability_found='yes', vulnerability_count=1)
        problems = self.problems(self.work(), self.minimal_document_set(
            matrix=matrix, reconciliation=reconciliation, report=report))
        self.assertIn('matrix.trace_ref', problems)
        self.assertIn('point.missing', problems)

    def test_report_summary_must_be_an_object(self):
        report = '```json static-audit-summary\n[]\n```\n'
        problems = self.problems(self.work(), self.minimal_document_set(report=report))
        self.assertIn('report.summary_missing', problems)

    def test_live_baseline_mutation_does_not_replace_frozen_archive(self):
        work = self.work()
        self.baseline_path.write_text(
            'interface_id,protocol,listen_or_entry_path\ni1,http,GET /a-new\n',
            encoding='utf-8')
        problems = self.problems(work, self.minimal_document_set())
        self.assertEqual(problems, [])
        baseline, _ = _read_baseline(work.artifact_contract['static_audit'], self.evidence)
        self.assertEqual(baseline['baseline|i1']['row']['listen_or_entry_path'], 'GET /a')

    def test_baseline_csv_with_missing_identity_column_is_rejected(self):
        self.baseline_path.write_text('wrong_id,method\nGET /a\n', encoding='utf-8')
        work = self.work()
        problems = self.problems(work, self.minimal_document_set())
        self.assertIn('input.baseline_column', problems)

    def test_user_candidate_can_explain_absence_without_auth_contradiction(self):
        matrix = self.csv_row(result='candidate', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='request id reaches a scoped read',
                              point_ids='["p1"]')
        report = self.report(vulnerability_found='yes', vulnerability_count=1,
                             full_analysis_status='partial')
        reconciliation = self.reconciliation([self.trace(kind='reverse_trace', stop='entry')],
                                        profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 1,
        })
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'coverage_ids': ['c1'], 'expert_class_state': 'same_role_cross_object',
            'sink': {'location': 'src/A.java:12'},
            'baselines': [{'key': 'baseline', 'identifier': 'i1'}], 'trace_ref': 't1',
            'auth_precondition': 'user', 'blocking_controls': [],
            'blocking_control_coverage': 'covered',
            'blocking_controls_absence_reason': 'the route contains no control',
            'evidence_refs': ['e1'], 'coverage_status': 'candidate', 'state': 'included',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation,
                                              report=report)
        for name, content in (
                ('audit_report.md', '\n'.join(f'## {section}' for section in (
                    '1. Point identity', '2. Vulnerability mechanism',
                    '3. Source-to-sink trigger path and reverse trace',
                    '4. Auth and access preconditions with blocking controls',
                    '5. Complete trigger chain', '6. Simulated Burp request',
                    '7. Expected response delta', '8. Counterexample and negative control',
                    '9. Exploitation requirements when not directly request-triggerable',
                    '10. Follow-up and provisional status'))),
                ('request.burp', 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'),
                ('trigger.md', 'trigger_style: request\ntrigger_preconditions: user\n'
                               'environment_requirements: lab\nauthorization_requirements: user\n'),
                ('chain.md', self.point_chain()),
                ('expected_response.md', 'delta\n')):
            documents[f'points/p1/{name}'] = content
        documents['points/p1/point.json'] = json.dumps(point)
        core_work = self.work()
        self.assertEqual(self.problems(core_work, documents), [])
        legacy_static = {**core_work.artifact_contract['static_audit']}
        legacy_static.pop('acceptance_profile', None)
        legacy_work = replace(core_work, artifact_contract={
            **core_work.artifact_contract, 'static_audit': legacy_static,
        })
        legacy_problems = self.problems(legacy_work, documents)
        self.assertNotIn('point.control_empty', legacy_problems)
        self.assertIn('point.auth_control_contradiction', legacy_problems)

    def test_baseline_extra_requires_authoritative_interface_source(self):
        surface_path = self.root / 'surface.csv'
        surface_path.write_text('surface_id\ns1\n', encoding='utf-8')
        materials = json.loads(self.materials_path.read_text())
        materials['entries'].append({
            'key': 'surface', 'type': 'attack_surface',
            'absolute_path': str(surface_path), 'status': 'available',
        })
        self.materials_path.write_text(json.dumps(materials), encoding='utf-8')

        work = self.work(coverage_policy={
            'version': 1, 'unit': 'semantic_unit', 'required_sub_item_ids': ['unit-1'],
        })
        matrix = self.csv_row(result='candidate', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='request id reaches a scoped read',
                              point_ids='[\"p1\"]')
        report = self.report(vulnerability_found='yes', vulnerability_count=1,
                             full_analysis_status='partial')
        reconciliation = self.reconciliation([self.trace(kind='reverse_trace', stop='entry')],
                                              profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 1,
        })
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'coverage_ids': ['c1'], 'expert_class_state': 'same_role_cross_object',
            'interface': {'method': 'GET', 'path_or_symbol': '/a',
                          'location': 'src/A.java:12'},
            'controlled_inputs': [{'name': 'object_id'}],
            'sink': {'location': 'src/A.java:12', 'type': 'object access boundary'},
            'baselines': {
                'interface_inventory_ref': {'key': 'baseline', 'identifier': 'missing-interface'},
                'attack_surface_ref': {'key': 'surface', 'identifier': 's1'},
            },
            'trace_ref': 't1', 'auth_precondition': 'user',
            'blocking_controls': [], 'blocking_control_coverage': 'covered',
            'blocking_controls_absence_reason': 'the route contains no control',
            'evidence_refs': ['e1'], 'coverage_status': 'candidate', 'state': 'included',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation,
                                              report=report)
        documents['points/p1/point.json'] = json.dumps(point)
        problems = self.problems(work, documents)
        self.assertIn('point.baseline_identity', problems)
        self.assertNotIn('point.baseline_extra', problems)

        # The role is host-created metadata. An author cannot forge it in an array.
        point['baselines'] = [
            {'key': 'baseline', 'identifier': 'i1'},
            {'key': 'baseline', 'identifier': 'missing-interface',
             '_baseline_ref_name': 'attack_surface_ref'},
        ]
        documents['points/p1/point.json'] = json.dumps(point)
        problems = self.problems(work, documents)
        self.assertIn('point.baseline_identity', problems)
        self.assertNotIn('point.baseline_extra', problems)

    def test_complete_claim_with_unresolved_gap_is_rejected(self):
        matrix = self.csv_row(analysis_state='static_unknown', result='unresolved',
                              trace_ref='t1', class_state='same_role_cross_object',
                              class_reason='reached a concrete missing ownership service',
                              evidence_refs='["e1"]', gap_ids='["gap1"]',
                              unresolved_reason='missing ownership implementation')
        gap = {'gap_id': 'gap1', 'kind': 'source_unavailable', 'affected_coverage_ids': ['c1'],
               'reason': 'missing implementation', 'next_action': 'restore source',
               'owner': 'code_restorer', 'blocks_closure': True}
        traces = [self.trace(trace_id='t1', kind='reverse_trace', stop='static_unknown')]
        rec = self.reconciliation(traces, overrides={'gaps': [gap]}, profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 0,
            'unresolved_row_count': 1, 'candidate_point_count': 0,
        })
        report = self.report(full_analysis_status='complete', top_gaps=['gap1'])
        problems = self.problems(self.work(), self.minimal_document_set(
            matrix=matrix, reconciliation=rec, report=report))
        self.assertIn('report.complete_mismatch', problems)

    def test_candidate_without_reverse_entry_is_rejected(self):
        matrix = self.csv_row(result='candidate', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='request id reaches a scoped read',
                              point_ids='["p1"]')
        trace = self.trace(kind='applicability_trace', stop='not_applicable')
        reconciliation = self.reconciliation([trace], profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 1,
        })
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'coverage_ids': ['c1'], 'expert_class_state': 'same_role_cross_object',
            'sink': {'location': 'src/A.java:12'},
            'baselines': [{'key': 'baseline', 'identifier': 'i1'}], 'trace_ref': 't1',
            'auth_precondition': 'user', 'blocking_controls': [{
                'control_id': 'C1', 'layer': 'business_code', 'location': 'src/A.java:20',
                'control_mechanism': 'owner comparison', 'enforcement_scope': 'route',
                'blocker_state': 'enforced'}],
            'blocking_control_coverage': 'covered', 'evidence_refs': ['e1'],
            'coverage_status': 'candidate', 'state': 'included',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation,
                                              report=self.report(
                                                  vulnerability_found='yes', vulnerability_count=1))
        documents[f'points/p1/audit_report.md'] = '\n'.join(
            f'## {section}' for section in (
                '1. Point identity', '2. Vulnerability mechanism',
                '3. Source-to-sink trigger path and reverse trace',
                '4. Auth and access preconditions with blocking controls',
                '5. Complete trigger chain', '6. Simulated Burp request',
                '7. Expected response delta', '8. Counterexample and negative control',
                '9. Exploitation requirements when not directly request-triggerable',
                '10. Follow-up and provisional status'))
        documents['points/p1/request.burp'] = 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'
        documents['points/p1/trigger.md'] = ('trigger_style: request\n'
                                             'trigger_preconditions: user\n'
                                             'environment_requirements: lab\n'
                                             'authorization_requirements: user\n')
        documents['points/p1/chain.md'] = 'reverse_trace:\n  stop_state: not_applicable\n'
        documents['points/p1/expected_response.md'] = 'expected response delta\n'
        documents['points/p1/point.json'] = json.dumps(point)
        self.assertIn('point.reverse_trace', self.problems(self.work(), documents))

    def test_user_point_without_control_absence_reason_is_rejected(self):
        matrix = self.csv_row(result='candidate', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='request id reaches a scoped read',
                              point_ids='["p1"]')
        report = self.report(vulnerability_found='yes', vulnerability_count=1)
        reconciliation = self.reconciliation([self.trace(kind='reverse_trace', stop='entry')],
                                        profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 1,
        })
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'coverage_ids': ['c1'], 'expert_class_state': 'same_role_cross_object',
            'sink': {'location': 'src/A.java:12'},
            'baselines': [{'key': 'baseline', 'identifier': 'i1'}], 'trace_ref': 't1',
            'auth_precondition': 'user', 'blocking_controls': [],
            'blocking_control_coverage': 'covered', 'evidence_refs': ['e1'],
            'coverage_status': 'candidate', 'state': 'included',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation,
                                              report=report)
        for name, content in (
                ('audit_report.md', '\n'.join(f'## {section}' for section in (
                    '1. Point identity', '2. Vulnerability mechanism',
                    '3. Source-to-sink trigger path and reverse trace',
                    '4. Auth and access preconditions with blocking controls',
                    '5. Complete trigger chain', '6. Simulated Burp request',
                    '7. Expected response delta', '8. Counterexample and negative control',
                    '9. Exploitation requirements when not directly request-triggerable',
                    '10. Follow-up and provisional status'))),
                ('request.burp', 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'),
                ('trigger.md', 'trigger_style: request\ntrigger_preconditions: user\n'
                               'environment_requirements: lab\nauthorization_requirements: user\n'),
                ('chain.md', self.point_chain()),
                ('expected_response.md', 'delta\n')):
            documents[f'points/p1/{name}'] = content
        documents['points/p1/point.json'] = json.dumps(point)
        self.assertIn('point.control_empty', self.problems(self.work(), documents))

    def test_binary_request_artifact_satisfies_candidate_inventory(self):
        matrix = self.csv_row(result='candidate', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='request id reaches a scoped read',
                              point_ids='["p1"]')
        report = self.report(vulnerability_found='yes', vulnerability_count=1)
        reconciliation = self.reconciliation([self.trace(kind='reverse_trace', stop='entry')],
                                              profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 1,
        })
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'coverage_ids': ['c1'], 'expert_class_state': 'same_role_cross_object',
            'sink': {'location': 'src/A.java:12'},
            'baselines': [{'key': 'baseline', 'identifier': 'i1'}], 'trace_ref': 't1',
            'auth_precondition': 'user', 'blocking_controls': [{
                'control_id': 'C1', 'layer': 'business_code', 'location': 'src/A.java:20',
                'control_mechanism': 'owner comparison', 'enforcement_scope': 'route',
                'blocker_state': 'enforced'}],
            'blocking_control_coverage': 'covered', 'evidence_refs': ['e1'],
            'coverage_status': 'candidate', 'state': 'included',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation,
                                              report=report)
        for name, content in (
                ('audit_report.md', '\n'.join(f'## {section}' for section in (
                    '1. Point identity', '2. Vulnerability mechanism',
                    '3. Source-to-sink trigger path and reverse trace',
                    '4. Auth and access preconditions with blocking controls',
                    '5. Complete trigger chain', '6. Simulated Burp request',
                    '7. Expected response delta', '8. Counterexample and negative control',
                    '9. Exploitation requirements when not directly request-triggerable',
                    '10. Follow-up and provisional status'))),
                ('request.burp', 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'),
                ('trigger.md', 'trigger_style: request\ntrigger_preconditions: user\n'
                               'environment_requirements: lab\nauthorization_requirements: user\n'),
                ('chain.md', self.point_chain()),
                ('expected_response.md', 'expected response delta\n')):
            documents[f'points/p1/{name}'] = content
        documents['points/p1/point.json'] = json.dumps(point)
        work = self.work()
        artifacts = self.artifacts(work, documents,
                                   binary_paths={'points/p1/request.burp'})
        item_ids = [row['item_id'] for row in static_audit_gate_checks(
            work, artifacts, self.evidence, self.task_id)]
        self.assertNotIn('point.file_missing', item_ids)
        self.assertNotIn('point.request_missing', item_ids)
        self.assertEqual(item_ids, [])

    def test_expert_local_script_is_discovered_and_rejects_bad_class_state(self):
        work = self.work(expert='vuln_crypto_misuse')
        matrix = self.csv_row(class_state='generic_crypto',
                              class_reason='weak algorithm not validated')
        problems = self.problems(work, self.minimal_document_set(matrix=matrix))
        self.assertIn('expert.class_state_domain', problems)

    def test_crypto_local_checker_rejects_generic_no_sink_negative(self):
        work = self.work(expert='vuln_crypto_misuse')
        matrix = self.csv_row(class_state='other', class_reason='no crypto sink')
        self.assertIn('expert.generic_negative_reason', self.problems(
            work, self.minimal_document_set(matrix=matrix)))

    def test_authz_local_checker_rejects_exempt_mode_unresolved_reasons(self):
        work = self.work()
        matrix = self.csv_row(
            analysis_state='static_unknown', result='unresolved', trace_ref='t1',
            class_state='same_role_cross_object',
            class_reason='reached a concrete missing ownership service',
            evidence_refs='["e1"]', gap_ids='["gap1"]',
            unresolved_reason='implementation ownership check and rejection state not traced',
            next_step='')
        trace = self.trace(
            trace_id='t1', kind='reverse_trace', stop='static_unknown')
        gap = {
            'gap_id': 'gap1', 'kind': 'source_unavailable',
            'affected_coverage_ids': ['c1'], 'reason': 'missing ownership implementation',
            'next_action': 'restore the concrete implementation class', 'owner': 'code_restorer',
            'blocks_closure': True,
        }
        reconciliation = self.reconciliation(
            [trace], overrides={'gaps': [gap]}, profiles={
                'baseline_identity_count': 1, 'matrix_identity_count': 1,
                'missing_identity_count': 0, 'synthetic_identity_count': 0,
                'analyzed_identity_count': 1, 'closed_identity_count': 0,
                'unresolved_row_count': 1, 'candidate_point_count': 0,
            })
        report = self.report(full_analysis_status='partial', top_gaps=['gap1'])
        problems = self.problems(work, self.minimal_document_set(
            matrix=matrix, reconciliation=reconciliation, report=report))
        self.assertIn('expert.generic_unresolved_reason', problems)
        self.assertIn('expert.unresolved_next_step', problems)

    def test_refuted_point_documents_are_visible_to_expert_local_semantics(self):
        matrix = self.csv_row(result='refuted', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='an identity gate rejects mismatched objects',
                              point_ids='["p1"]')
        reconciliation = self.reconciliation(
            [self.trace(kind='reverse_trace', stop='blocked')])
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'expert_class_state': 'same_role_cross_object',
            'sink': {'location': 'src/Sink.java:20'}, 'trace_ref': 't1',
            'auth_precondition': 'user', 'coverage_status': 'refuted',
            'state': 'excluded',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation)
        documents['points/p1/point.json'] = json.dumps(point)
        problems = self.problems(self.work(), documents)
        self.assertIn('expert.authz_trace_sink_anchor', problems)
        self.assertIn('expert.authz_refuted_trace_depth', problems)

    def test_sink_anchored_refuted_authz_contract_passes(self):
        matrix = self.csv_row(result='refuted', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='the owner gate rejects mismatched objects',
                              point_ids='["p1"]')
        anchored_trace = self.trace(kind='reverse_trace', stop='blocked')
        anchored_trace['hops'] = [
            {'location': 'src/Sink.java:20', 'action': 'consume the request-selected object'},
            {'location': 'src/Gate.java:30', 'action': 'reject a subject that is not the object owner'},
        ]
        reconciliation = self.reconciliation([anchored_trace])
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'expert_class_state': 'same_role_cross_object',
            'sink': {'location': 'src/Sink.java:20'}, 'trace_ref': 't1',
            'auth_precondition': 'user', 'coverage_status': 'refuted',
            'state': 'excluded', 'evidence_refs': ['e1'],
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation)
        documents['points/p1/point.json'] = json.dumps(point)
        self.assertEqual(self.problems(self.work(), documents), [])

    def test_refuted_point_package_files_must_meet_shared_point_contract(self):
        matrix = self.csv_row(result='refuted', trace_ref='t1',
                              class_state='same_role_cross_object',
                              class_reason='the owner gate rejects mismatched objects',
                              point_ids='["p1"]')
        blocked_trace = self.trace(kind='reverse_trace', stop='blocked')
        blocked_trace['hops'] = [
            {'location': 'src/Sink.java:20', 'action': 'consume the request-selected object'},
            {'location': 'src/Gate.java:30', 'action': 'reject a subject that is not the owner'},
        ]
        reconciliation = self.reconciliation([blocked_trace])
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'expert_class_state': 'same_role_cross_object',
            'sink': {'location': 'src/Sink.java:20'}, 'trace_ref': 't1',
            'auth_precondition': 'user', 'coverage_status': 'refuted',
            'state': 'excluded',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation)
        documents['points/p1/audit_report.md'] = self.point_audit_report().replace(
            '## 10. Follow-up and provisional status', '')
        documents['points/p1/request.burp'] = 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'
        documents['points/p1/trigger.md'] = ('trigger_style: request\n'
                                             'trigger_preconditions: user\n'
                                             'environment_requirements: lab\n'
                                             'authorization_requirements: user\n')
        documents['points/p1/chain.md'] = 'reverse_trace:\n  stop_state: blocked\n'
        documents['points/p1/expected_response.md'] = 'delta\n'
        documents['points/p1/point.json'] = json.dumps(point)
        work = self.work()
        artifacts = self.artifacts(work, documents)
        checks = static_audit_gate_checks(work, artifacts, self.evidence, self.task_id)
        by_item = {row['item_id']: row for row in checks}
        self.assertIn('point.audit_section', by_item)
        self.assertIn('point.chain_field', by_item)
        self.assertEqual(by_item['point.audit_section']['issue_severity'], 'blocking')
        self.assertEqual(by_item['point.chain_field']['issue_severity'], 'blocking')
        self.assertEqual(by_item['point.audit_section']['verdict'], 'unmet')
        self.assertEqual(by_item['point.chain_field']['verdict'], 'unmet')

    def test_core_candidate_accepts_legacy_baseline_object_and_advisory_presentations(self):
        matrix = self.csv_row(result='candidate', trace_ref='t1',
                            class_state='same_role_cross_object',
                            class_reason='request id reaches a scoped read',
                            point_ids='["p1"]')
        report = self.report(vulnerability_found='yes', vulnerability_count=1)
        reconciliation = self.reconciliation([self.trace(kind='reverse_trace', stop='entry')],
                                            profiles={
            'baseline_identity_count': 1, 'matrix_identity_count': 1,
            'missing_identity_count': 0, 'synthetic_identity_count': 0,
            'analyzed_identity_count': 1, 'closed_identity_count': 1,
            'unresolved_row_count': 0, 'candidate_point_count': 1,
        })
        point = {
            'point_id': 'p1', 'expert_id': 'vuln_authz_horizontal',
            'coverage_ids': ['c1'], 'expert_class_state': 'same_role_cross_object',
            'interface': {'id': 'if-1', 'method': 'GET',
                          'path_or_symbol': '/a', 'location': 'src/A.java:12'},
            'controlled_inputs': [{'name': 'object_id', 'request_part': 'query',
                                    'request_locator': 'object_id', 'required': True}],
            'sink': {'location': 'src/A.java:12', 'type': 'object access boundary'},
            'baselines': {
                'interface_inventory_ref': {'key': 'baseline', 'identifier': 'i1'},
                'attack_surface_ref': {'key': 'surface', 'identifier': 'semantic-ce08'},
            },
            'trace_ref': 't1', 'auth_precondition': 'user',
            'blocking_controls': [], 'blocking_control_coverage': 'covered',
            'blocking_controls_absence_reason': 'the route contains no control',
            'evidence_refs': ['e1'], 'coverage_status': 'candidate', 'state': 'included',
        }
        documents = self.minimal_document_set(matrix=matrix, reconciliation=reconciliation,
                                            report=report)
        for name, content in (
                ('audit_report.md', '# complete point analysis in free prose\n'),
                ('request.burp', 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'),
                ('trigger.md', 'trigger_style: request\ntrigger_preconditions: user\n'
                               'environment_requirements: lab\nauthorization_requirements: user\n'),
                ('chain.md', 'reverse_trace:\n  stop_state: entry\n'),
                ('expected_response.md', 'expected response delta\n')):
            documents[f'points/p1/{name}'] = content
        documents['points/p1/point.json'] = json.dumps(point)
        work = self.work()
        artifacts = self.artifacts(work, documents,
                                    binary_paths={'points/p1/request.burp'})
        checks = static_audit_gate_checks(work, artifacts, self.evidence, self.task_id)
        self.assertEqual([row for row in checks if row['verdict'] != 'met'], [])
        self.assertNotIn('point.baselines', [row['item_id'] for row in checks])
        self.assertNotIn('point.auth_control_contradiction', [row['item_id'] for row in checks])
        advisory_baselines = [row for row in checks if row['item_id'] == 'point.baseline_extra']
        self.assertEqual(len(advisory_baselines), 1)
        self.assertEqual(advisory_baselines[0]['issue_severity'], 'advisory')
        self.assertEqual(advisory_baselines[0]['verdict'], 'met')

        legacy_static = {**work.artifact_contract['static_audit']}
        legacy_static.pop('acceptance_profile', None)
        legacy_work = replace(work, artifact_contract={
            **work.artifact_contract, 'static_audit': legacy_static,
        })
        legacy_checks = static_audit_gate_checks(legacy_work, artifacts, self.evidence, self.task_id)
        legacy_baselines = [row for row in legacy_checks if row['item_id'] == 'point.baselines']
        self.assertTrue(legacy_baselines)
        self.assertEqual(legacy_baselines[0]['issue_severity'], 'blocking')
        self.assertEqual(legacy_baselines[0]['verdict'], 'unmet')

    def test_taskpack_adds_static_audit_contract_to_must_read(self):
        from plumb.contracts.budget import Budget
        from plumb.kernel.taskpack_builder import build_taskpack

        work = self.work('vuln_authz_horizontal')
        entry_root = self.root / 'expert-mount'
        entry_root.mkdir()
        manifest_path = entry_root / 'MANIFEST.json'
        manifest_path.write_text(json.dumps({'must_read': [
            {'doc_id': 'experts/vuln_authz_horizontal/overview'}]}), encoding='utf-8')
        taskpack = build_taskpack({'experts': []}, work_order=work, budget=Budget.unbounded(),
                                   expert_entry={'expert_id': 'vuln_authz_horizontal',
                                                 'path': str(entry_root)})
        self.assertIn('common/contract/vuln_static_audit_gate', taskpack.capability.must_read)
        self.assertTrue(taskpack.artifact_contract['static_audit'])

    def test_all_expert_static_checkers_are_importable(self):
        import importlib.util
        content_root = Path(__file__).resolve().parents[1] / 'src/plumb/modules/knowledge/content'

        paths = sorted(content_root.glob('experts/vuln_*/scripts/static_audit_check.py'))
        self.assertEqual(len(paths), 20)
        for path in paths:
            spec = importlib.util.spec_from_file_location(path.stem, path)
            self.assertIsNotNone(spec and spec.loader)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            self.assertIsInstance(module.EXPECTED_STATES, tuple)
            self.assertTrue(callable(module.check))


if __name__ == '__main__':
    unittest.main()
