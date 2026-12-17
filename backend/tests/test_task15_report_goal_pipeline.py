"""Real report, exact audit and host Goal lifecycle with a harmless controlled executor."""

from dataclasses import replace
import json
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plumb.contracts.executor import SessionResult, UsageRecord
from plumb.contracts.delivery import CoverageItem, Delivery
from plumb.contracts.io_registry import PortType
from plumb.kernel.capability_admission import candidate_admission
from plumb.kernel.clock import ManualClock
from plumb.kernel.dispatcher import CodeFallbackDispatcher
from plumb.kernel.exit_review import _degrade_unrecoverable_review_protocol_failures
from plumb.kernel.gates import gate_delivery
from plumb.kernel.goal_review import is_goal_review
from plumb.kernel.ids import IdSequencer
from plumb.kernel.lease import LeaseManager
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.limited_report import ensure_request, requests, settlement
from plumb.kernel.loop import KernelLoop
from plumb.kernel.port_bus import publish_packet
from plumb.kernel.records import Task, WorkOrder
from plumb.kernel.report_closure import report_state
from plumb.kernel.research_contract import bind
from plumb.kernel.store import KernelStore, Stored
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.tool_runtime import HostTools
from plumb.service.public_summary import research_summary
from plumb.workflow.conductor.convergence import is_converged
from plumb.workflow.conductor.goal import run_to_acceptance
from plumb.workflow.conductor.goal_acceptance import request_verification, settle_verification, goal_summary
from plumb.workflow.conductor.goal_acceptance import _active_work, raw_inputs
from plumb.workflow.conductor.limited_report import drive
from plumb.workflow.conductor.loop import ConductorLoop, PlanRoundResult
from plumb.workflow.conductor.plan_results import work_results
from plumb.workflow.dag_engine import read_dag_research, register_dag_research, settle_terminal_task_status


class ReportGoalPipelineTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.store = KernelStore(Repository(self.root / 'store.db'))
        self.addCleanup(self.store._repo.close)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.ids, self.clock = IdSequencer(), ManualClock(time.time())
        task = Task('task', 'product', 'Verify the benign marker and report its limits.',
                    'local fixture only', 'simulation_only', status='running',
                    goal_criteria=('The original benign marker is independently verified.',))
        self.store.create_task(task)
        self.store.save_budget('task', BudgetLedger().as_dict(), 0)
        bind(self.store, task, 100)
        self.store.append_decision('approval', {'task_id': 'task', 'by': 'operator', 'disposition': 'approved'})
        self.store._repo.save('task_capabilities', 'task',
                             {'task_id': 'task', 'services': [], 'network_access': False}, 0)
        self._accepted_source()
        self._runtime()
        self.verdict = 'met'
        self.executed = []

    def _accepted_source(self):
        self.evidence.put('task', 'raw-1', b'Benign fixture marker: present.', kind='observation')
        register_dag_research(store=self.store, evidence=self.evidence, ids=self.ids,
                             task_id='task', manifest={'inputs': ['raw-1']}, bootstrap=False)
        self.store.create_work_order(WorkOrder('source', 'task', 'Read the supplied marker.', ('Read it.',),
            'fixture_source', status='completed', attempts=1, inputs=('raw-1',)))
        self.store.append_delivery('del-1', {'delivery_id': 'del-1', 'work_order_id': 'source',
            'session_id': 'source-session', 'attempt': 1, 'disposition': 'accepted', 'artifacts': [],
            'reason': 'Controlled accepted prerequisite.',
            'output': {'goal_coverage': [{'criterion_id': 'Read it.', 'verdict': 'met',
                                       'reason': 'Fixture prerequisite.', 'evidence_ref': ['raw-1']}]}})
        self.ids.seed('del', 1)
        publish_packet(self.store, task_id='task', port_type=PortType.PRODUCT_PACKAGE_SET,
                       producer_expert_id='host_import', work_order_id='host-import')
        self.store.append_event(self.ids.mint('evt'), {'kind': 'plan', 'task_id': 'task',
            'stop_recommendation': True, 'work_results': work_results(self.store, 'task')})

    def _runtime(self):
        experts = []
        for expert in ('report_writer', 'report_compliance'):
            directory = self.root / expert
            directory.mkdir()
            (directory / 'AGENTS.md').write_text('# Harmless fixture expert\n')
            (directory / 'MANIFEST.json').write_text('{"must_read": []}')
            experts.append({'expert_id': expert, 'path': str(directory)})
        self.report = {'experts': experts}
        lease = LeaseManager(self.store, self.clock)
        config = SimpleNamespace(workspace=self.root, research={}, compute={},
                                 secret_paths=lambda: (), secret_env_names=lambda: ())
        host = HostTools(config, self.store, self.evidence, self.ids,
                         lab=object(), search=object(), captcha=object())
        executor = SimpleNamespace(run=self._execute, supports_host_tools=True, preflight=lambda request: None)
        self.kernel = KernelLoop(store=self.store, executor=executor, lease_manager=lease,
            evidence_store=self.evidence, clock=self.clock, ids=self.ids,
            mount=lambda **_: self.report, product_id='product', host_tools=host)
        self.addCleanup(self.kernel._parallel.shutdown)
        self.conductor = ConductorLoop(store=self.store, kernel_loop=self.kernel, ids=self.ids,
            executor=executor, mount=lambda **_: self.report, product_id='product')

    def _execute(self, request):
        pack = json.loads(Path(request.taskpack_path).read_text())
        work = self.store.load_work_order(pack['work_order_id']).record
        self.executed.append(work.work_order_id)
        index = request.call_tool('plumb_session_read', {'path': 'inputs/_index.json'}, 'read-index')
        self.assertEqual(index['status'], 'succeeded', index)
        rows = index['value']
        for number, row in enumerate(rows):
            result = request.call_tool('plumb_session_read', {'path': row['path']}, f'read-{number}')
            self.assertEqual(result['status'], 'succeeded', result)
        reference = work.exit_review_artifact_refs[0] if work.exit_review_for else 'raw-1'
        verdict = self.verdict if is_goal_review(work) else 'met'
        coverage = [{'criterion_id': item['id'], 'verdict': verdict,
                     'reason': 'Assigned original and recorded process checked.',
                     'evidence_ref': [reference]} for item in pack['acceptance_items']]
        body = {'work_order_id': work.work_order_id, 'status': 'complete', 'goal_coverage': coverage,
                'exit_gate_coverage': [], 'artifacts': [], 'artifact_refs': [], 'findings': [],
                'material_dependencies': [], 'prerequisite_requests': [], 'external_input_requests': [],
                'runtime_prerequisite_gaps': [], 'host_control_waits': [],
                'evidence_produced': [], 'open_items': [] if verdict == 'met' else ['Original proof is insufficient.']}
        if work.expert_id == 'report_writer' and not work.exit_review_for:
            result = request.call_tool('plumb_artifact_submit', {'relative_path': 'analysis_report.md',
                'media_type': 'text/markdown', 'evidence_refs': ['raw-1'],
                'content': '# Simulation report\nThe benign marker is recorded. Original Goal requires independent assessment.\n'},
                'submit-report')
            self.assertEqual(result['status'], 'succeeded', result)
            body['artifact_refs'] = [result['artifact_ref']]
        body = {key: value for key, value in body.items() if key in request.output_schema['properties']}
        return SessionResult('task', body, UsageRecord(input_tokens=10, output_tokens=10, complete=True))

    def _dispatch(self, work_id):
        with candidate_admission(self.kernel, 'task') as guard, patch.object(
                self.kernel._parallel, 'submit', side_effect=lambda _t, _s, _w, run: run()):
            session = self.kernel._dispatch(self.store.load_work_order(work_id), self.report,
                                           CodeFallbackDispatcher(self.report), 'task', admission_guard=guard)
        self.assertIsNotNone(session)
        deliveries = self.store.list_deliveries_for_work_order(work_id)
        self.assertTrue(deliveries, self.store._repo.list_collection('runtime_failures', task_id='task'))
        delivery = deliveries[-1]
        self.assertNotEqual(delivery['disposition'], 'blocked', delivery['reason'])
        return delivery

    def _finish_report(self):
        report_request = requests(self.store, 'task')[-1]
        author = self._dispatch(report_request['work_order_id'])
        self.assertEqual(author['disposition'], 'review_required')
        self.assertFalse(report_state(self.store, 'task')['reviewed'])
        review = next(row.record for row in self.store.list_work_orders('task')
                      if row.record.exit_review_for == report_request['work_order_id'])
        self.assertEqual(self._dispatch(review.work_order_id)['disposition'], 'accepted')
        self.assertFalse(drive(self.conductor, 'task'))
        self.assertEqual(settlement(self.store, report_request)['state'], 'accepted')
        self.assertTrue(report_state(self.store, 'task')['reviewed'])
        self.assertEqual(self.store.load_task('task').record.status, 'running')

    def _report_and_goal(self):
        self.assertTrue(request_verification(self.store, self.ids, 'task', self.report, evidence=self.evidence))
        self.assertEqual(self.store.list_events('task', kinds=('goal_verification_requested',)), [])
        self._finish_report()
        self.assertTrue(request_verification(self.store, self.ids, 'task', self.report, evidence=self.evidence))
        goal_request = self.store.list_events('task', kinds=('goal_verification_requested',))[-1]
        facts = json.loads(self.evidence.read_bytes('task', goal_request['process_snapshot_ref']))
        self.assertTrue(facts['report']['reviewed'])
        self.assertTrue(facts['report_reviews'])
        self.assertTrue(facts['reads'])
        self.assertEqual(goal_request['criteria'], list(self.store.load_task('task').record.goal_criteria))
        self._dispatch(goal_request['work_order_id'])
        self.assertTrue(goal_summary(self.store, 'task')['assessment_current'])
        return goal_request

    def test_exact_review_and_original_goal_complete_through_real_kernel(self):
        self._report_and_goal()
        self.assertTrue(run_to_acceptance(self.conductor, 'task'))
        self.assertEqual(self.store.load_task('task').record.status, 'completed')
        self.assertTrue(goal_summary(self.store, 'task')['verified'])
        published = read_dag_research(store=self.store, evidence=self.evidence, task_id='task')
        binding = published['closure_contract']['formal_report_binding']
        self.assertTrue(binding['reviewed'])
        self.assertIn(b'benign marker', self.evidence.read_bytes('task', binding['artifact_refs'][0]))
        navigation = published['artifact_refs']['analysis_report.md']
        self.assertEqual(Path(navigation['path']).read_bytes(),
                         self.evidence.read_bytes('task', navigation['evidence_id']))
        self.assertEqual(published['task_status'], 'completed')

    def _empty_plan(self, task_id):
        self.store.append_event(self.ids.mint('evt'), {'kind': 'plan', 'task_id': task_id,
            'lead_session_id': 'controlled-lead', 'stop_recommendation': True,
            'operator_note_count': 0, 'work_results': work_results(self.store, task_id)})
        return PlanRoundResult('controlled-lead', stop_recommendation=True)

    def test_valid_negative_is_terminal_for_assessment_not_for_original_goal(self):
        self.verdict = 'unresolved'
        self._report_and_goal()
        self.assertFalse(settle_verification(self.store, self.ids, 'task', evidence=self.evidence))
        self.assertEqual(self.store.load_task('task').record.status, 'running')
        self.assertFalse(request_verification(self.store, self.ids, 'task', self.report, evidence=self.evidence))
        self.assertEqual(len(self.store.list_events('task', kinds=('goal_verification_requested',))), 1)
        with patch.object(self.conductor, 'plan_round', side_effect=self._empty_plan):
            self.assertFalse(run_to_acceptance(self.conductor, 'task'))
        self.assertEqual(self.store.load_task('task').record.status, 'blocked')
        self.assertEqual(len(requests(self.store, 'task')), 1)
        published = read_dag_research(store=self.store, evidence=self.evidence, task_id='task')
        self.assertTrue(Path(published['constrained_report']['report_path']).is_file())
        self.assertFalse(published['closure_contract']['original_goal_achieved'])

    def test_ordinary_dag_without_goal_requires_exact_review_before_convergence(self):
        task = self.store.load_task('task')
        self.store.save_task(Stored(replace(task.record, goal_criteria=()), task.revision))
        self.assertFalse(is_converged(self.store, 'task'))
        ensure_request(self.store, self.ids, self.evidence, 'task', 'Controlled closure.',
                       purpose='closure_report')
        self._finish_report()
        self.assertTrue(is_converged(self.store, 'task'))
        self.assertEqual(settle_terminal_task_status(self.store, self.ids, 'task'), 'completed')

    def test_epoch_waits_for_current_planning_and_operator_clearance(self):
        from plumb.workflow.conductor.planning_status import clear_problem, record_problem
        from plumb.workflow.dag_engine import current_dag_epoch, should_advance_epoch

        task = self.store.load_task('task')
        self.store.save_task(Stored(replace(task.record, goal_criteria=()), task.revision))
        epoch, revision = self.store._repo.load('dag_epochs', 'task')
        self.store._repo.save('dag_epochs', 'task', {**epoch, 'max_epochs': 2}, revision)
        publish_packet(self.store, task_id='task', port_type=PortType.CREDENTIAL_INVENTORY,
            producer_expert_id='cred_config_hunter', work_order_id='source',
            capabilities=['auth_ready'], summary_meta={'credential_count': 1}, epoch=1)
        self.assertTrue(should_advance_epoch(self.store, 'task'))
        record_problem(self.store, self.ids, 'task', 'failed-lead', 'Lead execution failed.',
                       self.clock.now(), kind='execution_failed')
        self.assertFalse(self.conductor._advance_epoch_before_report(self.store, 'task'))
        self.assertEqual(current_dag_epoch(self.store, 'task'), 1)
        clear_problem(self.store, self.ids, 'task', self.clock.now(), reason='Operator continued.')
        self.store.create_work_order(WorkOrder('paused', 'task', 'Paused research', ('Read',),
                                               'reader', status='paused'))
        self.assertFalse(self.conductor._advance_epoch_before_report(self.store, 'task'))
        work = self.store.load_work_order('paused')
        self.store.save_work_order(Stored(replace(work.record, status='blocked'), work.revision))
        self.store.append_decision(self.ids.mint('op'), {'task_id': 'task', 'by': 'operator',
                                                       'disposition': 'pending_approval'})
        self.assertFalse(self.conductor._advance_epoch_before_report(self.store, 'task'))
        self.assertEqual(current_dag_epoch(self.store, 'task'), 1)
        self.store.append_decision(self.ids.mint('op'), {'task_id': 'task', 'by': 'operator',
                                                       'disposition': 'approved'})
        self.assertTrue(self.conductor._advance_epoch_before_report(self.store, 'task'))
        self.assertEqual(current_dag_epoch(self.store, 'task'), 2)
        self.assertIn('task', self.conductor._reroute_plan_needed)
        self.assertEqual(requests(self.store, 'task'), [])

    def test_publication_failure_is_visible_and_retry_preserves_goal(self):
        self._report_and_goal()
        with patch('plumb.workflow.dag_engine.publish_dag_final_outputs', side_effect=OSError('disk unavailable')):
            self.assertTrue(run_to_acceptance(self.conductor, 'task'))
        summary = research_summary(self.store, 'task')
        self.assertEqual(summary['report_publication']['status'], 'failed')
        self.assertTrue(goal_summary(self.store, 'task')['verified'])
        self.assertTrue(run_to_acceptance(self.conductor, 'task'))
        self.assertEqual(research_summary(self.store, 'task')['report_publication']['status'], 'published')
        self.assertEqual(self.store.load_task('task').record.status, 'completed')

    def test_provisional_claim_is_reported_as_unaccepted_without_becoming_port_input(self):
        self.store.create_work_order(WorkOrder('partial', 'task', 'Unreviewed branch', ('Check',),
                                               'free_auditor', status='blocked', attempts=1))
        self.evidence.put('task', 'partial-artifact', b'Unaccepted finding claim.', kind='expert_artifact')
        delivery_id = self.ids.mint('del')
        self.store.append_delivery(delivery_id, {'delivery_id': delivery_id, 'work_order_id': 'partial',
            'session_id': 'partial-session', 'attempt': 1, 'disposition': 'partial',
            'reason': 'Missing independent proof.', 'output': {},
            'artifacts': [{'artifact_ref': 'partial-artifact', 'evidence_refs': ['raw-1']}]})
        packet = publish_packet(self.store, task_id='task', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='partial', status='provisional',
            delivery_id=delivery_id)
        self.assertTrue(request_verification(self.store, self.ids, 'task', self.report, evidence=self.evidence))
        request = requests(self.store, 'task')[-1]
        work = self.store.load_work_order(request['work_order_id']).record
        self.assertNotIn(packet['packet_id'], [key for ids in work.port_bindings.values() for key in ids])
        facts = json.loads(self.evidence.read_bytes('task', request['snapshot_ref']))
        self.assertEqual(next(row for row in facts['deliveries'] if row['work_order_id'] == 'partial')['disposition'],
                         'partial')
        self._finish_report()
        self.assertEqual(self.store.load_work_order('partial').record.status, 'blocked')

    def test_report_currentness_ignores_own_goal_work_but_tracks_new_epoch(self):
        self._report_and_goal()
        self.assertTrue(report_state(self.store, 'task')['current'])
        epoch, revision = self.store._repo.load('dag_epochs', 'task')
        self.store._repo.save('dag_epochs', 'task', {**epoch, 'epoch': epoch['epoch'] + 1}, revision)
        self.assertEqual(report_state(self.store, 'task')['status'], 'stale')
        self.assertFalse(goal_summary(self.store, 'task')['assessment_current'])

    def test_new_domain_work_invalidates_report_and_goal(self):
        self._report_and_goal()
        self.store.create_work_order(WorkOrder('new-source', 'task', 'New research', ('Read',), 'reader'))
        self.assertFalse(report_state(self.store, 'task')['current'])
        self.assertFalse(goal_summary(self.store, 'task')['assessment_current'])

    def test_optional_wait_needs_exact_report_and_cannot_hide_hard_wait(self):
        self.store.create_work_order(WorkOrder('optional', 'task', 'Optional preparation', ('Prepare',),
            'code_restorer', status='waiting', waiting_for='external_input'))
        self.store.create_work_order(WorkOrder('hard', 'task', 'Required original', ('Read',),
            'reader', status='waiting', waiting_for='external_input'))
        scopes = lambda _store, _task, work_id: {'dependency_scope':
            'controller_config_optional' if work_id == 'optional' else 'product_materials'}
        with patch('plumb.kernel.external_input.work_external_input_scope', side_effect=scopes):
            self.assertTrue(_active_work(self.store, 'task', allow_optional=True))
            ensure_request(self.store, self.ids, self.evidence, 'task', 'Optional preparation is unavailable.',
                           purpose='closure_report')
            self._finish_report()
            self.assertTrue(report_state(self.store, 'task')['reviewed'])
            self.assertTrue(_active_work(self.store, 'task', allow_optional=True))
            with patch('plumb.kernel.external_input.work_external_input_scope',
                       return_value={'dependency_scope': 'controller_config_optional'}):
                self.assertFalse(_active_work(self.store, 'task', allow_optional=True))

    def test_application_cleanup_remains_independent_of_met_goal(self):
        self._report_and_goal()
        report = report_state(self.store, 'task')
        source = next(row for row in self.store.list_deliveries_for_work_order(report['work_order_id'])
                      if row['delivery_id'] == report['delivery_id'])
        application = {'task_id': 'task', 'session_id': source['session_id'],
                       'status': 'retained', 'cleanup_confirmed': False}
        self.store._repo.save('application_resources', 'app', application, 0)
        self.assertTrue(run_to_acceptance(self.conductor, 'task'))
        self.store._repo.save('application_resources', 'app', {**application, 'cleanup_confirmed': True}, 1)
        summary = goal_summary(self.store, 'task')
        self.assertTrue(summary['verified'])
        self.assertTrue(summary['assessment_current'])
        self.assertEqual(summary['coverage'][0]['verdict'], 'met')

    def test_artifact_and_exit_only_originals_are_assigned_to_new_goal(self):
        original = self.store.list_deliveries_for_work_order('source')[0]
        delivery_id = self.ids.mint('del')
        self.store.append_delivery(delivery_id, {**original, 'delivery_id': delivery_id,
            'artifacts': [{'artifact_ref': 'file-1', 'evidence_refs': ['artifact-only-original']}],
            'output': {**original['output'], 'exit_gate_coverage': [{'evidence_refs': ['exit-only-original']}]}})
        self.assertEqual(set(raw_inputs(self.store, 'task')),
                         {'raw-1', 'file-1', 'artifact-only-original', 'exit-only-original'})
        self.assertEqual(set(raw_inputs(self.store, 'task', version=1)), {'raw-1', 'file-1'})

    def test_zero_positive_ordinary_report_requires_review_and_protocol_failure_stays_blocked(self):
        self.evidence.put('task', 'report-file', b'# Simulation report\nNo positive findings.', kind='expert_artifact')
        work = WorkOrder('ordinary-report', 'task', 'Report', ('Report evidence.',), 'report_writer', attempts=1)
        delivery = Delivery(work.work_order_id, 'complete', goal_coverage=(
            CoverageItem('Report evidence.', 'met', ('raw-1',), 'The original evidence was checked.'),))
        artifacts = [{'artifact_ref': 'report-file', 'relative_path': 'analysis_report.md',
                      'media_type': 'text/markdown', 'evidence_refs': ['raw-1']}]
        outcome = gate_delivery(delivery, work.acceptance, self.evidence, 'task', None,
            expected_work_order_id=work.work_order_id, work_order=work, store=self.store, artifacts=artifacts)
        self.assertEqual(outcome.disposition, 'review_required', outcome.reason)
        self.store.create_work_order(replace(work, status='blocked', waiting_for='exit_review_format_blocked'))
        delivery_id = self.ids.mint('del')
        self.store.append_delivery(delivery_id, {'delivery_id': delivery_id, 'work_order_id': work.work_order_id,
            'session_id': 'report-session', 'attempt': 1, 'disposition': 'review_required',
            'reason': outcome.reason, 'artifacts': artifacts})
        _degrade_unrecoverable_review_protocol_failures(self.store, self.ids, 'task', evidence=self.evidence)
        self.assertEqual(self.store.load_work_order(work.work_order_id).record.status, 'blocked')
        self.assertEqual(len(self.store.list_deliveries_for_work_order(work.work_order_id)), 1)
