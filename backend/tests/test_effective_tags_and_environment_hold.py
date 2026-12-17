from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from plumb.kernel.effective_tags import (
    ENVIRONMENT_CHANGING, PUBLIC_INTELLIGENCE_ONLY, RUNTIME_DEPENDENT,
    STATIC_MATERIAL_DEPENDENT, effective_tags_for, runtime_environment_sensitive,
)
from plumb.kernel.ids import IdSequencer
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.store import KernelStore, Stored
from plumb.persistence.repository import Repository
from plumb.service.environment_changes import (
    HELD, _consumer_cleanup_refusal, _hold, active_holds, repair_hold_refusal,
    repair_session_held,
)


class EffectiveTagsAndEnvironmentHoldTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = KernelStore(Repository(Path(self.temp.name) / 'store.db'))
        self.ids = IdSequencer(path=Path(self.temp.name) / 'ids.db')
        self.ids.seed('evt', 1)
        self.store.create_task(Task(
            'task-1', 'product-1', 'continue research', 'authorized',
            'simulation_only'))
        self.store._repo.save('task_capabilities', 'task-1', {
            'node': {'node_id': 'node-1', 'host': '203.0.113.1', 'port': 22},
        }, 0)
        self.store._repo.save('work_orders', 'wo-owner', {
            'work_order_id': 'wo-owner',
            'task_id': 'task-1',
            'goal': 'deploy target',
            'acceptance': [],
            'expert_id': 'deployment_engineer',
            'status': 'running',
            'attempts': 0,
            'parent_delivery': None,
            'targets': (),
            'operation': 'research',
            'inputs': (),
            'input_media': {},
            'research_stage': 'lab:environment:deployment',
            'research_questions': (),
            'research_subjects': (),
            'research_required_inputs': (),
            'priority': 0,
            'waiting_for': '',
            'wait_reason': '',
            'wait_generation': None,
            'expert_exit_gate': {},
            'artifact_contract': {},
            'expert_forbidden': (),
            'exit_review_for': '',
            'exit_review_attempt': 0,
            'exit_review_delivery': '',
            'exit_review_artifact_refs': (),
            'depends_on': (),
            'dependency_inputs': (),
            'material_dependencies': (),
            'replacement_of': '',
            'replacement_reason': '',
            'material_requirements': (),
            'production_kind': '',
            'effective_tags': [ENVIRONMENT_CHANGING, RUNTIME_DEPENDENT],
            'prerequisite_request_ids': (),
            'profile_source_session_id': '',
            'acceptance_scope': '',
        }, 0)
        self.store.append_event('evt-1', {
            'kind': HELD,
            'task_id': 'task-1',
            'work_order_id': 'wo-owner',
            'session_id': 'sess-owner',
            'hold_id': 'environment-hold-1',
            'node': {'node_id': 'node-1', 'host': '203.0.113.1', 'port': 22},
            'tool': 'plumb_lab_run',
            'arguments': {'command': 'true'},
            'affected_consumers': [],
            'route_ids': [],
            'environment_generation': 1,
            'simulation': True,
        })

    def tearDown(self):
        self.temp.cleanup()

    def _work(self, work_order_id, expert_id, stage):
        return WorkOrder(
            work_order_id=work_order_id, task_id='task-1',
            goal='discovery', acceptance=('evidence',), expert_id=expert_id,
            status='pending', research_stage=stage,
        )

    def test_local_frozen_static_and_public_work_are_not_blocked_by_shared_hold(self):
        from unittest.mock import patch
        import plumb.kernel.effective_tags as effective_tags_mod

        static = replace(self._work('wo-static', 'vuln_code_exec', 'lab:static'),
                         inputs=('frozen-local-evidence',))
        public = self._work('wo-public', 'public_intel_fixture', 'lab:static')
        with patch.object(effective_tags_mod, 'PUBLIC_INTELLIGENCE_EXPERTS', frozenset(('public_intel_fixture',))):
            self.assertEqual(repair_hold_refusal(self.store, static), None)
            self.assertEqual(repair_hold_refusal(self.store, public), None)
            self.assertEqual(effective_tags_for(public), (PUBLIC_INTELLIGENCE_ONLY,))

    def test_static_material_work_does_not_wait_for_a_shared_hold(self):
        static = self._work('wo-unfrozen-static', 'arch_analyst', 'lab:static')
        self.assertIsNone(repair_hold_refusal(self.store, static))
        code_restorer = self._work('wo-restorer', 'code_restorer', 'lab:static')
        api_extractor = self._work('wo-api-extractor', 'api_extractor', 'lab:static')
        self.assertEqual(effective_tags_for(code_restorer), (STATIC_MATERIAL_DEPENDENT,))
        self.assertEqual(effective_tags_for(api_extractor), (STATIC_MATERIAL_DEPENDENT,))
        self.assertIsNone(repair_hold_refusal(self.store, code_restorer))
        self.assertIsNone(repair_hold_refusal(self.store, api_extractor))
        code_exec = self._work('wo-code-exec', 'vuln_code_exec', 'lab:static')
        route_bypass = self._work('wo-route-bypass', 'vuln_route_bypass', 'lab:static')
        generic_static_auditor = self._work('wo-generic-auditor', 'vuln_generic_auditor', 'lab:static')
        self.assertIsNone(repair_hold_refusal(self.store, code_exec))
        self.assertIsNone(repair_hold_refusal(self.store, route_bypass))
        self.assertEqual(effective_tags_for(generic_static_auditor),
                         (STATIC_MATERIAL_DEPENDENT,))
        self.assertIsNone(repair_hold_refusal(self.store, generic_static_auditor,
                                               remote_action=True))

    def test_runtime_and_environment_work_remain_blocked(self):
        runtime = self._work('wo-runtime', 'surface_mapper', 'lab:dynamic')
        environment = self._work('wo-environment', 'deployment_engineer', 'lab:environment:deployment')
        self.assertEqual(repair_hold_refusal(self.store, runtime)['code'], 'shared_environment_hold')
        self.assertEqual(repair_hold_refusal(self.store, environment)['code'], 'shared_environment_hold')

    def test_static_audits_keep_remote_read_actions_alongside_a_shared_hold(self):
        static = self._work('wo-static', 'arch_analyst', 'lab:static')
        code_exec = self._work('wo-code-exec-remote', 'vuln_code_exec', 'lab:static')
        route_bypass = self._work('wo-route-bypass-remote', 'vuln_route_bypass', 'lab:static')
        self.assertIsNone(repair_hold_refusal(self.store, static, remote_action=True))
        self.assertIsNone(repair_hold_refusal(self.store, code_exec, remote_action=True))
        self.assertIsNone(repair_hold_refusal(self.store, route_bypass, remote_action=True))

    def test_runtime_expert_cannot_get_a_static_scheduling_exemption(self):
        runtime = self._work('wo-runtime-label', 'surface_mapper', 'lab:static')
        self.assertEqual(effective_tags_for(runtime), (RUNTIME_DEPENDENT,))
        self.assertEqual(repair_hold_refusal(self.store, runtime)['code'], 'shared_environment_hold')

    def test_sensitive_stages_take_precedence_over_static_rolls(self):
        static_roll_dynamic = self._work('wo-static-dynamic', 'arch_analyst', 'lab:dynamic')
        public_roll_dynamic = self._work('wo-public-dynamic', 'intel_scout', 'lab:dynamic')
        self.assertEqual(effective_tags_for(static_roll_dynamic), (RUNTIME_DEPENDENT,))
        self.assertEqual(effective_tags_for(public_roll_dynamic), (RUNTIME_DEPENDENT,))
        self.assertEqual(
            repair_hold_refusal(self.store, static_roll_dynamic)['code'],
            'shared_environment_hold')
        self.assertEqual(
            repair_hold_refusal(self.store, public_roll_dynamic)['code'],
            'shared_environment_hold')

    def test_persisted_runtime_tags_take_precedence_over_static_identity(self):
        work = replace(
            self._work('wo-explicit-runtime', 'arch_analyst', 'lab:static'),
            effective_tags=(RUNTIME_DEPENDENT,),
        )
        self.store.create_work_order(work)
        stored = self.store.load_work_order('wo-explicit-runtime')
        self.assertIn(RUNTIME_DEPENDENT, stored.record.effective_tags)
        self.assertEqual(
            repair_hold_refusal(self.store, stored.record)['code'], 'shared_environment_hold')
        updated = self.store.save_work_order(
            Stored(stored.record.with_status('running'), stored.revision))
        self.assertIn(RUNTIME_DEPENDENT, updated.record.effective_tags)
        self.assertEqual(
            repair_hold_refusal(self.store, updated.record)['code'], 'shared_environment_hold')

    def test_create_work_order_persists_effective_tags(self):
        self.store.create_work_order(self._work('wo-persist', 'arch_analyst', 'lab:static'))
        record = self.store.load_work_order('wo-persist').record
        self.assertEqual(record.effective_tags, (STATIC_MATERIAL_DEPENDENT,))
        self.assertEqual(record.as_dict()['effective_tags'], [STATIC_MATERIAL_DEPENDENT])

    def test_saving_after_expert_rebinding_recomputes_tags(self):
        self.store.create_work_order(self._work('wo-rebind', 'arch_analyst', 'lab:static'))
        stored = self.store.load_work_order('wo-rebind')
        updated = stored.record.with_expert('surface_mapper')
        # Admission happens before the rebind is saved; it must still see the new runtime role.
        self.assertTrue(runtime_environment_sensitive(updated))
        self.assertEqual(
            repair_hold_refusal(self.store, updated)['code'], 'shared_environment_hold')
        saved = self.store.save_work_order(Stored(updated, stored.revision))
        self.assertIn(RUNTIME_DEPENDENT, saved.record.effective_tags)
        self.assertEqual(
            repair_hold_refusal(self.store, saved.record)['code'], 'shared_environment_hold')

    def test_extractor_is_static_material_work_not_cancelled_by_shared_hold(self):
        extractor = self._work('wo-extractor', 'extractor', 'lab:static')
        self.assertEqual(effective_tags_for(extractor), (STATIC_MATERIAL_DEPENDENT,))
        self.assertFalse(runtime_environment_sensitive(extractor))
        self.store.create_work_order(extractor)
        self.store.create_session(Session('sess-extractor', 'wo-extractor', 'task-1', 'expert'))
        environment = self._work('wo-extractor-environment', 'deployment_engineer',
                                 'lab:environment:deployment')
        self.store.create_work_order(environment)
        self.ids.seed('environment-hold', 2)
        hold = _hold(self.store, self.ids, environment, 'plumb_lab_run',
                     {'command': 'true'}, 'call-hold-extractor', 'sess-extractor-owner')
        self.assertNotIn('sess-extractor', {row['session_id'] for row in hold['affected_consumers']})
        self.assertFalse(repair_session_held(self.store, 'task-1', 'sess-extractor'))

    def test_hold_affects_only_runtime_consumers_when_local_static_work_is_parallel(self):
        definitions = (
            ('wo-hold-static', 'arch_analyst', 'sess-hold-static'),
            ('wo-hold-public', 'intel_scout', 'sess-hold-public'),
            ('wo-hold-runtime', 'surface_mapper', 'sess-hold-runtime'),
        )
        for work_order_id, expert_id, session_id in definitions:
            work = self._work(work_order_id, expert_id, 'lab:static')
            if expert_id == 'arch_analyst':
                work = replace(work, inputs=('frozen-local-evidence',))
            self.store.create_work_order(work)
            self.store.create_session(Session(session_id, work_order_id, 'task-1', 'expert'))
        unfrozen = self._work('wo-unfrozen-static', 'arch_analyst', 'lab:static')
        self.store.create_work_order(unfrozen)
        self.store.create_session(Session('sess-unfrozen-static', 'wo-unfrozen-static',
                                          'task-1', 'expert'))
        environment = self._work('wo-hold-environment', 'deployment_engineer',
                                  'lab:environment:deployment')
        self.store.create_work_order(environment)
        self.ids.seed('environment-hold', 2)
        hold = _hold(self.store, self.ids, environment, 'plumb_lab_run',
                     {'command': 'true'}, 'call-hold', 'sess-hold-environment')
        self.assertEqual([row['work_order_id'] for row in hold['affected_consumers']],
                         ['wo-hold-runtime'])
        self.assertTrue(repair_session_held(self.store, 'task-1', 'sess-hold-runtime'))
        self.assertFalse(repair_session_held(self.store, 'task-1', 'sess-unfrozen-static'))
        self.assertFalse(repair_session_held(self.store, 'task-1', 'sess-hold-static'))
        self.assertFalse(repair_session_held(self.store, 'task-1', 'sess-hold-public'))
        self.assertEqual(_consumer_cleanup_refusal(self.store, hold)['code'],
                         'consumer_cleanup_pending')

    def test_hold_owner_is_not_cancelled_by_its_own_hold(self):
        with tempfile.TemporaryDirectory() as root:
            store = KernelStore(Repository(Path(root) / 'store.db'))
            store.create_task(Task('task-owner', 'product-1', 'continue research', 'authorized',
                                    'simulation_only'))
            store._repo.save('task_capabilities', 'task-owner', {
                'node': {'node_id': 'node-owner', 'host': '198.51.100.1', 'port': 22},
            }, 0)
            owner = WorkOrder(
                'wo-owner-alone', 'task-owner', 'deploy target', ('deploy target',),
                'deployment_engineer', status='running',
                research_stage='lab:environment:deployment')
            store.create_work_order(owner)
            store.create_session(Session('sess-owner-alone', 'wo-owner-alone', 'task-owner', 'expert'))
            store.append_event('evt-owner-alone', {
                'kind': HELD,
                'task_id': 'task-owner',
                'work_order_id': 'wo-owner-alone',
                'session_id': 'sess-owner-alone',
                'hold_id': 'environment-hold-owner-alone',
                'node': {'node_id': 'node-owner', 'host': '198.51.100.1', 'port': 22},
                'tool': 'plumb_lab_run',
                'arguments': {'command': 'true'},
                'affected_consumers': [],
                'route_ids': [],
                'environment_generation': 1,
                'simulation': True,
            })
            self.assertFalse(repair_session_held(store, 'task-owner', 'sess-owner-alone'))

    def test_historical_affected_static_consumer_stays_frozen(self):
        work = replace(self._work('wo-legacy-static', 'arch_analyst', 'lab:static'),
                       inputs=('frozen-local-evidence',))
        self.store.create_work_order(work)
        self.store.create_session(Session('sess-legacy-static', 'wo-legacy-static', 'task-1', 'expert'))
        self.store.append_event('evt-legacy-hold', {
            'kind': HELD,
            'task_id': 'task-1',
            'work_order_id': 'wo-legacy-owner',
            'session_id': 'sess-legacy-owner',
            'hold_id': 'environment-hold-legacy',
            'node': {'node_id': 'node-1', 'host': '203.0.113.1', 'port': 22},
            'tool': 'plumb_lab_run',
            'arguments': {'command': 'true'},
            'affected_consumers': [
                {'task_id': 'task-1', 'work_order_id': 'wo-legacy-static',
                 'session_id': 'sess-legacy-static'},
            ],
            'route_ids': [],
            'environment_generation': 1,
            'simulation': True,
        })
        self.assertTrue(repair_session_held(self.store, 'task-1', 'sess-legacy-static'))
        refusal = _consumer_cleanup_refusal(
            self.store,
            next(row for row in active_holds(self.store)
                 if row['hold_id'] == 'environment-hold-legacy'))
        self.assertEqual(refusal['code'], 'consumer_cleanup_pending')

        legacy_session = self.store.load_session('sess-legacy-static')
        self.store.save_session(Stored(
            legacy_session.record.with_status('finished').released(), legacy_session.revision))
        self.store.create_session(Session('sess-legacy-replacement', 'wo-legacy-static',
                                          'task-1', 'expert'))
        self.assertFalse(repair_session_held(self.store, 'task-1', 'sess-legacy-replacement'))

    def test_healthy_parallel_readonly_material_does_not_block_consumer_cleanup(self):
        static_work = self._work('wo-healthy-static', 'extractor', 'lab:static')
        self.store.create_work_order(replace(static_work, status='running'))
        self.store.create_session(Session('sess-healthy-static', 'wo-healthy-static',
                                          'task-1', 'expert', status='running'))
        self.store._repo.save('lab_operations', 'lab-healthy-material', {
            'operation_id': 'lab-healthy-material',
            'task_id': 'task-1',
            'work_order_id': 'wo-healthy-static',
            'session_id': 'sess-healthy-static',
            'operation': 'material',
            'operation_effect': {'version': 1, 'classification': 'source_read', 'tokens': []},
            'status': 'running',
            'cleanup_confirmed': False,
            'resource': ['203.0.113.1', 22],
        }, 0)
        self.assertIsNone(_consumer_cleanup_refusal(self.store, active_holds(self.store)[0]))

    def test_unclean_static_operation_still_blocks_consumer_cleanup(self):
        self.store._repo.save('lab_operations', 'lab-static-1', {
            'task_id': 'task-1',
            'work_order_id': 'wo-independent-static',
            'session_id': 'sess-static',
            'status': 'running',
            'cleanup_confirmed': False,
            'resource': ['203.0.113.1', 22],
        }, 0)
        self.store._repo.save('work_orders', 'wo-independent-static', {
            'work_order_id': 'wo-independent-static',
            'task_id': 'task-1',
            'goal': 'static analysis',
            'acceptance': [],
            'expert_id': 'arch_analyst',
            'status': 'running',
            'effective_tags': [STATIC_MATERIAL_DEPENDENT],
        }, 0)
        refusal = _consumer_cleanup_refusal(self.store, active_holds(self.store)[0])
        self.assertEqual(refusal['code'], 'consumer_cleanup_pending')


if __name__ == '__main__':
    unittest.main()
