"""Regression tests for pre-SSH lab validation hold leaks and localized runtime gap reroute.

Covers the 4-layer systemic fix:
1. Session env-var expansion ($PLUMB_SESSION_WORK / $PLUMB_SESSION_OUT / $PLUMB_SESSION_ROOT / $TMPDIR)
   and traversal rejection in `_validated_cleanup_paths`, plus `LabPreExecutionValidationError`.
2. Pure pre-admission `validate_run_args` in `prepare_call` so invalid `plumb_lab_run` arguments are
   refused BEFORE `prepare_repair_refusal` creates any `environment_change_held` lock.
3. Post-hold defensive safety: `ToolArgumentError`, `LabPreExecutionValidationError`, and
   `finish_refusal` stamp `cleanup_confirmed=True, remote_call_started=False` and immediately release
   holds; plus fail-closed historical recognition in `_call_cleanup_confirmed()`.
4. Bounded single-shot `localized_runtime_gap_reroute` in `ConductorLoop._block_idle()` when a
   localized `runtime_prerequisite_gap` coexists with independently executable branches.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from plumb.contracts.io_registry import PortType
from plumb.contracts.lab import LabAuthorization
from plumb.contracts.tool_errors import ToolArgumentError
from plumb.kernel import statuses
from plumb.kernel.ids import IdSequencer
from plumb.kernel.port_bus import publish_packet
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.store import KernelStore
from plumb.persistence.environment_state import initialize as initialize_environment
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.environment_changes import (
    HELD,
    RELEASED,
    _call_cleanup_confirmed,
    _is_pre_execution_validation_failure,
    active_holds,
    prepare_repair_refusal,
    record_change_admission,
    release_completed_call_hold,
)
from plumb.service.environment_hold_settlement import reconcile_holds
from plumb.service.lab import (
    LabPreExecutionValidationError,
    LabService,
    _expand_session_cleanup_path,
    _validated_cleanup_paths,
)
from plumb.service.lab_effects import operation_effect
from plumb.service.lab_resources import LabCallContext
from plumb.service.tool_admission import prepare_call
from plumb.service.tool_runtime import HostTools
from plumb.workflow.conductor.goal import build_convergence_audit
from plumb.workflow.conductor.loop import ConductorLoop, PlanRoundResult


class _FakeTransport:
    def __init__(self):
        self.run_calls = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def run(self, command, cwd, **kwargs):
        self.run_calls.append({'command': command, 'cwd': cwd, 'kwargs': kwargs})
        return {
            'status': 'succeeded',
            'exit_code': 0,
            'stdout': 'ok\n',
            'stderr': '',
            'cleanup_confirmed': True,
        }


class CleanupPathExpansionAndPreExecValidationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = KernelStore(Repository(root / 'store.db'))
        self.evidence = EvidenceStore(root / 'evidence')
        self.ids = IdSequencer(path=root / 'ids.db')
        self.node_public = {
            'node_id': 'lab',
            'host': '203.0.113.22',
            'port': 22,
            'dedicated': True,
            'authorized': True,
            'allow_setup': True,
            'remote_root': '/srv/plumb',
            'product_dir': '/product/demo-app',
        }
        self.node = SimpleNamespace(
            **self.node_public,
            auth=SimpleNamespace(password='secret'),
            public=lambda: dict(self.node_public),
        )
        self.transport = _FakeTransport()
        self.lab = LabService(
            store=self.store,
            evidence=self.evidence,
            ids=self.ids,
            node_resolver=lambda node_id: self.node if node_id == 'lab' else None,
            transport_factory=lambda _node: self.transport,
        )

    def _seed_task_with_deploy(self, task_id='task-2', work_order_id='wo-10', session_id='sess-16'):
        task = Task(
            task_id, 'demo-app', 'audit demo app', '203.0.113.22:/product/demo-app',
            'simulation_only', status=statuses.RUNNING,
        )
        self.store.create_task(task)
        bind_research_contract(self.store, task, 1.0)
        self.store._repo.save('task_capabilities', task_id, {
            'task_id': task_id,
            'node': dict(self.node_public),
            'services': [],
            'environment_workflow': True,
            'remote_target': {'path': '/product/demo-app'},
        }, 0)
        self.store._repo.save('lab_authorizations', task_id, LabAuthorization(
            task_id=task_id,
            node=dict(self.node_public),
            local_roots=(),
            remote_paths=('/product/demo-app',),
            allow_setup=True,
            owner='testowner123',
        ).as_dict(), 0)
        initialize_environment(self.store, self.ids, task_id)
        self.store.append_decision(self.ids.mint('op'), {
            'task_id': task_id, 'by': 'operator', 'disposition': 'approved',
        })
        wo = WorkOrder(
            work_order_id, task_id, 'investigate optional subcomponent', ('done',), 'deployment_engineer',
            status=statuses.RUNNING, research_stage='lab:environment:deployment',
        )
        self.store.create_work_order(wo)
        persisted = self.store.load_work_order(work_order_id).record
        sess = Session(
            session_id, work_order_id, task_id, 'expert',
            status=statuses.SESSION_RUNNING, agent_id='agent-5',
            lease_owner='owner', lease_expires_at=9_999_999_999.0, heartbeat_at=1.0,
        )
        self.store.create_session(sess)
        self.store._repo.save('agents', 'agent-5', {
            'agent_id': 'agent-5', 'task_id': task_id, 'expert_id': 'deployment_engineer',
            'active_session_id': session_id,
        }, 0)
        from plumb.workflow.conductor.impact import work_basis
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'research_work_claimed', 'task_id': task_id,
            'work_order_id': work_order_id, 'session_id': session_id,
            'lease_owner': 'owner', 'approved_contract': work_basis(persisted),
            'bound_contract': work_basis(persisted),
            'action_permit': {'kind': 'ordinary'}, 'simulation': True,
        })
        return persisted, sess

    def test_cleanup_paths_expand_session_vars_and_reject_traversal(self):
        workspace = '/srv/plumb/tasks/task-2/sessions/sess-16'
        expanded = _validated_cleanup_paths(
            [
                '$PLUMB_SESSION_WORK/extract',
                '${PLUMB_SESSION_OUT}/dump.txt',
                '$PLUMB_SESSION_ROOT/cache',
                '${TMPDIR}/scratch',
                '$PLUMB_SESSION_WORK',
                '/var/plumb/direct.log',
            ],
            workspace=workspace,
        )
        self.assertEqual(
            expanded,
            [
                f'{workspace}/work/extract',
                f'{workspace}/out/dump.txt',
                f'{workspace}/cache',
                f'{workspace}/tmp/scratch',
                f'{workspace}/work',
                '/var/plumb/direct.log',
            ],
        )

        # Prefix boundary safety: $PLUMB_SESSION_WORK_OTHER must NOT be expanded
        self.assertEqual(
            _expand_session_cleanup_path('$PLUMB_SESSION_WORK_OTHER/file', workspace),
            '$PLUMB_SESSION_WORK_OTHER/file',
        )

        for bad in (
            ['$PLUMB_SESSION_WORK/../escape'],
            ['/var/plumb/../etc/passwd'],
            ['relative/extract'],
            ['$UNKNOWN_VAR/extract'],
            [''],
            'not-a-list',
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(LabPreExecutionValidationError):
                    _validated_cleanup_paths(bad, workspace=workspace)

    def test_lab_run_expands_session_cleanup_path_before_transport(self):
        self._seed_task_with_deploy()
        owner = LabCallContext('task-2', 'wo-10', 'agent-5', 'sess-16')
        result = self.lab.run(
            'task-2',
            'mkdir -p "$PLUMB_SESSION_WORK/extract"',
            context=owner,
            cleanup_paths=['$PLUMB_SESSION_WORK/extract'],
        )
        self.assertEqual(result['status'], 'succeeded')
        self.assertEqual(len(self.transport.run_calls), 1)
        expected_cleanup = '/srv/plumb/task-2-testowner123/sessions/sess-16/work/extract'
        self.assertEqual(self.transport.run_calls[0]['kwargs']['cleanup_paths'], [expected_cleanup])

    def test_prepare_call_refuses_invalid_plumb_lab_run_before_creating_hold(self):
        self._seed_task_with_deploy()
        host = HostTools(SimpleNamespace(compute={'nodes': {}}), self.store, self.evidence, self.ids, lab=self.lab)
        owner = LabCallContext('task-2', 'wo-10', 'agent-5', 'sess-16')
        request = SimpleNamespace(
            task_id='task-2',
            role='expert',
            agent_id='agent-5',
            session_dir='/sessions/sess-16',
            publish_runtime=None,
            is_cancelled=lambda: False,
        )

        for idx, bad_args in enumerate((
            {'command': 'echo hi', 'cleanup_paths': ['relative/path']},
            {'command': 'echo hi', 'cleanup_paths': ['$PLUMB_SESSION_WORK/../escape']},
            {'command': 'echo hi', 'cwd': 'relative/cwd'},
            {'command': '   '},
        )):
            call_id = f'call-bad-{idx}'
            key = f'sess-16:{call_id}'
            effect = operation_effect('plumb_lab_run', bad_args)
            with self.subTest(bad_args=bad_args):
                prepared = prepare_call(
                    host, request, 'plumb_lab_run', bad_args, call_id, key, owner, effect, f'exec-{idx}'
                )
                self.assertIn('refusal', prepared)
                self.assertEqual(prepared['refusal']['status'], 'blocked')
                self.assertFalse(prepared['refusal']['remote_call_started'])
                # Critical invariant: ZERO environment holds or admissions created!
                self.assertEqual(active_holds(self.store), [])
                self.assertEqual(self.store.list_events('task-2', kinds=(HELD,)), [])
                self.assertEqual(self.store.list_events('task-2', kinds=('environment_change_admitted',)), [])
                self.assertEqual(len(self.transport.run_calls), 0)

        # Schema-rejected extra field raises ToolArgumentError before any hold is created.
        extra_args = {'command': 'echo hi', 'execution_timeout_s': -5}
        with self.assertRaises(ToolArgumentError):
            prepare_call(
                host, request, 'plumb_lab_run', extra_args, 'call-bad-extra', 'sess-16:call-bad-extra',
                owner, operation_effect('plumb_lab_run', extra_args), 'exec-extra',
            )
        self.assertEqual(active_holds(self.store), [])
        self.assertEqual(self.store.list_events('task-2', kinds=(HELD,)), [])

    def test_finish_refusal_after_hold_immediately_releases_hold(self):
        wo, _sess = self._seed_task_with_deploy()
        host = HostTools(SimpleNamespace(compute={'nodes': {}}), self.store, self.evidence, self.ids, lab=self.lab)
        owner = LabCallContext('task-2', 'wo-10', 'agent-5', 'sess-16')
        request = SimpleNamespace(
            task_id='task-2', role='expert', agent_id='agent-5',
            session_dir='/sessions/sess-16', publish_runtime=None, is_cancelled=lambda: False,
        )
        call_id = 'call-preinvoke-refusal'
        key = f'sess-16:{call_id}'
        args = {'command': 'echo mutate', 'cleanup_paths': ['/var/plumb/x']}
        effect = operation_effect('plumb_lab_run', args)
        self.assertIsNone(prepare_repair_refusal(
            self.store, self.ids, wo, 'plumb_lab_run', args, call_id, session_id='sess-16', effect=effect,
        ))
        record_change_admission(
            self.store, self.ids, wo, 'plumb_lab_run', args, call_id, session_id='sess-16', effect=effect,
        )
        self.store._repo.save('host_tool_calls', key, {
            **owner.ownership(), 'call_id': call_id, 'name': 'plumb_lab_run',
            'arguments': args, 'status': 'running', 'environment_generation': 0,
            'execution_id': 'exec-preinvoke', 'operation_effect': effect.as_dict(),
        }, 0)
        grant = self.store._repo.load('task_capabilities', 'task-2')[0]
        # Environment has no documented setup plan yet, so _admit_invocation refuses before _invoke.
        reply = host._call_owned(request, grant, 'plumb_lab_run', args, call_id, key, owner, effect, 'exec-preinvoke')
        self.assertEqual(reply['status'], 'blocked')
        self.assertIs(reply.get('remote_call_started'), False)
        self.assertEqual(active_holds(self.store), [])

    def test_preexec_validation_or_argument_error_after_hold_immediately_releases_hold(self):
        wo, _sess = self._seed_task_with_deploy()
        # Advance environment state past initial plan gate so _admit_invocation succeeds and _invoke runs.
        from plumb.contracts.environment import COLLECTION as ENV_COLLECTION
        env_row, env_rev = self.store._repo.load(ENV_COLLECTION, 'task-2')
        self.store._repo.save(
            ENV_COLLECTION, 'task-2',
            {**env_row, 'stage': 'readiness', 'status': 'ready',
             'deployment_policy': {'version': 2},
             'plan': {'steps': ['deploy'], 'evidence_ids': ['obs-plan-1']}},
            env_rev,
        )

        host = HostTools(SimpleNamespace(compute={'nodes': {}}), self.store, self.evidence, self.ids, lab=self.lab)
        owner = LabCallContext('task-2', 'wo-10', 'agent-5', 'sess-16')
        request = SimpleNamespace(
            task_id='task-2',
            role='expert',
            agent_id='agent-5',
            session_dir='/sessions/sess-16',
            publish_runtime=None,
            is_cancelled=lambda: False,
        )

        for idx, exc in enumerate((
            LabPreExecutionValidationError('Remote path must be absolute and must not traverse parents.'),
            ToolArgumentError('invalid argument shape', field='cleanup_paths'),
        )):
            call_id = f'call-posthold-{idx}'
            key = f'sess-16:{call_id}'
            args = {'command': 'echo mutate', 'cleanup_paths': ['/var/plumb/x']}
            effect = operation_effect('plumb_lab_run', args)
            with self.subTest(exc=type(exc).__name__):
                # Manually simulate a hold already created prior to _invoke raising pre-SSH error.
                self.assertIsNone(prepare_repair_refusal(
                    self.store, self.ids, wo, 'plumb_lab_run', args, call_id,
                    session_id='sess-16', effect=effect,
                ))
                record_change_admission(
                    self.store, self.ids, wo, 'plumb_lab_run', args, call_id,
                    session_id='sess-16', effect=effect,
                )
                self.assertEqual(len(active_holds(self.store)), 1)
                self.store._repo.save('host_tool_calls', key, {
                    **owner.ownership(), 'call_id': call_id, 'name': 'plumb_lab_run',
                    'arguments': args, 'status': 'running', 'environment_generation': 0,
                    'execution_id': f'exec-post-{idx}', 'operation_effect': effect.as_dict(),
                }, 0)

                grant = self.store._repo.load('task_capabilities', 'task-2')[0]
                invoke_called = []

                def failing_invoke(*_a, **_kw):
                    invoke_called.append(True)
                    raise exc

                orig_invoke = host._invoke
                try:
                    host._invoke = failing_invoke
                    reply = host._call_owned(
                        request, grant, 'plumb_lab_run', args, call_id, key, owner, effect, f'exec-post-{idx}',
                    )
                finally:
                    host._invoke = orig_invoke

                self.assertEqual(invoke_called, [True])
                self.assertEqual(reply['status'], 'failed')
                self.assertTrue(reply.get('cleanup_confirmed'))
                self.assertIs(reply.get('remote_call_started'), False)
                # Hold MUST be released immediately upon completion!
                self.assertEqual(active_holds(self.store), [])
                released = self.store.list_events('task-2', kinds=(RELEASED,))
                self.assertTrue(any(ev.get('released_call_id') == call_id for ev in released))

    def test_historical_poisoned_preexec_hold_reconciles_while_real_dirty_op_stays_held(self):
        wo, _sess = self._seed_task_with_deploy()
        args = {
            'command': '7z e -y -o"$PLUMB_SESSION_WORK/extract" /product/demo-app/bundle.zip',
            'cleanup_paths': ['$PLUMB_SESSION_WORK/extract'],
        }
        effect = operation_effect('plumb_lab_run', args)
        call_id = 'call_preexec-poisoned-1'

        # Exact reproduction of pre-SSH validation failure leaving a poisoned hold
        self.assertIsNone(prepare_repair_refusal(
            self.store, self.ids, wo, 'plumb_lab_run', args, call_id,
            session_id='sess-16', effect=effect,
        ))
        record_change_admission(
            self.store, self.ids, wo, 'plumb_lab_run', args, call_id,
            session_id='sess-16', effect=effect,
        )
        poisoned_call = {
            'task_id': 'task-2',
            'work_order_id': 'wo-10',
            'agent_id': 'agent-5',
            'session_id': 'sess-16',
            'call_id': call_id,
            'name': 'plumb_lab_run',
            'arguments': args,
            'status': 'finished',
            'invoked_at': 1700000000.123,
            'observed_at': None,
            'result': {
                'status': 'failed',
                'error': 'Remote path must be absolute and must not traverse parents.',
                'host_observation_id': 'host-observation-994',
                'mutation_scope': 'shared_or_unknown',
            },
            'raw_result': {
                'status': 'failed',
                'error': 'Remote path must be absolute and must not traverse parents.',
            },
            'operation_effect': effect.as_dict(),
        }
        self.store._repo.save('host_tool_calls', f'sess-16:{call_id}', poisoned_call, 0)

        self.assertTrue(_is_pre_execution_validation_failure(poisoned_call, poisoned_call['result']))
        self.assertTrue(_call_cleanup_confirmed(self.store, poisoned_call))
        with self.store.transaction() as tx:
            reconcile_holds(tx, self.ids, 'task-2')
        self.assertEqual(active_holds(self.store), [])

        # Fail-closed checks: observed_at set, operation_id present, or non-validation error MUST NOT pass!
        for label, mutated in (
            ('observed_at_set', {**poisoned_call, 'observed_at': 1797432560.0}),
            ('operation_id_present', {
                **poisoned_call,
                'result': {**poisoned_call['result'], 'operation_id': 'lab-999'},
            }),
            ('runtime_ssh_error', {
                **poisoned_call,
                'result': {'status': 'failed', 'error': 'SSH connection reset by peer'},
            }),
        ):
            with self.subTest(label=label):
                self.assertFalse(_is_pre_execution_validation_failure(mutated, mutated['result']))
                self.assertFalse(_call_cleanup_confirmed(self.store, mutated))

        # Verify a hold backed by an unknown runtime SSH failure stays active (fail-closed)
        dirty_call_id = 'call-ssh-reset'
        self.assertIsNone(prepare_repair_refusal(
            self.store, self.ids, wo, 'plumb_lab_run', args, dirty_call_id,
            session_id='sess-16', effect=effect,
        ))
        record_change_admission(
            self.store, self.ids, wo, 'plumb_lab_run', args, dirty_call_id,
            session_id='sess-16', effect=effect,
        )
        self.store._repo.save('host_tool_calls', f'sess-16:{dirty_call_id}', {
            **poisoned_call,
            'call_id': dirty_call_id,
            'result': {'status': 'failed', 'error': 'SSH connection reset by peer'},
        }, 0)
        self.assertEqual(release_completed_call_hold(self.store, self.ids, 'task-2', dirty_call_id), [])
        self.assertEqual(len(active_holds(self.store)), 1)


class LocalizedRuntimeGapRerouteTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.repo = Repository(root / 'store.db')
        self.store = KernelStore(self.repo)
        self.evidence = EvidenceStore(root / 'evidence')
        self.ids = IdSequencer()

    def _seed_localized_gap_task(self, task_id='task-demo-gap'):
        task = Task(
            task_id, 'demo-app', 'Audit demo app',
            'authorized', 'simulation_only', status=statuses.RUNNING,
        )
        self.store.create_task(task)
        self.repo.save('task_capabilities', task_id, {
            'task_id': task_id,
            'node': {'node_id': 'lab', 'host': '203.0.113.22', 'port': 22},
            'configured_preparation_tools': [],
        }, 0)
        self.repo.save('lab_authorizations', task_id, {
            'task_id': task_id,
            'node': {'node_id': 'lab', 'host': '203.0.113.22', 'port': 22},
        }, 0)

        # Core deployment + material extraction + code restoration completed
        wo_dep = WorkOrder(
            f'{task_id}-wo-1', task_id, 'Deploy core container', ('ready',), 'deployment_engineer',
            status=statuses.COMPLETED, research_stage='lab:environment:deployment',
        )
        self.store.create_work_order(wo_dep)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id=wo_dep.work_order_id,
            delivery_id=f'{task_id}-del-1', session_id=f'{task_id}-sess-1', artifacts=[],
            capabilities=('http_reachable',), summary_meta={'server_address': 'http://127.0.0.1:9287/'},
        )
        wo_ext = WorkOrder(
            f'{task_id}-wo-2', task_id, 'Extract materials', ('extracted',), 'extractor',
            status=statuses.COMPLETED,
        )
        self.store.create_work_order(wo_ext)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id=wo_ext.work_order_id,
            delivery_id=f'{task_id}-del-2', session_id=f'{task_id}-sess-2', artifacts=[],
            capabilities=('material_ready',),
        )
        wo_cr = WorkOrder(
            f'{task_id}-wo-3', task_id, 'Restore source', ('restored',), 'code_restorer',
            status=statuses.COMPLETED,
        )
        self.store.create_work_order(wo_cr)
        publish_packet(
            self.store, task_id=task_id, port_type=PortType.RESTORED_SOURCE_TREE,
            producer_expert_id='code_restorer', work_order_id=wo_cr.work_order_id,
            delivery_id=f'{task_id}-del-3', session_id=f'{task_id}-sess-3', artifacts=[],
            capabilities=('restored_source_ready',),
        )

        # Localized optional sub-component deployment gap -> WAITING
        wo_gap = WorkOrder(
            f'{task_id}-wo-10', task_id, 'Investigate optional console missing native boot library', ('ready',),
            'deployment_engineer', status=statuses.WAITING,
            waiting_for='runtime_prerequisite_gap',
            wait_reason='missing_listener: libdemo_boot.so missing for optional console',
            research_stage='lab:environment:deployment',
        )
        self.store.create_work_order(wo_gap)
        return wo_gap

    def _make_conductor(self):
        fake_kernel = SimpleNamespace(_clock=SimpleNamespace(now=lambda: 100.0), _evidence=self.evidence)
        conductor = ConductorLoop.__new__(ConductorLoop)
        conductor._store = self.store
        conductor._ids = self.ids
        conductor._kernel = fake_kernel
        conductor._supervision_interval_s = 30.0
        conductor._reroute_plan_needed = set()
        return conductor

    def test_block_idle_issues_single_shot_localized_runtime_gap_reroute_then_blocks(self):
        task_id = 'task-demo-gap'
        wo_gap = self._seed_localized_gap_task(task_id)

        audit = build_convergence_audit(self.store, task_id)
        self.assertIn('api_extractor', audit['independently_executable_branches'])
        self.assertFalse(audit['exhaustion_proven'])

        conductor = self._make_conductor()
        plan_noop = PlanRoundResult(
            lead_session_id='lead-50',
            narrative='Waiting on optional console runtime gap.',
        )
        snap = conductor._planning_input_snapshot(self.store, task_id)

        # 1st _block_idle: MUST NOT block; emits localized_runtime_gap_reroute and arms _reroute_plan_needed
        blocked_first = conductor._block_idle(task_id, snap, '', plan=plan_noop)
        self.assertFalse(blocked_first)
        self.assertEqual(self.store.load_task(task_id).record.status, statuses.RUNNING)
        self.assertIn(task_id, conductor._reroute_plan_needed)

        no_action_events = self.store.list_events(task_id, kinds=('goal_no_action',))
        self.assertEqual(len(no_action_events), 1)
        self.assertEqual(no_action_events[0]['basis']['kind'], 'localized_runtime_gap_reroute')
        self.assertEqual(no_action_events[0]['basis']['waiting_runtime_gaps'], [wo_gap.work_order_id])
        self.assertIn('api_extractor', no_action_events[0]['reason'])

        # 2nd _block_idle with unchanged basis: bounded 1-turn reroute exhausted -> cleanly blocks
        blocked_second = conductor._block_idle(task_id, snap, '', plan=plan_noop)
        self.assertTrue(blocked_second)
        self.assertEqual(self.store.load_task(task_id).record.status, statuses.BLOCKED)
        # Still only 1 goal_no_action event (no infinite reroute loop)
        self.assertEqual(len(self.store.list_events(task_id, kinds=('goal_no_action',))), 1)

    def test_block_idle_respects_explicit_stop_recommendation_without_reroute(self):
        task_id = 'task-demo-stop'
        self._seed_localized_gap_task(task_id)
        conductor = self._make_conductor()
        plan_stop = PlanRoundResult(
            lead_session_id='lead-51',
            stop_recommendation=True,
            narrative='Operator requested early stop.',
        )
        snap = conductor._planning_input_snapshot(self.store, task_id)

        blocked = conductor._block_idle(task_id, snap, '', plan=plan_stop)
        self.assertTrue(blocked)
        self.assertEqual(self.store.load_task(task_id).record.status, statuses.BLOCKED)
        self.assertEqual(self.store.list_events(task_id, kinds=('goal_no_action',)), [])


if __name__ == '__main__':
    unittest.main()
