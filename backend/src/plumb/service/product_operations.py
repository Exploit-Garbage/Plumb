"""One production face for Dynamic DAG product research, its scheduler, and learning ledger."""

from plumb.contracts.deployment import deployment_contract
from plumb.contracts.host_tools import grant_for
from plumb.contracts.research_experts import append_goal_constraint
from plumb.kernel import statuses
from plumb.kernel.execution import finish_stopped_task
from plumb.kernel.store import Stored
from plumb.service.artifact_import import import_artifacts
from plumb.service.scheduler import task_dispatch_lock
from plumb.workflow.dag_engine import (
    normalize_workflow_profile,
    publish_dag_final_outputs,
    read_dag_research,
    register_dag_research,
    registration,
    run_dag_to_convergence,
    settle_terminal_task_status,
)


class ProductOperations:
    def start_research(
        self,
        *,
        artifacts=(),
        source_receipts=None,
        regime='DAG',
        max_cycles=1,
        deployment=None,
        authorize_execution=False,
        bootstrap=True,
        workflow_profile: str | None = None,
        **authorization,
    ):
        if authorization.get('lab_observation') is not None and (deployment is not None or authorize_execution):
            raise ValueError('Lab observation cannot be combined with a deployment execution contract.')
        contract = deployment_contract(deployment, authorize_execution=authorize_execution)
        if type(max_cycles) is not int or max_cycles < 1 or regime not in ('A', 'B', 'C', 'DAG'):
            raise ValueError('Research supports regime A/B/C/DAG and requires a positive integer max_cycles.')
        import os

        effective_wp = (
            workflow_profile
            if workflow_profile is not None
            else ((os.environ.get('PLUMB_WORKFLOW_PROFILE') or '').strip() or None)
        )
        resolved_profile = normalize_workflow_profile(effective_wp)
        selections = self._sources.selections([] if source_receipts is None else source_receipts)
        authorization['read_roots'] = tuple(dict.fromkeys((
            *authorization.get('read_roots', ()), *(item['path'] for item in selections),
        )))
        artifacts = [*artifacts, *selections]
        authorization = {**authorization, 'goal': append_goal_constraint(authorization.get('goal'))}
        task_id = self.start(
            **authorization,
            _research_reform=True,
            _material_max_epochs=max_cycles,
            _initialize_materials=False,
            workflow_profile=resolved_profile,
        )['task_id']
        try:
            if artifacts or not authorization.get('read_roots'):
                manifest = import_artifacts(self, task_id, artifacts)
            else:
                manifest = {'artifacts': [], 'inputs': [], 'simulation': True}
            manifest = {**manifest, 'workflow_profile': resolved_profile}
            if contract is not None:
                self._deployment.register(task_id, contract)
            with self._store.transaction() as store:
                self._sources.bind(store, task_id, source_receipts or [])
                grant = grant_for(store, task_id) or {}
                node_spec = grant.get('node') or {}
                has_live_lab = (
                    authorization.get('lab_observation') is None
                    and bool(node_spec and node_spec.get('allow_setup'))
                )
                register_dag_research(
                    store=store,
                    evidence=self._evidence,
                    ids=self._ids,
                    task_id=task_id,
                    manifest=manifest,
                    regime=regime,
                    max_cycles=max_cycles,
                    has_deployment=(contract is not None) or has_live_lab,
                    bootstrap=bootstrap,
                    workflow_profile=resolved_profile,
                )
        except (OSError, ValueError) as error:
            with self._store.transaction() as store:
                task = store.load_task(task_id)
                store.save_task(Stored(task.record.with_status(statuses.BLOCKED), task.revision))
                store.append_event(self._ids.mint('evt'), {
                    'task_id': task_id,
                    'kind': 'import_blocked',
                    'reason': str(error),
                    'simulation': True,
                })
            raise ValueError(f'{task_id}: product import blocked: {error}') from error
        return self.status(task_id)

    def research_state(self, task_id):
        self._require_task(task_id)
        if registration(self._store, task_id) is None:
            raise ValueError('Task has no imported product research.')
        report = read_dag_research(store=self._store, evidence=self._evidence, task_id=task_id)
        return {**report, 'scheduler': self._scheduler.status(task_id)}

    def run_research(self, task_id):
        self._require_task(task_id)
        with task_dispatch_lock(self._store, task_id):
            if self._store.load_task(task_id).record.status == statuses.RUNNING:
                self.reset_provider_quota_circuit()
            if not self._record_control(task_id, 'approved'):
                return self.report(task_id)
            return self._drive_research(task_id)

    def _drive_research(self, task_id):
        if registration(self._store, task_id) is None:
            raise ValueError('Task has no imported product research.')
        self._require_execution_target(task_id)
        try:
            run_dag_to_convergence(
                conductor=self._conductor,
                kernel=self._kernel,
                store=self._store,
                evidence=self._evidence,
                ids=self._ids,
                task_id=task_id,
                deployment=self._deployment,
            )
        finally:
            self._finish_research_invocation(task_id)
        return self.report(task_id)

    def _finish_research_invocation(self, task_id):
        try:
            self._kernel.drain_active(task_id)
        finally:
            cleanup = self._deployment.cleanup(task_id)
            with self._store.transaction() as store:
                if not cleanup['cleanup_confirmed']:
                    task = store.load_task(task_id)
                    state = statuses.PAUSING if task.record.status == statuses.PAUSING else statuses.CANCELLING
                    store.save_task(Stored(task.record.with_status(state), task.revision))
                finish_stopped_task(store, task_id)
            publish_dag_final_outputs(
                store=self._store,
                evidence=self._evidence,
                ids=self._ids,
                task_id=task_id,
                cleanup=cleanup,
            )
            settle_terminal_task_status(
                self._store,
                self._ids,
                task_id,
                clean=bool(cleanup.get('cleanup_confirmed', True)),
            )
            from plumb.persistence.agent_runtime_gc import prune_task_runtimes_on_settle

            prune_task_runtimes_on_settle(self._store, self._evidence, task_id)

    def enqueue(self, task_id, *, action_id=None):
        task = self._require_task(task_id).record
        self._require_execution_target(task_id)
        if task.status != statuses.RUNNING:
            raise ValueError(f'Task is {task.status}; use explicit takeover if continuation is permitted.')
        self.reset_provider_quota_circuit()
        mode = 'research' if registration(self._store, task_id) else 'adaptive'
        return self._scheduler.enqueue(task_id, mode=mode, action_id=action_id)

    def scheduler_tick(self):
        return self._scheduler.run_once() or {'status': 'idle'}

    def start_worker(self):
        self._scheduler.start()

    def shutdown_worker(self, *, wait: bool = True):
        self._scheduler.shutdown(wait=wait)
        tasks = (
            self._scheduler.active_task_ids()
            | self._kernel.owned_task_ids()
            | self._conductor.owned_task_ids()
        )
        if not wait:
            # Honest local detach: fence owned RUNNING tasks to PAUSING in SQLite without
            # fabricating cleanup_confirmed=True or blocking forever on unresponsive remote SSH.
            from plumb.kernel import statuses
            from plumb.kernel.pause import pause_request
            from plumb.kernel.store import Stored
            from plumb.persistence.environment_state import invalidate
            from plumb.service.environment_changes import should_invalidate_environment_on_control

            for task_id in tasks:
                try:
                    with self._store.transaction() as store:
                        loaded = store.load_task(task_id)
                        if loaded is not None and loaded.record.status == statuses.RUNNING:
                            if should_invalidate_environment_on_control(store, task_id, include_uncleaned_ops=True):
                                invalidate(
                                    store,
                                    self._ids,
                                    task_id,
                                    '本地强制脱离退出；恢复动态研究前需重新检查服务就绪。',
                                )
                            loaded = store.load_task(task_id) or loaded
                            req = pause_request(task_id, 'worker_shutdown', self._kernel._clock.now())
                            store.append_decision(self._ids.mint('op'), req)
                            store.save_task(Stored(loaded.record.with_status(statuses.PAUSING), loaded.revision))
                    self._scheduler.pause(task_id)
                except Exception:
                    pass
            self._kernel.shutdown(wait=False)
            return
        for task_id in tasks:
            self.pause(task_id, source='worker_shutdown')
        self._scheduler.join()
        for task_id in tasks:
            self._conductor.drain_leads(task_id)
        self._kernel.shutdown(wait=True)

    def work(self, interval_s=1.0):
        if not isinstance(interval_s, (int, float)) or interval_s <= 0:
            raise ValueError('Worker interval must be positive.')
        try:
            self._scheduler.serve(poll_seconds=interval_s)
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown_worker()
        return {'status': 'worker_stopped'}

    def _scheduled_dispatch(self, task_id, mode, options):
        if mode == 'research':
            return self._drive_research(task_id)
        self._require_execution_target(task_id)
        return self._run_adaptive(task_id)

    def takeover(self, task_id, *, resume=False, enqueue_resume=True):
        from plumb.persistence.environment_state import invalidate
        from plumb.service.environment_changes import should_invalidate_environment_on_control
        from plumb.service.recovery import recover_task

        self._require_task(task_id)
        if resume:
            self._require_execution_target(task_id)
        pre_mutating = should_invalidate_environment_on_control(
            self._store, task_id, include_uncleaned_ops=False,
        )
        result = recover_task(
            store=self._store,
            evidence=self._evidence,
            ids=self._ids,
            task_id=task_id,
            resume=resume,
            cleanup_callback=self._cleanup_resources,
            reconcile_callback=self._reconcile_preparations,
            metering=self._metering is not None,
            experiment_runner=self._experiment_recovery_runner,
            clock=self._kernel._clock,
        )
        if (
            pre_mutating
            or not result.get('cleanup_confirmed', False)
            or should_invalidate_environment_on_control(
                self._store, task_id, include_uncleaned_ops=True,
            )
        ):
            invalidate(self._store, self._ids, task_id, '任务接管恢复；动态研究前需重新检查服务就绪。')
        if result.get('resumed') and enqueue_resume:
            result['invocation'] = self.enqueue(task_id)
        publish_dag_final_outputs(
            store=self._store,
            evidence=self._evidence,
            ids=self._ids,
            task_id=task_id,
            cleanup=result.get('resources', {'cleanup_confirmed': result['cleanup_confirmed']}),
        )
        return result

    def knowledge(self, task_id, query=''):
        from plumb.workflow.knowledge.product import knowledge

        self._require_task(task_id)
        return knowledge(store=self._store, evidence=self._evidence, task_id=task_id, query=query)

    def knowledge_action(self, task_id, action, payload):
        from plumb.workflow.knowledge.product import knowledge_action

        self._require_task(task_id)
        return knowledge_action(
            store=self._store,
            evidence=self._evidence,
            ids=self._ids,
            task_id=task_id,
            action=action,
            payload=payload,
        )

    def learning_action(self, task_id, action, payload):
        from plumb.workflow.knowledge.learning import learning_action

        self._require_task(task_id)
        return learning_action(
            store=self._store,
            evidence=self._evidence,
            ids=self._ids,
            task_id=task_id,
            action=action,
            payload=payload,
        )
