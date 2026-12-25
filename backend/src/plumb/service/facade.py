"""PlumbService — the single orchestration face for the control plane (docs/02 §4, §7; docs/06 §4 P3).

The CLI and the API must not each re-derive "what does approve mean", "when may work dispatch", "where
does an operator note go". That logic lives here once (DRY): ``PlumbService`` wraps the kernel store,
the kernel loop, the conductor loop, and metering into nine operator operations —
``start / run / status / plan / approve / reject / stop / inject_note / report`` — and both entrypoints
are thin shells over it.

The two that *originate and drive* a run are the production entry the control plane was missing (a task
was only ever born in a test harness): ``start`` mints a task under an ``Authorization`` contract — the
line that can't be sanded, no contract → no start (docs/06 §7.4) — and ``run`` drives the conductor's
auto-approve loop to convergence. The other seven read or steer a task that already exists.

Two product lines that can't be sanded run through this layer (docs/06 §7.4):

- **Manual-first approval, auto after (docs/02 §7 ``plan_approval``).** The conductor *proposes* and the
  kernel *gates*, but materialized work does not dispatch until the operator approves the first batch.
  Approval is an operator decision on the append-only ``decisions`` trail (``by=operator``), not a
  mutable flag smuggled onto the frozen ``Task`` — so "the approval state" is always a persisted fact
  the next ``dispatch`` reads. Once approved, same-scope continuation dispatches automatically.
- **Intervention is durable (docs/07).** Main-conversation advice enters the operator decision trail
  and waits for a Leader assessment. Addressed expert messages retain transport delivery receipts.
  Neither path changes the authorization or automatically resumes a paused task.

The service holds no model and makes no judgment of its own: every read is over stored facts and every
write is an append (a decision) or a single CAS transition (operator stop → task cancelled), so a run
driven through this face is as replayable as the loop underneath it.
"""

import re
from copy import deepcopy
from pathlib import Path

from plumb.contracts.authorization import SIMULATION_ONLY, Authorization
from plumb.contracts.budget import Budget
from plumb.contracts.scheduling import SchedulingPolicy
from plumb.contracts.research_target import remote_location, require_remote_binding
from plumb.kernel import (
    IdSequencer,
    KernelLoop,
    KernelStore,
    LeaseManager,
    SystemClock,
    collections,
    statuses,
)
from plumb.kernel.store import Stored
from plumb.kernel.execution import finish_stopped_task
from plumb.kernel.ledger import BudgetLedger
from plumb.metering import MeteringStore
from plumb.adapters.knowledge_supply import KnowledgeSupply
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.provider_cooldown import clear_quota_circuit, has_quota_circuit
from plumb.persistence.repository import Repository
from plumb.persistence.leader_inputs import leader_input_recording_reason, list_leader_inputs
from plumb.workflow.conductor import ConductorLoop
from plumb.workflow.conductor.report import convergence_report, stop_reason, work_orders_by_status
from plumb.workflow.conductor.planning_status import planning_status
from plumb.kernel.pause import pause_details
from plumb.service.source_reports import latest_source_report, read_research_artifact
from plumb.service.product_operations import ProductOperations
from plumb.service.workspace_operations import WorkspaceOperations
from plumb.service.source_catalog import SourceCatalog
from plumb.service.deployment import DeploymentManager
from plumb.service.scheduler import PersistentScheduler, task_dispatch_lock
from plumb.service.conversations import ConversationOperations
from plumb.service.dialogue_service import DialogueOperations
from plumb.service.dialogue_actions import DialogueActions
from plumb.service.task_controls import TaskControls
from plumb.service.agent_operations import AgentOperations
from plumb.service.ui_stream import UiStreamOperations
from plumb.service.concurrency_status import concurrency_status
from plumb.service.work_execution import work_execution_context
from plumb.service.usage_diagnostics import diagnostic_summary
from plumb.workflow.dag_engine import (
    _active_zero_day_outputs, publish_dag_final_outputs, read_dag_research, registration,
)

# Operator control dispositions on the decisions trail (docs/02 §4). These three move the approval
# gate; a plain note is recorded too but is not a control action (it steers the Lead, not dispatch).
APPROVED = 'approved'
REJECTED = 'rejected'
STOPPED = 'stopped'
NOTE = 'note'

# The approval state before the operator has acted on the current batch: manual gate closed.
PENDING_APPROVAL = 'pending_approval'

# The operator actions that set the approval gate (vs. NOTE, which only briefs the next Lead).
_CONTROL_DISPOSITIONS = frozenset({APPROVED, REJECTED, STOPPED, 'paused'})

# Id prefix for every operator-authored decision (approve/reject/stop/note) — kept distinct from the
# kernel's ``dec`` prefix so the two authorships never share an id and both stay monotonic (replay).
_OPERATOR_PREFIX = 'op'


class TaskNotFound(LookupError):
    """No task with the given id. Raised when a public operation names a task the store doesn't hold.

    This is boundary validation, not defensive bloat: the task id is external input (a CLI argument, a
    URL path segment), so the one public face that both entrypoints share fails fast with a clear error
    instead of crashing deep in a read. The API maps it to 404; the CLI to its error envelope.
    """


class PlumbService(AgentOperations, ConversationOperations, DialogueOperations, DialogueActions,
                   TaskControls, ProductOperations, WorkspaceOperations, UiStreamOperations):
    """Operator-facing orchestration over the kernel store, conductor loop, and metering."""

    def __init__(self, *, store: KernelStore, conductor: ConductorLoop, kernel: KernelLoop,
                 ids: IdSequencer, metering: MeteringStore | None = None, evidence=None,
                 experiment_recovery_runner=None, host_tools=None):
        self._store = store
        self._conductor = conductor
        self._kernel = kernel  # owns start_task: the authorization start-gate + task/budget seed
        self._lease = getattr(kernel, '_lease', None)
        self._ids = ids  # SHARED with both loops so operator decision ids stay monotonic (replay)
        self._metering = metering
        self._evidence = evidence
        self._sources = SourceCatalog(self)
        self._experiment_recovery_runner = experiment_recovery_runner
        self._host_tools = host_tools
        self._deployment = DeploymentManager(store=store, kernel=kernel, evidence=evidence, ids=ids)
        self._scheduler = PersistentScheduler(store=store, ids=ids, dispatch=self._scheduled_dispatch,
                                              product_id=kernel._product_id, scheduling=kernel.scheduling)

    # ---- origination + autonomous drive ------------------------------------
    def start(self, *, scope: str, goal: str, rounds=None, tokens=None,
              wall_clock_s=None, cost_usd=None, read_roots: tuple[str, ...] = (),
              lab_observation=None, _task_id=None, _resolved_goal=None, _research_reform=True,
              workflow='adaptive', _material_max_epochs=1, workflow_profile: str | None = None,
              _initialize_materials: bool = True) -> dict:
        """Mint an authorized task; legacy budget arguments no longer limit research.

        This is the production birth of a task — the control plane could previously only steer a task
        a test harness had already created. The id is minted here (not supplied by the operator) so it
        stays monotonic with the shared sequencer; the contract is the line that can't be sanded (no
        contract → no start, docs/06 §7.4), carried by ``kernel.start_task``. Returns the standing
        ``status`` of the fresh task, so the caller learns its minted ``task_id``.
        """
        if workflow not in ('adaptive', 'research', 'dag'):
            raise ValueError('Workflow must be adaptive, research, or dag.')
        task_id = _task_id or self._ids.mint('task')
        authorization = Authorization(
            task_id=task_id,
            scope=scope,
            budget=Budget.unbounded(),
            mode=SIMULATION_ONLY,
            read_roots=read_roots,
            lab_observation=lab_observation,
        )
        self._start_authorized(authorization, goal, resolved_goal=_resolved_goal,
                               research_reform=_research_reform, material_max_epochs=_material_max_epochs,
                               workflow_profile=workflow_profile,
                               initialize_materials=_initialize_materials)
        return self.status(task_id)

    def start_goal(self, *, scope, goal, read_roots=(), acceptance=(), lab_observation=None,
                   _task_id=None, _resolved_goal=None, _material_max_epochs=1,
                   workflow_profile: str | None = None) -> dict:
        """Goal mode binds immutable operator criteria to the task's acceptance."""
        if not isinstance(goal, str) or not goal.strip():
            raise ValueError('Goal must not be empty.')
        if not isinstance(acceptance, (tuple, list)):
            raise ValueError('Goal acceptance must be an array of criteria.')
        task_id = _task_id or self._ids.mint('task')
        authorization = Authorization(
            task_id=task_id, scope=scope, budget=Budget.unbounded(),
            read_roots=read_roots, goal_criteria=tuple(acceptance) or (goal,),
            lab_observation=lab_observation,
        )
        self._start_authorized(authorization, goal, resolved_goal=_resolved_goal, research_reform=True,
                               material_max_epochs=_material_max_epochs, workflow_profile=workflow_profile)
        return self.status(task_id)

    def start_debug_expert(self, *, expert_id, prompt, scope, read_roots=(),
                           from_task=None, from_expert=None, lab_observation=None,
                           assigned_baselines=(), delivery_repair=False) -> dict:
        """Start one explicitly selected expert without creating a Lead or Conductor plan."""
        from plumb.service.debug_expert import start

        return start(self, expert_id=expert_id, prompt=prompt, scope=scope,
                     read_roots=read_roots, from_task=from_task, from_expert=from_expert,
                     lab_observation=lab_observation, assigned_baselines=assigned_baselines,
                     delivery_repair=delivery_repair)

    def run_debug_expert(self, task_id: str) -> dict:
        """Run only the explicit debug work order through the normal kernel gates."""
        from plumb.service.debug_expert import run

        return run(self, task_id)

    def rebuild_validated_vulnerability_registry(self, task_id: str) -> dict:
        """Materialize host-owned accepted dynamic-prover facts at the product scope."""
        task = self._require_task(task_id).record
        from plumb.kernel.validated_vulnerability_registry import (
            build_validated_vulnerability_registry, write_validated_vulnerability_registry,
        )
        rows = build_validated_vulnerability_registry(
            self._store, self._evidence, product_id=task.product_id)
        receipt = write_validated_vulnerability_registry(
            rows, sessions_root=self._store.sessions_root, product_id=task.product_id)
        self._store.append_event(self._ids.mint('evt'), {**receipt, 'task_id': task_id})
        return receipt

    def _start_authorized(self, authorization, goal, *, resolved_goal=None, research_reform=False,
                          material_max_epochs=1, workflow_profile: str | None = None,
                          initialize_materials: bool = True):
        target = resolved_goal or goal
        if authorization.lab_observation is not None:
            if self._host_tools is None:
                raise ValueError('Lab observation requires an explicitly configured authorized SSH node.')
            self._host_tools.validate_start(goal, lab_observation=authorization.lab_observation)
        elif self._host_tools is not None:
            self._host_tools.validate_start(goal)
            if target != goal:
                self._host_tools.validate_start(target)
        elif remote_location(goal) is not None or remote_location(target) is not None:
            raise ValueError('远程研究需要在 plumb.json 配置并授权 ECS；不会改查本地副本。')
        self._kernel.start_task(authorization, goal, research_reform=research_reform)
        if self._host_tools is None:
            if initialize_materials:
                self._initialize_research_materials(
                    authorization.task_id,
                    research_reform,
                    material_max_epochs,
                    workflow_profile=workflow_profile,
                )
            return
        try:
            if target != goal:
                self._host_tools.bind(authorization.task_id, goal=target, scope=authorization.scope)
            else:
                self._host_tools.bind(authorization.task_id, scope=authorization.scope)
        except (ValueError, OSError) as error:
            with self._store.transaction() as store:
                task = store.load_task(authorization.task_id)
                store.save_task(Stored(task.record.with_status(statuses.BLOCKED), task.revision))
                store.append_event(self._ids.mint('evt'), {
                    'task_id': authorization.task_id, 'kind': 'configuration_blocked', 'reason': str(error)})
            raise
        if initialize_materials:
            self._initialize_research_materials(
                authorization.task_id,
                research_reform,
                material_max_epochs,
                workflow_profile=workflow_profile,
            )

    def _initialize_research_materials(self, task_id, research_reform, max_epochs, *, workflow_profile=None):
        if not research_reform:
            return  # Debug/fixed-input work retains its explicitly supplied contract.
        from plumb.workflow.dag_engine import ensure_task_port_bus

        ensure_task_port_bus(
            self._store,
            self._evidence,
            self._ids,
            task_id,
            max_epochs=max_epochs,
            workflow_profile=workflow_profile,
        )

    def resume_goal(self, task_id, *, note='') -> dict:
        """Resume a blocked goal through the existing cleanup and ownership checks."""
        task = self._require_task(task_id).record
        if not task.goal_criteria or task.status != statuses.BLOCKED:
            raise ValueError('Only a blocked goal can resume; stopped goals require a new task.')
        self._require_execution_target(task_id)
        if note:
            self.inject_note(task_id, note)
        # The terminal owns the following run; queuing as well would drive the same goal twice.
        recovery = self.takeover(task_id, resume=True, enqueue_resume=False)
        if not recovery['resumed']:
            raise ValueError('Goal cleanup is not confirmed; continuation remains stopped.')
        from plumb.kernel.material_input_state import reconcile_material_inputs

        with self._store.transaction() as store:
            reconcile_material_inputs(store, self._evidence, self._ids, task_id,
                                      reason='Operator explicitly resumed this Goal material responsibility.')
        return self.status(task_id)

    def reset_provider_quota_circuit(self, provider_id: str | None = None) -> bool:
        """Clear a persisted provider quota circuit so an explicit operator run probes live quota."""
        target = provider_id or (getattr(getattr(self._kernel, 'scheduling', None), 'provider_id', None) or 'default')
        if not has_quota_circuit(self._store, target):
            return False
        with self._store.transaction() as store:
            return clear_quota_circuit(store, target)

    def run(self, task_id: str) -> dict:
        """Drive the adaptive loop to convergence (the operator's autonomous path, docs/02 §4, §7).

        Manual-first approval is a *per-batch* gate for step-by-step operation; ``run`` is the explicit
        autonomous mode, so it records one operator ``APPROVED`` on the append-only trail — an honest
        audit mark that the operator authorized the unattended run — and then turns the conductor's
        ``run_to_convergence`` crank (propose → kernel-gate → dispatch → re-plan, each proposal still
        gated; the line that can't be sanded is untouched). Returns the convergence report.
        """
        self._require_task(task_id)
        self._require_execution_target(task_id)
        if registration(self._store, task_id):
            return self.run_research(task_id)
        with task_dispatch_lock(self._store, task_id):
            if self._store.load_task(task_id).record.status == statuses.RUNNING:
                self.reset_provider_quota_circuit()
            return self._run_adaptive(task_id)

    def _run_adaptive(self, task_id):
        if self._store.load_task(task_id).record.status != statuses.RUNNING:
            return self.report(task_id)
        self._record_control(task_id, APPROVED)
        self._conductor.run_to_convergence(task_id)
        return self.report(task_id)

    # ---- reads -------------------------------------------------------------
    def status_digest(self, task_id: str, *, since_version: int | None = None) -> dict:
        """Fast $O(1)$ conditional status poll: skips JSON decoding when ``task_version`` is unchanged.

        Strictly bypasses the ``unchanged=True`` fast path while inside an active uncommitted
        transaction so intra-transaction mutations are never masked.
        """
        self._require_task(task_id)
        repo = self._store._repo
        cur_ver = repo.task_version(task_id)
        active_tx = getattr(repo, '_active_transaction', None)
        in_tx = callable(active_tx) and active_tx() is not None
        if not in_tx and since_version is not None and cur_ver == since_version:
            return {'task_id': task_id, 'task_version': cur_ver, 'unchanged': True}
        return {**self.status(task_id), 'task_version': cur_ver}

    def status(self, task_id: str) -> dict:
        """Poll task standing and file metadata without the report's coverage or artifact reads."""
        from plumb.kernel.store import store_read_scope

        with store_read_scope(self._store, task_id):
            return self._status_uncached(task_id)

    def _status_uncached(self, task_id: str) -> dict:
        from plumb.service.research_start import research_start_summary
        from plumb.service.stage_deliveries import stage_deliveries
        from plumb.kernel.publication_status import PUBLICATION_EVENTS, publication_status
        from plumb.service.public_summary import _environment as public_environment
        from plumb.service.task_health import build_task_observability
        from plumb.workflow.constrained_state import blocking_state

        task = self._require_task(task_id).record
        research = registration(self._store, task_id)
        execution = work_execution_context(self._store, task_id)
        failures = execution['failures']
        stage_rows = stage_deliveries(self._store, task_id)
        pub_events = self._store.list_events(task_id, kinds=PUBLICATION_EVENTS)
        zero_days = _active_zero_day_outputs(self._store, task_id, events=pub_events)
        pub_status = publication_status(self._store, task_id, events=pub_events, include_basis=False)
        env_summary = public_environment(self._store, task_id, [], [])
        blocking = blocking_state(self._store, task_id, publication=pub_status)
        conv_audit = None
        if task.status in ('blocked', 'paused', 'pausing', 'cancelled', 'cancelling'):
            for dec in reversed(self._store.list_decisions(task_id)):
                if isinstance(dec.get('convergence_audit'), dict):
                    conv_audit = dict(dec['convergence_audit'])
                    break
            if conv_audit is None:
                from plumb.workflow.conductor.goal import build_convergence_audit

                conv_audit = build_convergence_audit(self._store, task_id)
        observability = build_task_observability(
            self._store,
            task_id,
            execution=execution,
            environment=env_summary,
            current_blockers=blocking['current_blockers'],
            convergence_audit=conv_audit,
            stage_deliveries_rows=stage_rows,
            publication=pub_status,
            zero_day_outputs=zero_days,
            evidence=self._evidence,
        )
        debug_event = next(
            (event for event in reversed(self._store.list_events(task_id, kinds=('debug_expert_started',)))
             if event.get('kind') == 'debug_expert_started'),
            None,
        )
        return {
            'task_id': task_id,
            'task_version': self._store._repo.task_version(task_id),
            'status': task.status,
            'goal': task.goal,
            'research_start': research_start_summary(self._store, task_id),
            'scope': task.scope,
            'read_roots': list(task.read_roots),
            **({'lab_observation': deepcopy(task.lab_observation)} if task.lab_observation is not None else {}),
            'knowledge_supply': self._kernel.knowledge_supply_status(task_id),
            'research_regime': research['regime'] if research else None,
            'scheduler': self._scheduler.status(task_id),
            'scheduling': concurrency_status(self._store, task_id, self._kernel.scheduling, execution=execution),
            'source_experiment_authorized': False,
            'approval': self._approval_state(task_id),
            'converged': self._task_converged(task_id),
            'work_orders_by_status': work_orders_by_status(self._store, task_id),
            'budget_remaining': self._budget_remaining(task_id),
            'budget_observed': self._observed_usage(task_id),
            **({'goal_criteria': list(task.goal_criteria), 'execution_mode': 'goal'}
               if task.goal_criteria else {}),
            'stop_reason': stop_reason(self._store, task_id),
            'planning': planning_status(self._store, task_id),
            'historical_planning_faults': observability['historical_planning_faults'],
            'pause': pause_details(self._store, task),
            'execution_failures': failures,
            'cleanup_pending': execution['cleanup'],
            'environment': env_summary,
            'current_blockers': blocking['current_blockers'],
            **({'convergence_audit': conv_audit} if conv_audit is not None else {}),
            'progress_axes': observability['progress_axes'],
            'settlement': observability['settlement'],
            'health': observability['health'],
            'publication': pub_status,
            'zero_day_outputs': zero_days,
            'stage_deliveries': stage_rows,
            'leader_inputs': list_leader_inputs(self._store, task_id),
            'leader_input_recording_reason': leader_input_recording_reason(self._store, task_id),
            'debug': bool(debug_event),
            **({'debug_expert': debug_event['expert_id']} if debug_event else {}),
        }

    def stream(self, task_id: str, cursors=None, *, only_session_ids=None) -> dict:
        """A cheap live-digest poll: model-behaviour frames new since the caller's cursors.

        Frames are executor receipts (executor/codex.py ``_StreamPublisher``) written while
        sessions run; like ``status`` this is a read a UI may poll often. ``cursors`` maps
        session_id → last seen stream sequence and gates per-session tails.
        """
        self._require_task(task_id)
        from plumb.persistence.session_runtime import stream_frames

        frames, new_cursors = stream_frames(
            self._evidence, task_id, cursors, only_session_ids=only_session_ids,
        )
        sessions = {}
        for frame in frames:
            session_id = frame['session_id']
            if session_id not in sessions:
                stored = self._store.load_session(session_id)
                session = stored.record if stored else None
                actor = {'work_order_id': session.work_order_id if session else None,
                         'agent_id': session.agent_id if session else None,
                         'role': session.role if session else None}
                if session and session.agent_id:
                    actor['expert_id'] = self._require_agent(task_id, session.agent_id)['expert_id']
                sessions[session_id] = actor
            frame.update(sessions[session_id])
        return {'events': frames, 'cursors': new_cursors}

    def fast_forward_stream_cursors(self, task_id: str, *, exclude_session_ids=()) -> dict[str, int]:
        self._require_task(task_id)
        from plumb.persistence.session_runtime import fast_forward_stream_cursors

        return fast_forward_stream_cursors(
            self._evidence, task_id, exclude_session_ids=exclude_session_ids,
        )

    def report(self, task_id: str, *, materialize_packages: bool = True) -> dict:
        """The full convergence report: coverage matrix, open criteria, work orders, honest usage."""
        task = self._require_task(task_id).record
        usage = self._metering.by_session(task_id) if self._metering is not None else None
        report = convergence_report(self._store, task_id, metering=self._metering,
                                    usage_records=usage.values() if usage is not None else None).as_dict()
        from plumb.service.task_health import build_task_observability, usage_by_role

        if report['usage'] is not None:
            report['usage']['diagnostics'] = diagnostic_summary(
                self._store, self._evidence, task_id, usage)
            if role_split := usage_by_role(self._store, task_id, usage):
                report['usage']['by_role'] = role_split
        from plumb.service.public_summary import research_summary

        execution = work_execution_context(self._store, task_id, failures=report.get('execution_failures'))
        report['research_summary'] = research_summary(self._store, task_id, execution=execution)
        report['cleanup_pending'] = execution['cleanup']
        report['knowledge_supply'] = self._kernel.knowledge_supply_status(task_id)
        from plumb.service.expert_deliveries import expert_deliveries

        report['expert_deliveries'] = expert_deliveries(self._store, task_id)
        from plumb.service.stage_deliveries import stage_report
        from plumb.kernel.publication_status import publication_status

        report['stage_deliveries'] = stage_report(
            self._store, self._evidence, task_id, materialize=materialize_packages,
        )
        report['publication'] = publication_status(self._store, task_id)
        report['converged'] = self._task_converged(task_id)
        summary = report['research_summary']
        observability = build_task_observability(
            self._store,
            task_id,
            execution=execution,
            environment=summary.get('environment'),
            current_blockers=summary.get('current_blockers'),
            constrained_report=summary.get('constrained_report'),
            convergence_audit=summary.get('convergence_audit'),
            goal=report.get('goal'),
            stage_deliveries_rows=report['stage_deliveries'],
            publication=report['publication'],
            zero_day_outputs=_active_zero_day_outputs(self._store, task_id),
            evidence=self._evidence,
        )
        report['historical_planning_faults'] = observability['historical_planning_faults']
        report['progress_axes'] = observability['progress_axes']
        report['settlement'] = observability['settlement']
        report['health'] = observability['health']
        debug_event = next(
            (event for event in reversed(self._store.list_events(task_id, kinds=('debug_expert_started',)))
             if event.get('kind') == 'debug_expert_started'),
            None,
        )
        report['debug'] = bool(debug_event)
        if debug_event:
            report['debug_expert'] = debug_event['expert_id']
        report['leader_inputs'] = list_leader_inputs(self._store, task_id)
        if product := read_dag_research(store=self._store, evidence=self._evidence, task_id=task_id):
            report['product_research'] = product
        return report

    def research_artifact(self, task_id: str, evidence_id: str) -> tuple[str, bytes]:
        """Read a blob published by this task's report or accepted expert delivery."""
        self._require_task(task_id)
        return read_research_artifact(self._store, self._evidence, task_id, evidence_id)

    def stage_package(self, task_id: str, delivery_id: str) -> tuple[str, bytes]:
        from plumb.service.stage_deliveries import read_stage_package

        self._require_task(task_id)
        return read_stage_package(self._store, self._evidence, task_id, delivery_id)

    def retry_publication(self, task_id: str) -> dict:
        from plumb.kernel.port_publication import export_and_record_zero_days
        from plumb.kernel.publication_status import publication_status

        self._require_task(task_id)
        # Accepted materials remain publishable while research is paused or stopped.
        # Export locks and source-basis checks already serialize and qualify these writes.
        export_and_record_zero_days(self._store, self._evidence, self._ids, task_id, record_empty=True)
        return {'task_id': task_id, 'publication': publication_status(self._store, task_id)}

    # ---- planning ----------------------------------------------------------
    def plan(self, task_id: str) -> dict:
        """Run one planning round; dispatch immediately only if the operator already approved.

        Converged tasks are not re-planned — that would mint duplicate work orders for already-met
        criteria (same guard as ``run_to_convergence``). On a live task the Lead proposes, the kernel
        gates, and the admitted work waits for approval unless this is same-scope auto continuation.
        """
        with task_dispatch_lock(self._store, task_id):
            return self._plan_owned(task_id)

    def _plan_owned(self, task_id):
        from plumb.kernel.research_contract import enabled

        task = self._require_task(task_id).record
        self._require_execution_target(task_id)
        if self._conductor.converged(task_id):
            return {'planned': False, 'converged': True, 'reason': 'Task already converged.'}
        if task.status == statuses.RUNNING:
            self.reset_provider_quota_circuit()

        result = self._conductor.plan_round(task_id)
        dispatched: tuple[str, ...] = ()
        # A rejected full plan does not revoke a separately committed impact decision.
        if self._is_approved(task_id) and (not result.plan_rejected or enabled(self._store, task_id)):
            dispatched = self._drain(task_id)
        return {
            'planned': True,
            'converged': self._conductor.converged(task_id),
            'dispatched': list(dispatched),
            **result.as_dict(),
        }

    # ---- operator control --------------------------------------------------
    def approve(self, task_id: str) -> dict:
        """Approve the pending batch and dispatch it (manual-first; same-scope auto afterward)."""
        with task_dispatch_lock(self._store, task_id):
            return self._approve_owned(task_id)

    def _approve_owned(self, task_id):
        self._require_task(task_id)
        if not self._record_control(task_id, APPROVED):
            return {'approval': self._approval_state(task_id), 'dispatched': [], 'converged': True}
        self.reset_provider_quota_circuit()
        if registration(self._store, task_id):
            return {'approval': APPROVED, 'invocation': self.enqueue(task_id),
                    'dispatched': [], 'converged': False}
        dispatched = self._drain(task_id)
        return {
            'approval': APPROVED,
            'dispatched': list(dispatched),
            'converged': self._conductor.converged(task_id),
        }

    def reject(self, task_id: str) -> dict:
        """Reject the pending batch: record the operator decision, dispatch nothing.

        The materialized work orders stay pending but are held — the approval gate is closed — until
        the operator approves, or the next Lead re-plans around the rejection.
        """
        self._require_task(task_id)
        self._record_control(task_id, REJECTED)
        return {'approval': REJECTED}

    def stop(self, task_id: str) -> dict:
        """Persist cancellation; acknowledge full cancellation only after all sessions exit."""
        from plumb.persistence.conversation_messages import cancel_messages

        self._require_task(task_id)
        with self._store.transaction() as store:
            task = store.load_task(task_id)
            store.append_decision(self._ids.mint(_OPERATOR_PREFIX), {
                'by': 'operator', 'task_id': task_id, 'disposition': STOPPED,
            })
            cancel_messages(store, task_id)
            if task.record.status not in statuses.TERMINAL:
                store.save_task(Stored(task.record.with_status(statuses.CANCELLING), task.revision))
                waiting = [work for work in store.list_work_orders(task_id)
                           if work.record.status in (statuses.PENDING, statuses.WAITING, statuses.PAUSED)]
                for work in waiting:
                    store.save_work_order(Stored(work.record.with_status(statuses.CANCELLED), work.revision))
                finish_stopped_task(store, task_id)
        self._scheduler.cancel(task_id)
        cleanup = self._cleanup_resources(task_id, recover=True)
        if self._lease is not None:
            def _reap_cleanup(tid):
                nonlocal cleanup
                cleanup = self._cleanup_resources(tid, recover=True)
                return cleanup

            self._lease.reap(
                task_id=task_id,
                evidence=self._evidence,
                cleanup_callback=_reap_cleanup,
            )
        with self._store.transaction() as store:
            finish_stopped_task(store, task_id)
            from plumb.service.environment_hold_settlement import reconcile_holds

            reconcile_holds(store, self._ids, task_id)
            status = store.load_task(task_id).record.status
        publish_dag_final_outputs(
            store=self._store, evidence=self._evidence, ids=self._ids,
            task_id=task_id, cleanup=cleanup,
        )
        return {'approval': STOPPED, 'status': status, 'converged': True, 'cleanup': cleanup}

    def list_holds(self, task_id: str | None = None) -> list[dict]:
        """List active environment-change holds with owner status and cleanup readiness."""
        from plumb.service.environment_changes import (
            _owner_cleanup_confirmed, active_holds, hold_activity,
        )

        rows = []
        for hold in active_holds(self._store):
            if task_id is not None and hold.get('task_id') != task_id:
                continue
            loaded_task = self._store.load_task(hold['task_id'])
            rows.append({
                **deepcopy(hold),
                'task_status': loaded_task.record.status if loaded_task else None,
                'owner_cleanup_confirmed': _owner_cleanup_confirmed(self._store, hold),
                'activity': hold_activity(self._store, hold),
            })
        return rows

    def release_hold(self, hold_id: str, *, reason: str = 'operator_released',
                     force: bool = False) -> dict:
        """Release an environment-change hold once cleanup is confirmed (or explicitly forced)."""
        from plumb.persistence.environment_state import invalidate
        from plumb.service.environment_changes import (
            HELD, RELEASED, _owner_cleanup_confirmed, active_holds,
        )
        from plumb.service.environment_hold_settlement import (
            _affected_consumers_clear, _known_resources_clear,
        )

        if not isinstance(hold_id, str) or not hold_id.strip():
            raise ValueError('hold_id must be a nonempty string.')
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError('Hold release reason must contain text.')
        with self._store.transaction() as store:
            current = next((row for row in active_holds(store)
                            if row.get('hold_id') == hold_id), None)
            if current is None:
                events = [row for _, row, _ in store._repo.list_collection('events', kinds=(HELD, RELEASED))
                          if row.get('hold_id') == hold_id]
                if any(row.get('kind') == RELEASED for row in events):
                    return {'hold_id': hold_id, 'released': False, 'already_released': True}
                raise LookupError(f'Unknown environment hold {hold_id!r}.')
            safe = (_affected_consumers_clear(store, current)
                    and _owner_cleanup_confirmed(store, current)
                    and _known_resources_clear(store, current)
                    and not any(row.record.task_id == current['task_id']
                                for row in store.list_inflight_sessions()))
            if not force and not safe:
                raise ValueError(
                    'Hold owner or affected consumers still have active or unconfirmed execution; '
                    'recover first or pass force=True.'
                )
            invalidate(store, self._ids, current['task_id'],
                       f'运维释放共享节点 hold ({hold_id})：{reason}')
            code = 'operator_force_released' if force and not safe else 'operator_released'
            store.append_event(self._ids.mint('evt'), {
                **current,
                'kind': RELEASED,
                'by': 'operator',
                'forced': bool(force),
                'reason_code': code,
                'reason': reason,
            })
            store.append_decision(self._ids.mint(_OPERATOR_PREFIX), {
                'by': 'operator',
                'task_id': current['task_id'],
                'disposition': 'hold_released',
                'hold_id': hold_id,
                'forced': bool(force),
                'reason': reason,
            })
            return {
                'hold_id': hold_id,
                'task_id': current['task_id'],
                'released': True,
                'forced': bool(force),
                'reason_code': code,
                'reason': reason,
            }

    def inject_note(self, task_id: str, note: str) -> dict:
        """Persist advice for a later Lead plan without resuming or changing authorization."""
        from plumb.service.conversation_messages import _can_queue

        if not isinstance(note, str) or not note.strip():
            raise ValueError('Note must contain text.')
        self._require_task(task_id)
        with self._store.transaction() as store:
            require_remote_binding(store, task_id, note)
            identifier = self._ids.mint(_OPERATOR_PREFIX)
            state = 'queued' if _can_queue(store, task_id) else 'recorded'
            reason = leader_input_recording_reason(store, task_id)
            if reason:
                state = 'recorded'
            store.append_decision(identifier, {
                'by': 'operator', 'task_id': task_id, 'disposition': NOTE, 'note': note,
                'audience': 'lead', 'input_id': identifier, 'input_status': state,
            })
        return {'note_recorded': True, 'input_id': identifier, 'status': state, 'audience': 'lead',
                **({'reason': reason} if reason else {})}

    # ---- observed use -----------------------------------------------------
    def _budget_remaining(self, task_id: str) -> dict:
        # Keep the old response field for clients; all current execution has no budget caps.
        ledger, _revision = self._store.load_budget(task_id)
        return BudgetLedger.from_dict(ledger, self._store.load_task(task_id).record.budget).remaining()

    def _observed_usage(self, task_id):
        ledger, _revision = self._store.load_budget(task_id)
        return BudgetLedger.from_dict(ledger, self._store.load_task(task_id).record.budget).observed_usage()

    def _task_converged(self, task_id: str) -> bool:
        return self._conductor.converged(task_id)

    # ---- boundary validation -----------------------------------------------
    def _require_task(self, task_id: str):
        # The task id is external input at both entrypoints; fail fast and clearly if it's unknown.
        stored = self._store.load_task(task_id)
        if stored is None or stored.record.product_id != self._kernel._product_id:
            raise TaskNotFound(f'No task with id {task_id!r}.')
        return stored

    def _require_execution_target(self, task_id):
        self._deployment.require_supported(task_id)
        require_remote_binding(self._store, task_id)

    # ---- approval state (read over the decisions trail) --------------------
    def _approval_state(self, task_id: str) -> str:
        # The latest operator *control* decision is the current gate state; notes do not move it.
        for decision in reversed(self._store.list_decisions(task_id)):
            if decision.get('by') == 'operator' and decision.get('disposition') in _CONTROL_DISPOSITIONS:
                return decision['disposition']
        return PENDING_APPROVAL

    def _is_approved(self, task_id: str) -> bool:
        return self._approval_state(task_id) == APPROVED

    # ---- writes ------------------------------------------------------------
    def _record_control(self, task_id: str, disposition: str) -> bool:
        if disposition == APPROVED:
            self._require_execution_target(task_id)
        with self._store.transaction() as store:
            if disposition == APPROVED and store.load_task(task_id).record.status != statuses.RUNNING:
                return False
            store.append_decision(self._ids.mint(_OPERATOR_PREFIX), {
                'by': 'operator', 'task_id': task_id, 'disposition': disposition,
            })
        return True

    def _append_operator_decision(self, task_id: str, disposition: str, *, note: str = '') -> None:
        body = {'by': 'operator', 'task_id': task_id, 'disposition': disposition}
        if note:
            body['note'] = note
        self._store.append_decision(self._ids.mint(_OPERATOR_PREFIX), body)

    def _drain(self, task_id: str) -> tuple[str, ...]:
        # A temporarily empty ready queue can still have work executing or awaiting review.
        dispatched: list[str] = []
        while self._is_approved(task_id):
            if not self._store.list_pending_work_orders(task_id) and not self._kernel.has_active(task_id):
                break
            result = self._conductor.dispatch_batch(task_id)
            dispatched.extend(result.dispatched)
            if not result.dispatched:
                if self._kernel.has_active(task_id) or result.waiting and self._kernel.has_startup_retry(task_id):
                    self._kernel.wait_for_activity(task_id)
                    continue
                break
        return tuple(dispatched)


def build_service(*, db_path, evidence_root, executor, product_id,
                  mount=None, clock=None, with_metering=True,
                  experiment_executor=None, experiment_recovery_runner=None, runtime_config=None) -> PlumbService:
    """Wire a ``PlumbService`` from the backing stores and an executor (the CLI/API constructor).

    Composes the whole dependency graph a control-plane process needs — one ``Repository`` under a
    ``KernelStore`` + ``MeteringStore``, an ``EvidenceStore``, a ``LeaseManager`` on the clock, a
    shared ``IdSequencer`` across both loops, the ``KernelLoop`` and the ``ConductorLoop`` — behind one
    call, so an entrypoint supplies only what is environment-specific: where the db and evidence live,
    which executor runs sessions, and the product. ``clock`` defaults to the real ``SystemClock`` and
    ``mount`` to task-bound expert supply; a test injects a ``ManualClock`` and a controlled executor.
    """
    if not isinstance(product_id, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,100}', product_id):
        raise ValueError('Product id must match [A-Za-z0-9][A-Za-z0-9_-]{0,100}.')
    mount = mount if mount is not None else KnowledgeSupply(Path(evidence_root).resolve().parent)
    repo = Repository(db_path)
    store = KernelStore(repo)
    evidence = EvidenceStore(evidence_root)
    clock = clock or SystemClock()
    lease = LeaseManager(store, clock, evidence=evidence)
    # One sequence shared by kernel, conductor, and operator decisions — seeded from what's already
    # persisted so a fresh process continues past the highest id instead of re-minting wo-1 onto an
    # existing store (a create-at-revision-0 collision). The in-process tests build their own
    # single-run sequencer and never restart, so this path is the multi-invocation CLI/API's concern.
    ids = _seed_ids(repo)
    metering = MeteringStore(repo) if with_metering else None
    from plumb.service.tool_runtime import HostTools

    host_tools = HostTools(runtime_config, store, evidence, ids) if runtime_config is not None else None
    kernel = KernelLoop(
        store=store, executor=executor, lease_manager=lease, evidence_store=evidence,
        clock=clock, ids=ids, mount=mount, product_id=product_id, metering_store=metering,
        experiment_executor=experiment_executor,
        host_tools=host_tools,
        scheduling=runtime_config.scheduling_policy() if runtime_config else SchedulingPolicy(),
    )
    conductor = ConductorLoop(
        store=store, executor=executor, kernel_loop=kernel, ids=ids, mount=mount,
        product_id=product_id, metering_store=metering,
    )
    return PlumbService(store=store, conductor=conductor, kernel=kernel, ids=ids,
                        metering=metering, evidence=evidence,
                        experiment_recovery_runner=experiment_recovery_runner, host_tools=host_tools)


def _seed_ids(repo: Repository) -> IdSequencer:
    ids = IdSequencer(
        path=repo.path.with_suffix('.ids.sqlite'),
        batch_size=1,
        prefix_batch_sizes={'evt': 64, 'dec': 64, 'decision': 64},
    )
    max_by_prefix: dict[str, int] = {}
    for record_id in repo.all_record_ids():
        prefix, _, suffix = record_id.rpartition('-')
        if prefix and suffix.isdigit():
            value = int(suffix)
            if value > max_by_prefix.get(prefix, 0):
                max_by_prefix[prefix] = value
    ids.seed_many(max_by_prefix)
    return ids
