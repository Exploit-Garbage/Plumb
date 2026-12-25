"""Adaptive plan/propose/gate loop; execution remains owned by KernelLoop.

A Lead plan is a proposal, never execution authority. The kernel checks scope and
original acceptance before materializing work. Each planning round gets a fresh
brief; observed results fence convergence and stop decisions. Injected executors
also permit deterministic controlled acceptance without starting real research.
"""

from dataclasses import dataclass, field, replace
from datetime import datetime

from plumb.contracts.provider_error import (
    ERROR_KIND_QUOTA_EXHAUSTED,
    QUOTA_MIN_PROBE_WINDOW_S,
    is_quota_exhausted,
    parse_quota_reset_timestamp,
    quota_exhausted_failure,
    rate_limit_failure,
)
from plumb.persistence.provider_cooldown import (
    clear_quota_circuit,
    quota_circuit_status,
    record_quota_exhaustion,
)
from plumb.persistence.task_owner import task_owner
from plumb.kernel.research_contract import enabled
from plumb.kernel.host_waits import resolve_plan_waits
from plumb.workflow.conductor.impact import dispatch_guard, current_inputs, hard_wait, hard_wait_strict
from plumb.workflow.conductor.lead_execution import complete_lead

from plumb.contracts.plan import Plan
from plumb.contracts.deployment_compatibility import preparation_phase
from plumb.contracts.deployment_policy import lead_managed
from plumb.kernel import statuses
from plumb.kernel.delivery_record import archived_raw_events
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.execution import execution_block_reason, finish_stopped_task
from plumb.kernel.records import Session, WorkOrder
from plumb.kernel.store import Stored, list_task_events
from plumb.workflow.conductor.material_index import (
    lead_material_index_plan_problem, publish_lead_material_index,
    static_baseline_gap, block_material_gap, dispatch_material_batch,
)
from plumb.kernel.exit_review import settle_exit_reviews
from plumb.kernel.scheduling import refresh_dependencies
from plumb.kernel.admission import clear_lead_demand, record_demand
from plumb.kernel.agents import prepare_agent
from plumb.kernel.runtime_failures import retry_state, claim_retry
from plumb.kernel.provider_cooldown import record_success
from plumb.workflow.conductor import gate
from plumb.workflow.conductor import goal as goal_mode
from plumb.workflow.conductor.capability_admission import capability_problem, block_capability
from plumb.workflow.conductor.lab_admission import before_planning
from plumb.workflow.conductor.convergence import is_converged, is_loop_halted
from plumb.workflow.conductor.lead_context import has_unplanned_notes, operator_notes
from plumb.workflow.conductor.plan_results import (
    latest_plan, work_results, result_inputs, observed_inputs, record_plan_event,
)
from plumb.workflow.conductor.supervision import supervise_active
from plumb.workflow.conductor.review_dispatch import review_before_plan
from plumb.workflow.conductor.lead_taskpack import CONDUCTOR_EXPERT_ID
from plumb.workflow.conductor.work_reuse import gate_reuse, inherit_reuse
from plumb.workflow.conductor.lead_format import (
    lead_format_block, lead_session_fields, judge_lead_format, latest_lead_format,
    blocked_input_review, reject_input_assessment,
)
from plumb.workflow.environment import ensure_preparation, gate_environment, constrain_stop
from plumb.contracts.environment import (
    ENVIRONMENT_EXPERTS, environment_for, has_unplanned_environment, work_purpose,
)
from plumb.kernel.effective_tags import is_environment_changing, runtime_environment_sensitive
from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.kernel.format_recovery import local_format_continuation_pending
from plumb.persistence.leader_inputs import list_leader_inputs
from plumb.kernel.dialogue_admission import input_wait_reason, input_snapshot
from plumb.persistence.conversation_messages import pending_messages
from plumb.workflow.conductor.external_input import resolution_problem, apply_resolutions
from plumb.workflow.conductor.repair_resolution import (
    repair_resolution_problem, apply_repair_resolutions, unassociated_repair_reason,
)
from plumb.kernel.runtime_prerequisites import (
    apply_gap_assignments,
    gap_assignment_problem,
    routeable_gaps,
)
from plumb.workflow.conductor.plan_correction import (
    MAX_PLAN_CORRECTIONS, correction_pending, claim_correction, record_correction,
    correction_block_reason, record_plan_problem, release_running_correction,
)
from plumb.persistence.supervision import report_inputs
from plumb.workflow.conductor.planning_status import (
    clear_problem, consume_retry, record_problem, remember_outcome, retry_requested,
)
from plumb.workflow.conductor.planning_wait import wait_for_current_problem
from plumb.workflow.conductor.tool_protocol_recovery import claim_ledger

# Lead owns the same lease, inherited execution lock and accounting boundary as an expert.
LEAD_ROLE = 'lead'

# How many dispatch rounds run before the Lead is restarted (docs/02 §7 ``lead_every`` = 4 rounds).
DEFAULT_LEAD_EVERY = 4
DEFAULT_SUPERVISION_INTERVAL_S = 30.0
_LEAD_EXEC_RETRY_COLLECTION = 'lead_execution_retries'
_NON_REARMABLE_LEAD_ERROR_KINDS = frozenset({
    'provider_rate_limit',
    ERROR_KIND_QUOTA_EXHAUSTED,
    'repository_busy',
    'executor_config_invalid',
    'executor_capability_unsupported',
    'input_limit',
    'repeated_invalid_tool_arguments',
    'repeated_tool_protocol_failure',
})

@dataclass(frozen=True, slots=True)
class PlanRoundResult:
    """What one planning round did — the handle the service/test asserts against."""

    lead_session_id: str
    verdicts: tuple[gate.ProposalVerdict, ...] = field(default_factory=tuple)
    materialized: tuple[str, ...] = field(default_factory=tuple)
    reused: tuple[str, ...] = field(default_factory=tuple)
    narrative: str = ''
    stop_recommendation: bool = False
    plan_rejected: bool = False
    reason: str = ''
    interrupted: bool = False
    format_error: bool = False
    waiting: bool = False
    observed_completed: tuple[str, ...] = field(default_factory=tuple)
    execution_failed: bool = False
    input_assessments: tuple[dict, ...] = ()
    review_only: bool = False
    input_resolutions: tuple[dict, ...] = ()
    repair_resolutions: tuple[dict, ...] = ()
    gap_assignments: tuple[dict, ...] = ()
    product_material_index_path: str = ''
    product_material_index_entry_count: int = 0
    action_errors: tuple[dict, ...] = ()
    empty_model_output: bool = False
    malformed_model_output: bool = False
    input_review_turn: bool = False

    @property
    def rejected(self) -> tuple[gate.ProposalVerdict, ...]:
        return tuple(v for v in self.verdicts if v.disposition == gate.REJECTED)

    def as_dict(self) -> dict:
        return {
            'lead_session_id': self.lead_session_id,
            'materialized': list(self.materialized),
            'reused': list(self.reused),
            'rejected': [
                {'profile_id': v.proposal.profile_id, 'reason': v.reason} for v in self.rejected
            ],
            'narrative': self.narrative,
            'stop_recommendation': self.stop_recommendation,
            'plan_rejected': self.plan_rejected,
            'reason': self.reason,
            'interrupted': self.interrupted,
            'format_error': self.format_error,
            'waiting': self.waiting,
            'observed_completed': list(self.observed_completed),
            'execution_failed': self.execution_failed,
            'input_assessments': list(self.input_assessments),
            'review_only': self.review_only,
            'input_resolutions': list(self.input_resolutions),
            'repair_resolutions': list(self.repair_resolutions),
            'gap_assignments': list(self.gap_assignments),
            'product_material_index_path': self.product_material_index_path,
            'product_material_index_entry_count': self.product_material_index_entry_count,
            'action_errors': list(self.action_errors),
        }


class ConductorLoop:
    """The Regime-B planning loop: propose → gate → materialize, then reuse the kernel for dispatch."""

    def __init__(
        self,
        *,
        store,
        executor,
        kernel_loop,
        ids,
        mount,
        product_id,
        metering_store=None,
        lead_every: int = DEFAULT_LEAD_EVERY,
        supervision_interval_s: float = DEFAULT_SUPERVISION_INTERVAL_S,
    ):
        self._store = store
        self._executor = executor
        self._kernel = kernel_loop  # the dispatch half (reused, not reimplemented)
        self._ids = ids  # SHARED with the kernel loop so dec/sess/wo/lead id spaces stay monotonic
        self._mount = mount
        self._product_id = product_id
        self._metering = metering_store
        self._lead_every = lead_every
        self._supervision_interval_s = supervision_interval_s
        self._supervision_last = {}
        self._lead_runs = {}

    def owned_task_ids(self):
        return set(self._lead_runs)

    def drain_leads(self, task_id):
        # Shutdown first persists cancellation, then waits for the owner to settle its Lead.
        if completion := self._lead_runs.get(task_id):
            completion.wait()

    # ---- one planning round (propose → gate → materialize) -----------------
    def plan_round(self, task_id: str, *, research_inputs=(),
                   research_stage='product:1:open_research', review_only=False) -> PlanRoundResult:
        with task_owner(self._store, task_id):
            outcome = self._plan_round_owned(task_id, research_inputs=research_inputs,
                research_stage=research_stage, review_only=review_only)
            with self._store.transaction() as store:
                remember_outcome(store, self._ids, task_id, outcome, self._kernel._clock.now(), review_only=review_only)
            return outcome

    def _plan_round_owned(self, task_id, *, research_inputs=(),
                          research_stage='product:1:open_research', review_only=False):
        """Rework malformed planner output before treating it as a research decision."""
        if pause_reason := self._check_and_pause_on_quota_exhaustion(task_id):
            return PlanRoundResult('', reason=pause_reason, plan_rejected=True, interrupted=True)
        if reason := execution_block_reason(self._store, task_id):
            return PlanRoundResult('', reason=reason, plan_rejected=True, interrupted=True)
        if reason := input_wait_reason(self._store, task_id):
            return PlanRoundResult('', reason=reason, waiting=True)
        if reason := before_planning(self, task_id, review_only=review_only,
                                    immutable_inputs=bool(research_inputs)):
            return PlanRoundResult('', reason=reason, plan_rejected=True, interrupted=True)
        if error := capability_problem(self, self._store, task_id, review_only=review_only):
            # A configuration fault stops new admission, not an already healthy expert.
            if not review_only:
                with self._store.transaction() as store:
                    record_problem(store, self._ids, task_id, '', str(error), self._kernel._clock.now(),
                                   kind='capability_failed')
            block_capability(self, task_id, error)
            return PlanRoundResult('', reason=str(error), plan_rejected=True,
                                   execution_failed=True)
        ensure_preparation(self._store, self._ids, task_id)
        refresh_dependencies(self._store, task_id)
        from plumb.kernel.format_recovery import MAX_REPAIRS

        feedback = ''
        max_exec_retries = 3
        execution_retries = 0 if review_only else self._lead_retry_budget_load(task_id)
        # Allow the initial reply plus the full persisted planning-correction, syntax-repair
        # cycles, and bounded Lead execution/timeout/malformed-output recovery budgets.
        attempts = MAX_PLAN_CORRECTIONS + (MAX_REPAIRS + 1) * (max_exec_retries + 1)
        for attempt in range(1, attempts + 1):
            state = latest_lead_format(self._store, task_id)
            repairing = state and state['state'] in ('pending', 'running')
            if not repairing and (reason := correction_block_reason(self._store, task_id)):
                return PlanRoundResult('', reason=reason, plan_rejected=True)
            if state := lead_format_block(self._store, task_id):
                waiting = state['state'] == 'running'
                if not waiting and not self._input_review_has_work(task_id):
                    with self._store.transaction() as store:
                        goal_mode._block_or_report(store, self._ids, task_id,
                                                   self._kernel._evidence, state['reason'])
                return PlanRoundResult('', reason=state['reason'], plan_rejected=not waiting, waiting=waiting)
            has_queued_inputs = any(
                row['status'] == 'queued' for row in list_leader_inputs(self._store, task_id)
            )
            round_retry_cap = min(max_exec_retries, 1) if (review_only or has_queued_inputs) else max_exec_retries
            allow_exec_retry = execution_retries < round_retry_cap and attempt < attempts
            outcome = self._plan_attempt(task_id, research_inputs, research_stage,
                                         feedback, not allow_exec_retry, review_only)
            if outcome.interrupted:
                return outcome
            if outcome.execution_failed:
                if pause_reason := self._check_and_pause_on_quota_exhaustion(
                    task_id, session_id=outcome.lead_session_id, reason=outcome.reason,
                ):
                    return replace(outcome, reason=pause_reason, interrupted=True, waiting=False)
                error_kind = self._lead_failure_error_kind(
                    task_id, outcome.lead_session_id, outcome.reason,
                )
                is_model_output_fault = bool(outcome.empty_model_output or outcome.malformed_model_output)
                effective_max = (
                    min(max_exec_retries, 1)
                    if (review_only or (is_model_output_fault and outcome.input_review_turn))
                    else max_exec_retries
                )
                if (
                    error_kind not in _NON_REARMABLE_LEAD_ERROR_KINDS
                    and not self._lead_failure_is_deterministic_startup(task_id, outcome.lead_session_id)
                    and not outcome.waiting
                    and not execution_block_reason(self._store, task_id)
                    and execution_retries < effective_max
                    and attempt < attempts
                    and self._lead_cleanup_confirmed(task_id, outcome.lead_session_id)
                ):
                    execution_retries += 1
                    if not review_only:
                        self._lead_retry_budget_save(task_id, execution_retries)
                    self._rearm_lead_execution_retry(
                        task_id, outcome.lead_session_id, outcome.reason, execution_retries, effective_max,
                    )
                    if outcome.empty_model_output:
                        feedback = (
                            f'Host Lead empty-output recovery: previous planning attempt '
                            f'{outcome.lead_session_id or "lead"} exited normally with 0-byte/empty output '
                            f'(retry {execution_retries}/{effective_max} on a fresh clean thread). '
                            f'Emit a complete valid plan/v1 JSON object directly.'
                        )
                    elif outcome.malformed_model_output:
                        feedback = (
                            f'Host Lead malformed-output recovery: previous planning attempt '
                            f'{outcome.lead_session_id or "lead"} produced unparseable or unpreservable JSON '
                            f'(retry {execution_retries}/{effective_max} on a fresh clean thread). '
                            f'Emit one complete valid plan/v1 JSON object directly without extra prose or duplicated fields.'
                        )
                    else:
                        feedback = (
                            f'Host Lead execution recovery: previous planning attempt '
                            f'{outcome.lead_session_id or "lead"} stopped without final plan/v1 JSON '
                            f'({outcome.reason}; retry {execution_retries}/{effective_max}). '
                            f'Emit a concise valid plan/v1 JSON object directly.'
                        )
                    continue
                if is_model_output_fault and not outcome.waiting and not outcome.interrupted:
                    with self._store.transaction() as store:
                        if review_only or (outcome.malformed_model_output and outcome.input_review_turn):
                            if not blocked_input_review(store, task_id) and outcome.lead_session_id:
                                loaded_sess = store.load_session(outcome.lead_session_id)
                                if loaded_sess is not None:
                                    from plumb.contracts.executor import SessionResult, UsageRecord
                                    from plumb.kernel.format_recovery import FORMATS
                                    from plumb.workflow.conductor.lead_context import operator_notes
                                    from plumb.workflow.conductor.lead_format import _exhaust_input_review
                                    from plumb.workflow.conductor.leader_inputs import pending_leader_inputs

                                    logical_id = (
                                        loaded_sess.record.logical_delivery_id
                                        or loaded_sess.record.session_id
                                    )
                                    if outcome.malformed_model_output and store._repo.load(FORMATS, logical_id):
                                        exhausted_reason = _exhaust_input_review(
                                            store, loaded_sess.record, outcome.reason,
                                        )
                                    else:
                                        exhausted_reason = reject_input_assessment(
                                            store, self._kernel._evidence, loaded_sess.record,
                                            SessionResult(
                                                task_id=task_id, output=None,
                                                usage=UsageRecord(complete=False), final_text='',
                                            ),
                                            outcome.reason,
                                            note_count=len(operator_notes(store, task_id)),
                                            input_ids=tuple(
                                                row['input_id'] for row in pending_leader_inputs(store, task_id)
                                            ),
                                            review_only=review_only,
                                        )
                                    outcome = replace(outcome, reason=exhausted_reason)
                        if not review_only:
                            remember_outcome(
                                store, self._ids, task_id, outcome,
                                self._kernel._clock.now(), review_only=review_only,
                            )
                            fmt_state = latest_lead_format(store, task_id)
                            if (outcome.malformed_model_output
                                    and fmt_state and fmt_state.get('state') == 'exhausted'
                                    and not self._input_review_has_work(task_id, store=store)):
                                goal_mode._block_or_report(
                                    store, self._ids, task_id, self._kernel._evidence, outcome.reason,
                                )
                return outcome
            if outcome.plan_rejected and not outcome.execution_failed and correction_pending(self._store, task_id):
                feedback = ''
                continue
            if not outcome.format_error:
                return outcome
            feedback = outcome.reason
        return outcome

    def _plan_attempt(self, task_id, research_inputs, research_stage, feedback, final_attempt, review_only=False):
        """Plan under the same admission, usage and cancellation rules as expert execution."""
        if reason := execution_block_reason(self._store, task_id):
            return PlanRoundResult(lead_session_id='', plan_rejected=True, reason=reason)
        failure = retry_state(self._store, task_id)
        if failure and not failure.get('resolved') and failure['retry_at'] is None:
            return self._planning_fault(task_id, '', failure['reason'])
        report = self._kernel.mount_report(task_id)
        with self._store.transaction() as store:
            record_demand(store, task_id, self._kernel.scheduling.provider_id,
                          self._kernel._clock.now(), role='lead')
            if reason := self._kernel.session_admission_reason(store, task_id, role=LEAD_ROLE):
                return PlanRoundResult(lead_session_id='', reason=reason, waiting=True)
            lead_session_id = self._open_lead_session(task_id, store, review_only=review_only)
            if not store.load_session(lead_session_id).record.repair_of_session_id:
                claim_correction(store, task_id, lead_session_id)
            claim_retry(store, store.load_session(lead_session_id).record,
                        tool_protocol=claim_ledger(store, task_id))
        session = self._store.load_session(lead_session_id).record
        with self._kernel.session_guard(None, session) as descriptor:
            if self._store.load_session(lead_session_id).record.status != statuses.SESSION_RUNNING:
                with self._store.transaction() as store:
                    release_running_correction(
                        store, task_id, session.repair_of_session_id or lead_session_id,
                    )
                return PlanRoundResult(lead_session_id, plan_rejected=True,
                                       reason='Session recovered.', interrupted=True)
            from plumb.persistence.agent_runtime_gc import maybe_reset_rotated_lead_runtime

            maybe_reset_rotated_lead_runtime(
                self._store, getattr(self._kernel, '_evidence', None), task_id, session=session
            )
            return self._complete_lead(report, task_id, lead_session_id, descriptor,
                                        research_inputs, research_stage, feedback, final_attempt, review_only)

    def _complete_lead(self, report, task_id, session_id, descriptor, research_inputs, research_stage,
                       feedback, final_attempt, review_only=False):
        return complete_lead(self, report, task_id, session_id, descriptor, research_inputs,
                             research_stage, feedback, final_attempt, review_only)

    def _input_review_has_work(self, task_id, *, store=None):
        store = store or self._store
        if enabled(store, task_id):
            active = any(row.record.task_id == task_id for row in store.list_inflight_sessions())
            return active or any(dispatch_ready(store, row.record)
                and dispatch_guard(store, row.record, now=self._kernel._clock.now())
                for row in store.list_pending_work_orders(task_id))
        if not blocked_input_review(store, task_id):
            return False
        refresh_dependencies(store, task_id)
        # Settlement and the new protocol block must be read through the same transaction.
        active = any(row.record.task_id == task_id for row in store.list_inflight_sessions())
        return active or any(dispatch_ready(store, row.record) for row in store.list_pending_work_orders(task_id))

    def _lead_retry_budget_load(self, task_id: str) -> int:
        recovery_count = len(self._store.list_events(task_id, kinds=('recovery',)))
        loaded = self._store._repo.load(_LEAD_EXEC_RETRY_COLLECTION, task_id)
        if retry_requested(self._store, task_id) or (
            loaded is not None and int(loaded[0].get('recovery_count', 0)) != recovery_count
        ):
            if loaded is not None:
                self._lead_retry_budget_save(task_id, 0)
            return 0
        return int(loaded[0].get('attempts', 0)) if loaded is not None else 0

    def _lead_retry_budget_save(self, task_id: str, attempts: int, *, store=None) -> None:
        def _write(tx) -> None:
            recovery_count = len(tx.list_events(task_id, kinds=('recovery',)))
            loaded = tx._repo.load(_LEAD_EXEC_RETRY_COLLECTION, task_id)
            rev = loaded[1] if loaded is not None else 0
            tx._repo.save(_LEAD_EXEC_RETRY_COLLECTION, task_id, {
                'task_id': task_id,
                'attempts': max(0, int(attempts)),
                'recovery_count': recovery_count,
            }, rev)

        if store is not None:
            _write(store)
        else:
            with self._store.transaction() as tx:
                _write(tx)

    def _lead_failure_error_kind(self, task_id: str, session_id: str, reason: str = '') -> str:
        rec = None
        if session_id:
            loaded = self._store._repo.load('runtime_failures', session_id)
            if loaded is not None and isinstance(loaded[0], dict):
                rec = loaded[0]
        if rec is None:
            reason_l = str(reason or '').lower()
            if is_quota_exhausted(reason):
                return ERROR_KIND_QUOTA_EXHAUSTED
            if 'repository is busy' in reason_l or 'database is locked' in reason_l:
                return 'repository_busy'
            state = retry_state(self._store, task_id)
            if isinstance(state, dict) and (not session_id or state.get('session_id') == session_id):
                rec = state
        rec_dict = rec if isinstance(rec, dict) else {}
        if quota_exhausted_failure(rec_dict) or is_quota_exhausted(reason, rec_dict):
            return ERROR_KIND_QUOTA_EXHAUSTED
        if rate_limit_failure(rec_dict) or rec_dict.get('error_kind') == 'provider_rate_limit':
            return 'provider_rate_limit'
        reason_l = str(reason or rec_dict.get('reason') or '').lower()
        if (rec_dict.get('error_kind') == 'repository_busy'
                or 'repository is busy' in reason_l
                or 'database is locked' in reason_l):
            return 'repository_busy'
        return str(rec_dict.get('error_kind') or 'executor_error')

    def _check_and_pause_on_quota_exhaustion(
        self, task_id: str, *, session_id: str = '', reason: str = '',
    ) -> str | None:
        """Detect hard daily/account quota exhaustion, open the circuit-breaker, and auto-pause."""
        now = self._kernel._clock.now()
        default_provider = self._kernel.scheduling.provider_id
        handled_sessions: set[str] = set()
        for ev in self._store.list_events(task_id, kinds=('provider_quota_paused',)):
            if ev.get('source_session_id'):
                handled_sessions.add(str(ev['source_session_id']))
            for sid in ev.get('handled_session_ids') or ():
                if sid:
                    handled_sessions.add(str(sid))

        detected_reason = ''
        detected_provider = default_provider
        detected_session = ''
        detected_until = None
        detected_from_circuit = False
        matched_sessions: set[str] = set()

        if session_id or reason:
            loaded_fail = self._store._repo.load('runtime_failures', session_id) if session_id else None
            fail_rec = loaded_fail[0] if (loaded_fail and isinstance(loaded_fail[0], dict)) else {}
            if (not session_id or session_id not in handled_sessions) and (
                quota_exhausted_failure(fail_rec) or is_quota_exhausted(reason, fail_rec)
            ):
                detected_reason = str(reason or fail_rec.get('reason') or '')
                detected_provider = str(fail_rec.get('provider_id') or default_provider)
                detected_session = session_id or str(fail_rec.get('session_id') or '')
                if detected_session:
                    matched_sessions.add(detected_session)
                if isinstance(fail_rec.get('quota_exhausted_until'), (int, float)) and fail_rec['quota_exhausted_until'] > 0:
                    detected_until = float(fail_rec['quota_exhausted_until'])

        from plumb.kernel.work_replacement import replacements

        superseded = replacements(self._store, task_id)
        for _key, row, _rev in self._store._repo.list_collection('runtime_retry_state', task_id=task_id):
            if not isinstance(row, dict):
                continue
            if row.get('resolved') or row.get('retry_at') is not None or row.get('active_session_id') is not None:
                continue
            row_wid = row.get('work_order_id')
            if row_wid:
                if row_wid in superseded:
                    continue
                loaded_wo = self._store.load_work_order(row_wid)
                if loaded_wo is None or loaded_wo.record.status in (statuses.CANCELLED, statuses.COMPLETED):
                    continue
            row_sid = str(row.get('session_id') or '')
            if row_sid and row_sid in handled_sessions:
                continue
            if quota_exhausted_failure(row):
                if row_sid:
                    matched_sessions.add(row_sid)
                if not detected_reason:
                    detected_reason = str(row.get('reason') or '')
                    detected_provider = str(row.get('provider_id') or default_provider)
                    detected_session = row_sid
                    if isinstance(row.get('quota_exhausted_until'), (int, float)) and row['quota_exhausted_until'] > 0:
                        detected_until = float(row['quota_exhausted_until'])

        if not detected_reason:
            circuit = quota_circuit_status(self._store, default_provider, now)
            if circuit is not None:
                source_tid = circuit.get('source_task_id') or ''
                if source_tid and source_tid != task_id:
                    source_task = self._store.load_task(source_tid)
                    if source_task is None or source_task.record.status in statuses.TERMINAL:
                        with self._store.transaction() as store:
                            fresh = quota_circuit_status(store, default_provider, now)
                            fresh_src = (fresh.get('source_task_id') or '') if fresh is not None else ''
                            if fresh is None:
                                circuit = None
                            elif fresh_src == source_tid:
                                fresh_task = store.load_task(source_tid)
                                if fresh_task is None or fresh_task.record.status in statuses.TERMINAL:
                                    clear_quota_circuit(store, fresh['provider_id'])
                                    circuit = None
                                else:
                                    circuit = fresh
                            else:
                                circuit = fresh
            if circuit is not None:
                detected_reason = circuit['quota_reason'] or 'Provider daily/account quota exhausted.'
                detected_provider = circuit['provider_id']
                detected_until = circuit['quota_exhausted_until']
                detected_from_circuit = True

        if not detected_reason:
            return None

        if detected_until is None:
            parsed = parse_quota_reset_timestamp(detected_reason, now)
            detected_until = parsed if parsed is not None else (float(now) + QUOTA_MIN_PROBE_WINDOW_S)

        try:
            reset_str = datetime.fromtimestamp(detected_until).strftime('%Y-%m-%d %H:%M:%S')
        except (OverflowError, OSError, ValueError):
            reset_str = f'{detected_until:.0f}'
        pause_reason = (
            f'模型服务商 ({detected_provider}) 配额已耗尽，任务已自动暂停'
            f'（预计重置/可探测时间：{reset_str}；原因：{detected_reason[:240]}）。'
            f'请待配额重置、扩容配额或切换模型服务商后执行 /continue 恢复。'
        )
        from plumb.kernel.pause import pause_request
        from plumb.service.environment_hold_settlement import reconcile_holds

        invalidate_cache = getattr(self._kernel, '_invalidate_cancel_cache', None)
        if callable(invalidate_cache):
            invalidate_cache(task_id)
        with self._store.transaction() as store:
            loaded_task = store.load_task(task_id)
            if (
                not detected_from_circuit
                and loaded_task is not None
                and loaded_task.record.status not in statuses.TERMINAL
            ):
                record_quota_exhaustion(
                    store,
                    detected_provider,
                    now=now,
                    until=detected_until,
                    reason=detected_reason,
                    source_task_id=task_id,
                    source_session_id=detected_session,
                )
            if loaded_task is not None and loaded_task.record.status == statuses.RUNNING:
                store.save_task(Stored(loaded_task.record.with_status(statuses.PAUSING), loaded_task.revision))
                for row in store.list_work_orders(task_id):
                    if row.record.status in (statuses.PENDING, statuses.WAITING):
                        store.save_work_order(Stored(row.record.with_status(statuses.PAUSED), row.revision))
                finish_stopped_task(store, task_id)
                reconcile_holds(store, self._ids, task_id)
                store.append_decision(self._ids.mint('dec'), pause_request(
                    task_id,
                    'provider_quota_exhausted',
                    now,
                    error_type=ERROR_KIND_QUOTA_EXHAUSTED,
                    reason=pause_reason,
                    session_id=detected_session,
                    failure_id=detected_session,
                    extra={'quota_exhausted_until': detected_until},
                ))
                store.append_event(self._ids.mint('evt'), {
                    'kind': 'provider_quota_paused',
                    'task_id': task_id,
                    'provider_id': detected_provider,
                    'source_session_id': detected_session,
                    **({'handled_session_ids': sorted(matched_sessions)} if matched_sessions else {}),
                    'from_shared_circuit': detected_from_circuit,
                    'quota_exhausted_until': detected_until,
                    'reason': pause_reason,
                    'recorded_at': now,
                    'simulation': True,
                })
        return pause_reason

    def _lead_failure_is_deterministic_startup(self, task_id: str, session_id: str) -> bool:
        body = None
        if session_id:
            loaded = self._store._repo.load('runtime_failures', session_id)
            if loaded and isinstance(loaded[0], dict):
                body = loaded[0]
        if body is None:
            state = retry_state(self._store, task_id)
            if isinstance(state, dict):
                body = state
        if not isinstance(body, dict):
            return False
        if body.get('error_kind') in _NON_REARMABLE_LEAD_ERROR_KINDS:
            return True
        phase = body.get('phase')
        if (phase in ('spawn', 'initialize', 'preparation', 'pre_start')
                and body.get('turn_start_attempted') is False
                and body.get('retryable_startup') is False):
            return True
        return False

    def _lead_cleanup_confirmed(self, task_id: str, session_id: str) -> bool:
        if not session_id:
            return False
        from plumb.persistence.session_runtime import SessionRuntime

        session_ids = [session_id]
        loaded_sess = self._store.load_session(session_id)
        if loaded_sess is not None and loaded_sess.record.repair_of_session_id:
            source_id = loaded_sess.record.repair_of_session_id
            if source_id and source_id not in session_ids:
                session_ids.append(source_id)
        for sid in session_ids:
            loaded_fail = self._store._repo.load('runtime_failures', sid)
            if loaded_fail and loaded_fail[0].get('cleanup_confirmed') is False:
                return False
            receipt = SessionRuntime(self._kernel._evidence, task_id, sid).cleanup_receipt()
            if not bool(receipt.get('cleanup_confirmed')):
                return False
        return True

    def _rearm_lead_execution_retry(
        self, task_id: str, session_id: str, reason: str, retry_no: int, max_retries: int,
    ) -> None:
        from plumb.kernel.format_recovery import FORMATS
        from plumb.kernel.runtime_failures import _retire_poisoned_thread, rearm_retry

        now = self._kernel._clock.now()
        with self._store.transaction() as store:
            loaded_sess = store.load_session(session_id) if session_id else None
            owner_session_id = session_id
            if loaded_sess is not None:
                _retire_poisoned_thread(store, loaded_sess.record, reason='lead_execution_retry')
                source_id = loaded_sess.record.repair_of_session_id
                if source_id:
                    owner_session_id = source_id
                    loaded_source = store.load_session(source_id)
                    if loaded_source is not None:
                        _retire_poisoned_thread(store, loaded_source.record, reason='lead_execution_retry')
            state = retry_state(store, task_id)
            if state and not state.get('resolved') and state.get('retry_at') is None:
                rearm_retry(store, task_id, None, now)
            release_running_correction(store, task_id, owner_session_id)
            repair = latest_lead_format(store, task_id)
            current_logical_id = (
                (loaded_sess.record.logical_delivery_id or '') if loaded_sess is not None else ''
            ) or owner_session_id
            current_round_ids = {cid for cid in (current_logical_id, owner_session_id, session_id) if cid}
            if (repair
                    and repair.get('state') in ('content_rejected', 'contract_rejected', 'exhausted')
                    and repair.get('logical_delivery_id') in current_round_ids):
                fmt_key = repair['logical_delivery_id']
                loaded_fmt = store._repo.load(FORMATS, fmt_key)
                if loaded_fmt is not None:
                    fmt_body, fmt_rev = loaded_fmt
                    store._repo.save(
                        FORMATS, fmt_key,
                        {**fmt_body, 'state': 'superseded', 'superseded_by': 'lead_execution_retry'},
                        fmt_rev,
                    )
            clear_problem(
                store, self._ids, task_id, now,
                reason='Retrying Lead execution on a fresh clean thread.',
            )
            store.append_event(self._ids.mint('evt'), {
                'kind': 'lead_execution_retry_scheduled',
                'task_id': task_id,
                'source_session_id': session_id,
                'reason': reason,
                'retry_attempt': retry_no,
                'max_retries': max_retries,
                'recorded_at': now,
                'simulation': True,
            })

    def _planning_fault(self, task_id, session_id, reason, *, allow_block=True):
        from plumb.workflow.conductor.tool_protocol_recovery import protocol_failure, recover_protocol

        if session_id:
            with self._store.transaction() as store:
                loaded_s = store.load_session(session_id)
                owner_id = (
                    (loaded_s.record.repair_of_session_id or session_id)
                    if loaded_s is not None else session_id
                )
                release_running_correction(store, task_id, owner_id)
        if pause_reason := self._check_and_pause_on_quota_exhaustion(
            task_id, session_id=session_id, reason=reason,
        ):
            return PlanRoundResult(session_id, reason=pause_reason, waiting=False,
                                   plan_rejected=True, interrupted=True, execution_failed=True)
        with self._store.transaction() as store:
            recover_protocol(store, self._ids, task_id, self._kernel._clock.now())
        failure = retry_state(self._store, task_id)
        protocol = protocol_failure(self._store, task_id)
        session_id = session_id or (protocol['session_id'] if protocol else '')
        interrupted = bool(execution_block_reason(self._store, task_id))
        waiting = bool(not interrupted and (input_wait_reason(self._store, task_id)
                       or failure and failure['retry_at'] is not None))
        if not waiting and not interrupted and protocol and allow_block:
            with self._store.transaction() as store:
                record_problem(store, self._ids, task_id, failure['session_id'], reason,
                               self._kernel._clock.now(), kind='tool_protocol_failed')
        available = self._has_pending(task_id) or self._kernel.has_active(task_id)
        if enabled(self._store, task_id):
            available = self._input_review_has_work(task_id)
        if not waiting and not interrupted and not available and allow_block:
            with self._store.transaction() as store:
                record_problem(store, self._ids, task_id, session_id, reason,
                               self._kernel._clock.now(), kind='execution_failed')
                goal_mode._block_or_report(store, self._ids, task_id, self._kernel._evidence, reason)
        return PlanRoundResult(session_id, reason=reason, waiting=waiting,
                               plan_rejected=not waiting, interrupted=interrupted, execution_failed=True)

    def _commit_plan(self, store, task_id, session_id, result, report, reason, research_inputs=(),
                     research_stage='product:1:open_research', note_count=0, environment_generation=None,
                     input_ids=(), review_only=False, observed_results=None, dialogue_snapshot=None, *,
                     allow_block=True):
        task_stopped = execution_block_reason(store, task_id) or (None if reason == 'timeout' else reason)
        if task_stopped:
            return self._reject_plan(store, task_id, session_id, task_stopped, result, interrupted=True)
        if result.stop_reason == 'timeout':
            timeout_msg = (
                'Lead turn timed out after producing archived final text past deadline; '
                'late output was not admitted as plan/v1 JSON.'
                if getattr(result, 'final_text', None)
                else 'Lead turn timed out before producing final plan/v1 JSON.'
            )
            return self._reject_plan(
                store, task_id, session_id,
                timeout_msg,
                result, interrupted=False, execution_failed=True, record_status=allow_block,
            )
        if result.stop_reason:
            return self._reject_plan(store, task_id, session_id, result.stop_reason, result, interrupted=True)
        if (input_wait_reason(store, task_id)
                or dialogue_snapshot is not None and dialogue_snapshot != input_snapshot(store, task_id)):
            return self._defer_for_dialogue(store, task_id, session_id)
        session = store.load_session(session_id).record
        is_empty_lead_turn = (
            not session.repair_of_session_id
            and result.stop_reason is None
            and (
                result.output == {}
                or (result.output is None and not (result.final_text or '').strip())
            )
        )
        if is_empty_lead_turn:
            empty_reason = (
                'empty_model_output: Lead turn completed normally with empty final output '
                '(0 bytes / empty object); format-only repair cannot supply conclusions or plans.'
            )
            if review_only and allow_block:
                empty_reason = reject_input_assessment(
                    store, self._kernel._evidence, session, result, empty_reason,
                    note_count=note_count, input_ids=input_ids, review_only=review_only,
                )
            return self._reject_plan(
                store, task_id, session_id, empty_reason, result,
                interrupted=False, format_error=False, execution_failed=True,
                empty_model_output=True, review_only=review_only,
                input_review_turn=bool(input_ids or review_only),
                record_status=allow_block,
            )
        if not is_quota_exhausted(result.output_error or ''):
            clear_quota_circuit(store, session.provider_id)
        if isinstance(result.output, dict) and result.output.get('findings'):
            from plumb.kernel.format_recovery import finish_format

            if not review_only:
                self._lead_retry_budget_save(task_id, 0, store=store)
            problem = self._lead_overstep(result.output)
            finish_format(store, session, content_problem=problem)
            return self._reject_planning_content(store, task_id, session_id, problem, result,
                                                  note_count, input_ids, review_only)
        if failure := judge_lead_format(store, self._kernel._evidence, session, result,
                                       note_count=note_count, input_ids=input_ids, review_only=review_only,
                                       allow_block=allow_block):
            if failure.get('replan'):
                if not review_only:
                    self._lead_retry_budget_save(task_id, 0, store=store)
                return self._reject_correctable_plan(store, task_id, session_id, failure['reason'], result,
                    observed_results, note_count, input_ids, review_only, failure['diagnostics'])
            if failure.get('malformed_model_output'):
                return self._reject_plan(
                    store, task_id, session_id, failure['reason'], result,
                    interrupted=False, format_error=failure['format_error'],
                    execution_failed=True, malformed_model_output=True,
                    review_only=review_only,
                    input_review_turn=bool(input_ids or review_only),
                    record_status=allow_block,
                )
            return self._reject_plan(store, task_id, session_id, failure['reason'], result,
                                     format_error=failure['format_error'])
        if not review_only:
            self._lead_retry_budget_save(task_id, 0, store=store)
        overstep = result.output_error or self._lead_overstep(result.output)
        if overstep:
            return self._reject_planning_content(store, task_id, session_id, overstep, result,
                                                  note_count, input_ids, review_only)
        plan, problem = self._read_plan(store, task_id, result.output, input_ids, review_only,
                                        immutable_inputs=bool(research_inputs), results=observed_results,
                                        research_stage=research_stage,
                                        evidence=getattr(self._kernel, '_evidence', None), session=session)
        if problem:
            return self._reject_correctable_plan(store, task_id, session_id, problem, result,
                                                  observed_results, note_count, input_ids, review_only)
        return self._accept_plan(store, task_id, session_id, plan, result, report, research_inputs,
            research_stage, note_count, environment_generation, input_ids, review_only, observed_results)

    def _defer_for_dialogue(self, store, task_id, session_id):
        from plumb.workflow.conductor.dialogue_fence import supersede_repairs

        reason = '新消息先交 Lead 处理，本次较早的研究计划未应用。'
        supersede_repairs(store, store.load_session(session_id).record, reason)
        self._lead_retry_budget_save(task_id, 0, store=store)
        self._settle_lead_session(store, session_id, statuses.SESSION_FINISHED)
        store.append_event(self._ids.mint('evt'), {
            'task_id': task_id, 'session_id': session_id, 'kind': 'plan_deferred_for_dialogue',
            'reason': reason, 'simulation': True})
        return PlanRoundResult(session_id, reason=reason, waiting=True)

    def _accept_plan(self, store, task_id, session_id, plan, result, report, research_inputs,
                     research_stage, note_count, environment_generation, input_ids, review_only, observed_results):
        task = store.load_task(task_id).record
        plan = constrain_stop(store, task_id, plan)
        original_plan = plan
        verdicts = self._proposal_verdicts(store, task, plan, report, research_inputs)
        from plumb.kernel.environment_responsibility import responsibility_problem, apply_responsibilities

        if store.load_session(session_id).record.delivery_contract_version >= 5:
            from plumb.workflow.conductor.plan_admission import isolate_actions

            plan, verdicts, problem = isolate_actions(store, task_id, plan, verdicts, observed_results)
            if problem:
                return self._reject_correctable_plan(store, task_id, session_id, problem, result,
                    observed_results, note_count, input_ids, review_only)
        else:
            problem = (responsibility_problem(store, task_id, plan, verdicts, observed_results)
                       or gap_assignment_problem(store, task_id, plan, verdicts, observed_results))
            if problem:
                return self._reject_correctable_plan(store, task_id, session_id, problem, result,
                    observed_results, note_count, input_ids, review_only,
                    diagnostics=getattr(problem, 'diagnostics', ()))
        product_index = publish_lead_material_index(
            store, self._ids, task_id, session_id, task.product_id, plan.materials_index)
        apply_resolutions(store, self._ids, task_id, session_id, plan)
        apply_repair_resolutions(store, self._ids, task_id, session_id, plan,
                                 evidence=getattr(self._kernel, '_evidence', None))
        materialized_by_index = {}
        materialized, reused = self._apply_verdicts(store, task_id, verdicts, research_inputs,
            research_stage, materialized_by_index=materialized_by_index)
        apply_gap_assignments(store, self._ids, task_id, session_id, plan, verdicts, materialized,
                              materialized_by_index=materialized_by_index)
        apply_responsibilities(store, self._ids, task_id, session_id, plan, verdicts, materialized,
                               materialized_by_index=materialized_by_index)
        settled_verdicts = verdicts
        if (materialized or reused) and not plan.action_errors:
            rejected_verdicts = [v for v in verdicts if v.disposition == gate.REJECTED]
            if rejected_verdicts and all(self._is_benign_redundant_verdict(v) for v in rejected_verdicts):
                settled_verdicts = [v for v in verdicts if v.disposition != gate.REJECTED]
        self._settle_plan_status(store, task_id, session_id, plan, settled_verdicts, review_only)
        return self._finish_plan(store, task_id, session_id, plan, original_plan, settled_verdicts,
            note_count, environment_generation, input_ids, review_only, observed_results,
            materialized, reused, materialized_by_index, product_index)

    def _settle_plan_status(self, store, task_id, session_id, plan, verdicts, review_only):
        if not plan.action_errors and not any(verdict.disposition == gate.REJECTED for verdict in verdicts):
            record_success(store, store.load_session(session_id).record, self._kernel._clock.now())
            if not review_only:
                clear_problem(store, self._ids, task_id, self._kernel._clock.now(),
                              reason='A valid plan was committed.')
        elif not review_only:
            from plumb.workflow.conductor.planning_status import blocked_problem as current_blocked_problem

            prior_prob = current_blocked_problem(store, task_id)
            if prior_prob and prior_prob.get('failure_kind') in (
                'execution_failed', 'tool_protocol_failed', 'empty_model_output',
                'malformed_model_output',
            ):
                clear_problem(store, self._ids, task_id, self._kernel._clock.now(),
                              reason='Lead execution recovered and emitted a structured plan.')
        self._lead_retry_budget_save(task_id, 0, store=store)
        self._settle_lead_session(store, session_id, statuses.SESSION_FINISHED)

    def _finish_plan(self, store, task_id, session_id, plan, original_plan, verdicts, note_count,
                     environment_generation, input_ids, review_only, observed_results,
                     materialized, reused, materialized_by_index, product_index):
        from plumb.workflow.conductor.plan_admission import rejection_errors

        record_plan_event(store, self._ids, task_id, session_id, plan, verdicts, note_count,
            environment_generation, input_ids, review_only, observed_results, materialized, reused,
            materialized_by_index=materialized_by_index)
        resolve_plan_waits(store, self._ids, task_id, session_id, reused, review_only=review_only)
        if not review_only and plan.input_assessments:
            self._maybe_publish_shared_product_notes(store, task_id, session_id, plan.input_assessments)

        errors_for_correction = (
            ()
            if not any(v.disposition == gate.REJECTED for v in verdicts) and not plan.action_errors
            else rejection_errors(plan, verdicts, original_plan=original_plan)
        )
        rejection = record_correction(store, task_id, session_id, verdicts,
                                      observed_results or {}, note_count,
            input_ids=input_ids, review_only=review_only,
            errors=errors_for_correction)
        return PlanRoundResult(
            lead_session_id=session_id, verdicts=tuple(verdicts), materialized=tuple(materialized),
            reused=tuple(reused), narrative=plan.progress_narrative,
            stop_recommendation=plan.stop_recommendation,
            reason=rejection,
            action_errors=plan.action_errors,
            input_assessments=plan.input_assessments, review_only=review_only,
            input_resolutions=plan.input_resolutions,
            repair_resolutions=plan.repair_resolutions,
            gap_assignments=plan.gap_assignments,
            product_material_index_path=product_index['index_path'] if product_index else '',
            product_material_index_entry_count=(product_index['entry_count']
                                                if product_index else 0),
        )

    @staticmethod
    def _read_plan(store, task_id, output, input_ids, review_only, *, immutable_inputs=False, results=None,
                   research_stage='product:1:open_research', evidence=None, session=None):
        try:
            if session and session.delivery_contract_version >= 5:
                from plumb.contracts.planning_actions import parse_actions
                from plumb.workflow.conductor.planning_protocol import choices_for

                choices = choices_for(store, session) or {'gaps': {}, 'instances': {}}
                plan = parse_actions(output, choices)
            else:
                plan = Plan.from_dict(output)
        except (KeyError, TypeError, ValueError) as error:
            return None, error
        problem = lead_material_index_plan_problem(
            store, task_id, plan, research_stage=research_stage)
        problem = problem or resolution_problem(store, task_id, plan, input_ids, review_only=review_only,
                                     immutable_inputs=immutable_inputs, observed_results=results)
        problem = problem or repair_resolution_problem(store, task_id, plan, results or {},
            review_only=review_only, immutable_inputs=immutable_inputs, evidence=evidence)
        return plan, problem

    def _reject_correctable_plan(self, store, task_id, session_id, reason, result, results,
                                 note_count, input_ids, review_only, diagnostics=()):
        # Incorrect identities require a new judgment; syntax-only repair must preserve values.
        reason = record_plan_problem(store, task_id, session_id, reason, results or {}, note_count,
            input_ids=input_ids, review_only=review_only, diagnostics=diagnostics)
        return self._reject_plan(store, task_id, session_id, reason, result)

    def _reject_planning_content(self, store, task_id, session_id, reason, result,
                                 note_count, input_ids, review_only):
        if input_ids or review_only:
            reason = reject_input_assessment(store, self._kernel._evidence,
                store.load_session(session_id).record, result, reason,
                note_count=note_count, input_ids=input_ids, review_only=review_only)
        return self._reject_plan(store, task_id, session_id, reason, result)

    @staticmethod
    def _proposal_verdicts(store, task, plan, report, research_inputs):
        task_id = task.task_id
        from plumb.kernel.work_replacement import inherit_replacement

        if not research_inputs:
            plan = replace(plan, next_work_orders=tuple(inherit_reuse(store, task_id,
                                                       inherit_replacement(store, task_id, proposal))
                                                       for proposal in plan.next_work_orders))
        ledger = BudgetLedger.from_dict(store.load_budget(task_id)[0], task.budget)
        from plumb.contracts.research_experts import task_dispatchable_roster

        roster = frozenset(task_dispatchable_roster(
            report,
            goal=task.goal,
            goal_criteria=task.goal_criteria,
            goal_reviewer=goal_mode.REVIEWER,
        ))
        from plumb.contracts.host_tools import allowed_operations

        operations = allowed_operations(store, task_id)
        verdicts = gate.gate_plan(plan, roster=roster, ledger=ledger, allowed_operations=operations,
                                  allowed_read_roots=() if research_inputs else task.read_roots)
        for error in plan.action_errors:
            for index in error['proposal_indexes']:
                if index < len(verdicts):
                    verdicts[index] = replace(verdicts[index], disposition=gate.REJECTED, reason=error['reason'])
        gap_id_to_consumers: dict[str, set[str]] = {}
        if hasattr(store, '_repo'):
            from plumb.kernel.runtime_prerequisites import pending_gap_requests

            for wid, gap_req in pending_gap_requests(store, task_id).items():
                if not isinstance(gap_req, dict):
                    continue
                for gap_item in (gap_req.get('gaps') or ()):
                    if isinstance(gap_item, dict) and gap_item.get('gap_id'):
                        gap_id_to_consumers.setdefault(str(gap_item['gap_id']), set()).add(wid)
        resolving_ids: set[str] = {
            row['work_order_id']
            for row in (*(getattr(plan, 'input_resolutions', None) or ()),
                        *(getattr(plan, 'repair_resolutions', None) or ()))
            if isinstance(row, dict) and row.get('work_order_id')
        }
        for row in (getattr(plan, 'runtime_gap_resolutions', None) or ()):
            if not isinstance(row, dict):
                continue
            for key in ('work_order_id', 'consumer_work_order_id'):
                if row.get(key):
                    resolving_ids.add(row[key])
            if row.get('gap_id') and str(row['gap_id']) in gap_id_to_consumers:
                resolving_ids.update(gap_id_to_consumers[str(row['gap_id'])])
        for row in (getattr(plan, 'gap_assignments', None) or ()):
            if not isinstance(row, dict):
                continue
            idx = row.get('work_order_index')
            if not (
                isinstance(idx, int)
                and not isinstance(idx, bool)
                and 0 <= idx < len(verdicts)
                and verdicts[idx].disposition == gate.ACCEPTED
                and not verdicts[idx].proposal.work_order_id
            ):
                continue
            for key in ('work_order_id', 'consumer_work_order_id'):
                if row.get(key):
                    resolving_ids.add(row[key])
            if row.get('gap_id') and str(row['gap_id']) in gap_id_to_consumers:
                resolving_ids.update(gap_id_to_consumers[str(row['gap_id'])])
        resolving_work_ids = frozenset(resolving_ids)
        verdicts = gate_reuse(
            store, task_id, verdicts,
            immutable_inputs=bool(research_inputs),
            resolving_work_ids=resolving_work_ids,
        )
        verdicts = gate.gate_dependencies(store, task_id, verdicts, immutable_inputs=bool(research_inputs))
        # Reject proposing a second deployment_engineer in the same plan that already wakes
        # a WAITING(external_input) deployment_engineer via input_resolutions for the same targets.
        resumed_deploy_targets: list[tuple[str, frozenset[str]]] = []
        for row in (getattr(plan, 'input_resolutions', None) or ()):
            wid = row.get('work_order_id') if isinstance(row, dict) else ''
            if not wid:
                continue
            stored_w = store.load_work_order(wid)
            if (stored_w is not None
                    and stored_w.record.expert_id == 'deployment_engineer'
                    and not stored_w.record.exit_review_for):
                resumed_deploy_targets.append((wid, frozenset(stored_w.record.targets)))
        if resumed_deploy_targets:
            updated_verdicts = []
            for verdict in verdicts:
                prop = verdict.proposal
                if (verdict.disposition == gate.ACCEPTED
                        and not prop.work_order_id
                        and prop.profile_id == 'deployment_engineer'):
                    prop_targets = frozenset(prop.targets)
                    dup_wo = next(
                        (
                            wid for wid, targets in resumed_deploy_targets
                            if (
                                (targets and prop_targets and targets == prop_targets)
                                or ((not targets or not prop_targets) and not prop.independent_reason.strip())
                            )
                        ),
                        None,
                    )
                    if dup_wo is not None:
                        updated_verdicts.append(
                            gate.ProposalVerdict(
                                prop,
                                gate.REJECTED,
                                f'Duplicate deployment_engineer in the same plan: input_resolutions already '
                                f'wakes {dup_wo} for the same target. Reuse {dup_wo} instead of spawning '
                                'a second deployment_engineer work order (or omit replacement_of).',
                                benign_redundant=True,
                            )
                        )
                        continue
                updated_verdicts.append(verdict)
            verdicts = updated_verdicts
        # Environment preparation's creation gate must not reject a reference to work it owns.
        verdicts = [verdict if verdict.proposal.work_order_id or verdict.proposal.replacement_of else
                    gate_environment(store, task_id, [verdict])[0] for verdict in verdicts]
        if not research_inputs:
            from plumb.kernel.runtime_prerequisites import gap_resolver_consumers

            resolver_consumers = gap_resolver_consumers(store, task_id, plan, verdicts)
            verdicts = goal_mode.distinct_proposals(store, task_id, verdicts,
                                                  resolver_consumers=resolver_consumers)
        return verdicts

    # ---- dispatch (reuse the kernel loop) ----------------------------------
    @staticmethod
    def _is_kernel_auto_work(work) -> bool:
        stage = str(getattr(work, 'research_stage', '') or '')
        return stage.endswith((':auto_verify', ':auto_extract'))

    def _auto_dispatch_streaming_work(self, task_id: str) -> None:
        from plumb.workflow.dag_engine import (
            maybe_auto_dispatch_dynamic_prober,
            maybe_auto_dispatch_extractor_after_deploy,
        )

        maybe_auto_dispatch_extractor_after_deploy(self._store, self._ids, task_id)
        provider_id = getattr(getattr(self._kernel, 'scheduling', None), 'provider_id', None)
        maybe_auto_dispatch_dynamic_prober(
            self._store, self._ids, task_id, now=self._kernel._clock.now(), provider_id=provider_id,
        )

    def _auto_fast_lane_blocked(self, store, task_id: str) -> bool:
        if enabled(store, task_id):
            return hard_wait_strict(store, task_id)
        if execution_block_reason(store, task_id):
            return True
        plan = latest_plan(store, task_id) or {}
        return (
            bool(pending_messages(store, task_id))
            or len(operator_notes(store, task_id)) > plan.get('operator_note_count', 0)
            or any(row['status'] == 'queued' for row in list_leader_inputs(store, task_id))
        )

    def _dispatch_auto_fast_lane(self, task_id: str, inputs=frozenset()) -> bool:
        """Dispatch kernel-materialized auto_verify / auto_extract work with zero Lead round-trip."""
        if self._auto_fast_lane_blocked(self._store, task_id):
            return False
        from plumb.workflow.dag_engine import should_yield_auto_verify_to_0day_closure

        if should_yield_auto_verify_to_0day_closure(
            self._store, task_id, now=self._kernel._clock.now(),
        ):
            return False
        pending_auto = [
            row.record for row in self._store.list_pending_work_orders(task_id)
            if self._is_kernel_auto_work(row.record) and dispatch_ready(self._store, row.record)
        ]
        ready_auto = any(
            not self._kernel.session_admission_reason(self._store, task_id, work=work)
            for work in pending_auto
        )
        running_auto = any(
            self._is_kernel_auto_work(row.record) and row.record.status == statuses.RUNNING
            for row in self._store.list_work_orders(task_id)
        )
        if not ready_auto and not (running_auto or (pending_auto and self._kernel.has_active(task_id))):
            return False

        outcome = self.dispatch_batch(
            task_id,
            admission_guard=lambda store, work: (
                not self._auto_fast_lane_blocked(store, task_id)
                and (
                    self._is_kernel_auto_work(work)
                    or (
                        not (self._planning_input_snapshot(store, task_id) - inputs)
                        and not correction_pending(store, task_id)
                    )
                )
            ),
        )
        self._auto_dispatch_streaming_work(task_id)
        if outcome.dispatched or outcome.completed:
            return True
        if self._kernel.has_active(task_id):
            self._kernel.wait_for_activity(task_id)
            return True
        return False

    def dispatch_batch(self, task_id: str, *, before_plan_inputs=None, admission_guard=None):
        """Dispatch one round of gated work via the kernel loop (docs/02 §4 expert half)."""
        with task_owner(self._store, task_id):
            self._auto_dispatch_streaming_work(task_id)
            if enabled(self._store, task_id):
                # Legacy round-local guards cannot override a newer final impact decision,
                # while kernel-minted streaming auto-verify / auto-extract work bypasses Lead wait.
                before_plan_inputs = None
                admission_guard = lambda store, work: (
                    (not hard_wait_strict(store, work.task_id) and self._is_kernel_auto_work(work))
                    or dispatch_guard(store, work, now=self._kernel._clock.now())
                )
            outcome = dispatch_material_batch(
                self, task_id, before_plan_inputs=before_plan_inputs, admission_guard=admission_guard,
            )
            if self._check_and_pause_on_quota_exhaustion(task_id):
                return outcome
            self._auto_dispatch_streaming_work(task_id)
            return outcome


    def _static_baseline_gap(self, task_id, *, store=None):
        return static_baseline_gap(store or self._store, task_id)

    # ---- convergence (docs/02 §4) ------------------------------------------
    def converged(self, task_id: str) -> bool:
        """True when the loop should stop (docs/02 §4). The predicate is shared with the operator
        report (``convergence_report``) so the loop and the read never disagree on "done"."""
        return is_converged(self._store, task_id)

    # ---- the full adaptive loop (auto-approve path) ------------------------
    def run_to_convergence(self, task_id: str, *, max_plan_rounds=None):
        with task_owner(self._store, task_id):
            return self._run_to_convergence_owned(task_id)

    def _run_to_convergence_owned(self, task_id):
        """Drive plan → dispatch → re-plan until convergence (docs/02 §4).

        This is the auto-approve path (``plan_approval`` auto for same-scope continuation, docs/02
        §7); manual first-batch approval is enforced one layer up, in the service. Each outer turn
        restarts the ephemeral Lead, then dispatches up to ``lead_every`` rounds before re-planning.
        """
        ensure_preparation(self._store, self._ids, task_id)
        # A completed independent review is an input to the Lead's next plan. It must
        # be settled before convergence/stop predicates read the stale author state.
        settle_exit_reviews(self._store, self._ids, task_id,
                            max_attempts=self._kernel._max_attempts,
                            evidence=self._kernel._evidence)
        if self._store.load_task(task_id).record.goal_criteria:
            accepted = goal_mode.run_to_acceptance(self, task_id)
            from plumb.workflow.dag_engine import publish_dag_final_outputs

            try:
                publish_dag_final_outputs(
                    store=self._store,
                    evidence=getattr(self._kernel, '_evidence', None),
                    ids=self._ids,
                    task_id=task_id,
                )
            except Exception:
                pass
            return accepted
        try:
            self._drive_convergence(task_id)
        except BaseException as error:
            self._kernel.interrupt_task(
                task_id,
                source='coordinator_interrupted',
                error_type=type(error).__name__,
                reason=str(error),
            )
            raise
        finally:
            self._kernel.drain_active(task_id)
        from plumb.workflow.dag_engine import publish_dag_final_outputs, settle_terminal_task_status

        publish_dag_final_outputs(
            store=self._store, evidence=self._kernel._evidence, ids=self._ids, task_id=task_id,
        )
        settle_terminal_task_status(self._store, self._ids, task_id)
        return self.converged(task_id)

    def _drive_convergence(self, task_id):
        from plumb.workflow.conductor.limited_report import drive as drive_limited_report

        plan_needed, inputs = True, frozenset()
        while not is_loop_halted(self._store, task_id):
            if self._check_and_pause_on_quota_exhaustion(task_id):
                break
            self._advance_reforms(task_id)
            if drive_limited_report(self, task_id):
                continue
            self._auto_dispatch_streaming_work(task_id)
            if not retry_requested(self._store, task_id) and self._dispatch_auto_fast_lane(task_id, inputs):
                continue
            if not retry_requested(self._store, task_id) and self._dispatch_permitted(task_id):
                continue
            if wait_for_current_problem(self, task_id, allow_admitted_work=True):
                continue
            self._supervise_active(task_id)
            current_inputs = self._planning_input_snapshot(self._store, task_id)
            changed_inputs = current_inputs - inputs
            retry = retry_requested(self._store, task_id)
            suppress_env_plan = (
                not plan_needed
                and not retry
                and self._is_routine_active_environment_delta(task_id, changed_inputs, inputs)
            )
            plan_needed = plan_needed or retry or (bool(changed_inputs) and not suppress_env_plan)
            baseline_gap = self._static_baseline_gap(task_id)
            if (plan_needed and not baseline_gap and not retry
                    and review_before_plan(self._store, task_id, changed_inputs)):
                outcome = self.dispatch_batch(task_id, before_plan_inputs=inputs)
                if not outcome.completed:
                    self._kernel.wait_for_activity(task_id)
                continue
            auto_coalesced = plan_needed and self._can_auto_requeue_without_lead(task_id, changed_inputs)
            if auto_coalesced:
                plan_needed = False
            coalesced_inputs = changed_inputs if auto_coalesced else frozenset()
            if plan_needed:
                plan = self.plan_round(task_id)
                if plan.waiting:
                    self._kernel.wait_for_activity(task_id)
                    continue
                if plan.interrupted:
                    break
                inputs = observed_inputs(self._store, task_id, plan.lead_session_id, current_inputs)
                idle = not self._has_pending(task_id) and not self._kernel.has_active(task_id)
                plan_needed = (correction_pending(self._store, task_id)
                               or (not plan.plan_rejected and has_unplanned_notes(self._store, task_id)))
                if plan_needed and idle and (not plan.plan_rejected or correction_pending(self._store, task_id)):
                    continue
                if not plan.materialized and not plan_needed and block_material_gap(self, task_id):
                    break
                if idle and self._block_idle(task_id, inputs, plan.reason, plan=plan):
                    break
                if idle:
                    if task_id in getattr(self, '_reroute_plan_needed', set()):
                        self._reroute_plan_needed.discard(task_id)
                        plan_needed = True
                    continue
            elif not suppress_env_plan and not auto_coalesced:
                inputs = current_inputs
            outcome = self.dispatch_batch(task_id, admission_guard=lambda store, work:
                (not self._auto_fast_lane_blocked(store, task_id) and self._is_kernel_auto_work(work))
                or (not input_wait_reason(store, task_id) and local_format_continuation_pending(store, work))
                or (not ((self._planning_input_snapshot(store, task_id) - inputs) - coalesced_inputs)
                    and not correction_pending(store, task_id)))
            post_changed = self._planning_input_snapshot(self._store, task_id) - inputs
            post_suppress = self._is_routine_active_environment_delta(task_id, post_changed, inputs)
            plan_needed = ((bool(post_changed) and not post_suppress)
                           or has_unplanned_notes(self._store, task_id)
                           or correction_pending(self._store, task_id))
            plan_needed, stopped = self._dispatch_progress(task_id, inputs, outcome, plan_needed)
            if stopped:
                break

    def _dispatch_progress(self, task_id, inputs, outcome, plan_needed):
        from plumb.workflow.conductor.dispatch_progress import wait_for_execution

        if not outcome.completed and wait_for_execution(self, task_id, outcome):
            return plan_needed, False
        if (not outcome.dispatched and not self._kernel.has_active(task_id)
                and self._static_baseline_gap(task_id)):
            return True, False
        if plan_needed or outcome.dispatched or outcome.completed:
            return plan_needed, False
        return plan_needed, self._block_idle(task_id, inputs)

    def _advance_reforms(self, task_id):
        if enabled(self._store, task_id):
            self._kernel.advance_research(task_id)

    def _dispatch_permitted(self, task_id):
        if not enabled(self._store, task_id):
            return False
        from plumb.workflow.dag_engine import should_yield_auto_verify_to_0day_closure

        now = self._kernel._clock.now()
        yield_auto = should_yield_auto_verify_to_0day_closure(self._store, task_id, now=now)
        ready = any(dispatch_ready(self._store, row.record)
            and not (yield_auto and self._is_kernel_auto_work(row.record))
            and not static_baseline_gap(self._store, task_id, candidate=row.record)
            and dispatch_guard(self._store, row.record, now=now)
            for row in self._store.list_pending_work_orders(task_id))
        if not ready:
            return False
        outcome = self.dispatch_batch(task_id)
        if outcome.dispatched or outcome.completed:
            return True
        if self._kernel.has_active(task_id):
            self._kernel.wait_for_activity(task_id)
            return True
        return False

    @staticmethod
    def _idle_input_snapshot(store, task_id):
        notes = {('note', index) for index in range(len(operator_notes(store, task_id)))}
        advice = {('lead', row['input_id']) for row in list_leader_inputs(store, task_id)
                  if row['status'] == 'queued'}
        messages = {('message', row['message_id']) for row in pending_messages(store, task_id)}
        results = result_inputs(work_results(store, task_id))
        return frozenset(notes | advice | messages | results)

    def _planning_input_snapshot(self, store, task_id):
        if enabled(store, task_id):
            return current_inputs(store, task_id, now=self._kernel._clock.now(),
                                  interval_s=self._supervision_interval_s)
        return self._idle_input_snapshot(store, task_id) | report_inputs(
            store, task_id, self._kernel._clock.now(), self._supervision_interval_s)

    def _supervise_active(self, task_id):
        """Ask a live expert for a stage report without interrupting its work."""
        supervise_active(self, task_id)

    def _block_idle(self, task_id, inputs, reason='', *, plan=None):
        # Returning an unfinished run must not leave an apparently active task.
        # Recheck ownership/state in the transaction so pause and new work still win.
        with self._store.transaction() as store:
            if is_loop_halted(store, task_id):
                return True
            if input_wait_reason(store, task_id):
                return False
            # Existing rejected inputs do not create endless planning retries; only new arrivals do.
            if self._planning_input_snapshot(store, task_id) - inputs:
                return False
            if correction_pending(store, task_id):
                return False
            from plumb.workflow.conductor.dispatch_progress import has_dispatch_path

            if (any(row.record.task_id == task_id for row in store.list_inflight_sessions())
                    or has_dispatch_path(self, store, task_id)):
                return False
            if self._advance_epoch_before_report(store, task_id):
                return False
            waits = goal_mode.active_wait_reasons(store, task_id)
            audit = goal_mode.build_convergence_audit(store, task_id, plan=plan)
            from plumb.kernel.external_input import pending_requests

            pending_ext = pending_requests(store, task_id)
            executable_branches = audit.get('independently_executable_branches') or []
            if (
                pending_ext
                and audit.get('all_external_waits_controller_config_optional')
                and executable_branches
            ):
                reroute_basis = {
                    'kind': 'optional_controller_config_reroute',
                    'pending_ext': sorted(pending_ext.keys()),
                    'branches': list(executable_branches[:6]),
                    'results': [list(row) for row in sorted(result_inputs(work_results(store, task_id)))],
                }
                prior = [
                    row for row in store.list_events(task_id, kinds=('goal_no_action',))
                    if row.get('basis') == reroute_basis
                ]
                if not prior:
                    store.append_event(self._ids.mint('evt'), {
                        'kind': 'goal_no_action',
                        'task_id': task_id,
                        'basis': reroute_basis,
                        'convergence_audit': audit,
                        'reason': (
                            'Waiting work only lacks optional local controller preparation_tools '
                            '(blocker_scope=controller_config); PortBus degraded fallback onto '
                            'EXTRACTED_TREE is active. Do NOT reuse the waiting work order as a no-op; '
                            'dispatch independently executable branches now: '
                            + ', '.join(executable_branches[:6])
                        ),
                        'simulation': True,
                    })
                    if not hasattr(self, '_reroute_plan_needed'):
                        self._reroute_plan_needed = set()
                    self._reroute_plan_needed.add(task_id)
                    return False

            waiting_runtime_gaps = sorted(
                row.record.work_order_id
                for row in store.list_work_orders(task_id)
                if row.record.status == statuses.WAITING
                and row.record.waiting_for == 'runtime_prerequisite_gap'
            )
            if (
                waiting_runtime_gaps
                and executable_branches
                and not audit.get('exhaustion_proven')
                and plan is not None
                and not getattr(plan, 'plan_rejected', False)
                and not getattr(plan, 'stop_recommendation', False)
            ):
                gap_reroute_basis = {
                    'kind': 'localized_runtime_gap_reroute',
                    'waiting_runtime_gaps': waiting_runtime_gaps,
                    'branches': list(executable_branches[:6]),
                    'results': [list(row) for row in sorted(result_inputs(work_results(store, task_id)))],
                }
                prior_gap_reroute = [
                    row for row in store.list_events(task_id, kinds=('goal_no_action',))
                    if row.get('basis') == gap_reroute_basis
                ]
                if not prior_gap_reroute:
                    store.append_event(self._ids.mint('evt'), {
                        'kind': 'goal_no_action',
                        'task_id': task_id,
                        'basis': gap_reroute_basis,
                        'convergence_audit': audit,
                        'reason': (
                            'Localized runtime_prerequisite_gap only blocks its affected sub-component '
                            f'({", ".join(waiting_runtime_gaps)}); do NOT stall the entire task waiting on it '
                            'while independently executable branches remain. Dispatch ready independent '
                            'branches now: ' + ', '.join(executable_branches[:6])
                        ),
                        'simulation': True,
                    })
                    if not hasattr(self, '_reroute_plan_needed'):
                        self._reroute_plan_needed = set()
                    self._reroute_plan_needed.add(task_id)
                    return False

            causes = [reason]
            if plan is not None and plan.reused and not plan.materialized:
                reused_states = []
                for wid in plan.reused:
                    loaded_wo = store.load_work_order(wid)
                    if loaded_wo is not None:
                        wo = loaded_wo.record
                        reused_states.append(
                            f'{wid}({wo.expert_id}:{wo.status}'
                            + (f'/{wo.waiting_for}' if wo.waiting_for else '') + ')'
                        )
                if reused_states:
                    causes.append(
                        '复用既有工单身份未解除等待，当前无可领取执行工单：' + ', '.join(reused_states)
                    )
            causes.extend(dict.fromkeys(waits))
            causes.append(unassociated_repair_reason(
                store, task_id, evidence=getattr(self._kernel, '_evidence', None),
            ))
            explanation = '；'.join(cause for cause in causes if cause) or '未满足的条件尚无可执行的后续工单。'
            lead_narrative = str(getattr(plan, 'narrative', '') or '').strip() if plan is not None else ''
            from plumb.kernel.limited_report import (
                PURPOSE_BLOCKED_SNAPSHOT,
                PURPOSE_CLOSURE_REPORT,
                ensure_request,
            )
            from plumb.workflow.conductor.convergence import (
                has_accepted_report_bundle,
                product_report_required,
            )
            from plumb.workflow.conductor.planning_status import blocked_problem

            task_rec = store.load_task(task_id).record
            clean_non_goal_closure = (
                not task_rec.goal_criteria
                and plan is not None
                and bool(getattr(plan, 'stop_recommendation', False))
                and not bool(getattr(plan, 'plan_rejected', False))
                and not waits
                and not blocked_problem(store, task_id)
                and not any(
                    row.record.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING, statuses.PAUSED)
                    for row in store.list_work_orders(task_id)
                )
                and product_report_required(store, task_id)
                and not has_accepted_report_bundle(store, task_id)
            )
            report_purpose = PURPOSE_CLOSURE_REPORT if clean_non_goal_closure else PURPOSE_BLOCKED_SNAPSHOT
            if ensure_request(
                store, self._ids, self._kernel._evidence, task_id, explanation,
                purpose=report_purpose,
            ):
                return False
            goal_mode.block(
                store, self._ids, task_id, '研究暂时无法推进：' + explanation,
                lead_narrative=lead_narrative, convergence_audit=audit,
            )
            return True

    def _advance_epoch_before_report(self, store, task_id):
        from plumb.contracts.environment import preparation_pending, has_unplanned_environment
        from plumb.workflow.conductor.impact import hard_wait
        from plumb.workflow.conductor.planning_status import blocked_problem
        from plumb.workflow.dag_engine import advance_dag_epoch, should_advance_epoch

        task = store.load_task(task_id).record
        plan = latest_plan(store, task_id) or {}
        if (task.goal_criteria or task.status != statuses.RUNNING or hard_wait(store, task_id)
                or blocked_problem(store, task_id)
                or not plan.get('stop_recommendation') or plan.get('rejected')
                or preparation_pending(store, task_id) or has_unplanned_environment(store, task_id)
                or goal_mode.active_wait_reasons(store, task_id)):
            return False
        if any(row.record.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING, statuses.PAUSED)
               for row in store.list_work_orders(task_id)):
            return False
        reason = should_advance_epoch(store, task_id)
        if not reason:
            return False
        # Exhaust another authorized research wave before creating a final report.
        advance_dag_epoch(store, self._ids, task_id, reason)
        if not hasattr(self, '_reroute_plan_needed'):
            self._reroute_plan_needed = set()
        self._reroute_plan_needed.add(task_id)
        return True

    # ---- lead session plumbing ---------------------------------------------
    def _open_lead_session(self, task_id: str, store, *, review_only=False) -> str:
        session_id = self._ids.mint('lead')
        # A Lead has no work order of its own; it is its own unit (docs/02 §6).
        store.create_session(
            Session(
                session_id=session_id,
                task_id=task_id,
                role=LEAD_ROLE,
                status=statuses.SESSION_RUNNING,
                provider_id=self._kernel.scheduling.provider_id,
                **lead_session_fields(store, task_id, session_id),
            )
        )
        self._kernel.lease_session(session_id, store=store)
        prepare_agent(store, self._ids, session_id, CONDUCTOR_EXPERT_ID)
        consume_retry(store, task_id, session_id, review_only=review_only)
        clear_lead_demand(store, task_id)
        return session_id

    def _lead_input_snapshot(self, task_id, session, review_only=False, *, store=None):
        store = store or self._store
        if session.repair_of_session_id:
            state = latest_lead_format(store, task_id)
            return ([], [], tuple(state.get('planning_input_ids', ())),
                    state.get('planning_note_count', 0), state.get('review_only', False))
        notes = operator_notes(store, task_id)
        advice = list_leader_inputs(store, task_id)
        identifiers = tuple(row['input_id'] for row in advice if row['status'] == 'queued')
        return notes, advice, identifiers, len(notes), review_only

    def _settle_lead_session(self, store, session_id: str, status: str) -> None:
        from plumb.kernel.agents import finish_agent

        fresh = store.load_session(session_id)
        if fresh.record.status == statuses.SESSION_RUNNING:
            store.save_session(Stored(fresh.record.with_status(status).released(), fresh.revision))
            finish_agent(store, session_id)
        clear_lead_demand(store, fresh.record.task_id)

    # ---- gate outcomes → persisted facts -----------------------------------
    def _apply_verdicts(self, store, task_id, verdicts, research_inputs=(),
                        research_stage='product:1:open_research', *, materialized_by_index=None):
        materialized, reused = [], []
        for index, verdict in enumerate(verdicts):
            if verdict.disposition != gate.ACCEPTED:
                self._record_rejection(store, task_id, verdict)
            elif verdict.proposal.work_order_id:
                reused.append(self._reuse(store, task_id, verdict.proposal))
            else:
                materialized.append(self._materialize(store, task_id, verdict.proposal,
                                                       research_inputs, research_stage))
                if materialized_by_index is not None:
                    materialized_by_index[index] = materialized[-1]
        return materialized, reused

    def _reuse(self, store, task_id, proposal):
        loaded = store.load_work_order(proposal.work_order_id)
        target_status = loaded.record.status if loaded is not None else ''
        target_waiting_for = loaded.record.waiting_for if loaded is not None else ''
        reason = 'Existing work reused; its contract and attempts are unchanged.'
        if target_status == statuses.WAITING:
            reason += (
                f' Status remains waiting ({target_waiting_for or "unclaimable"}); '
                'reuse records identity validity only and does not clear waits or accept deliveries.'
            )
        store.append_decision(self._ids.mint('dec'), {
            'by': 'kernel', 'task_id': task_id, 'disposition': gate.ACCEPTED,
            'action_kind': 'reuse_existing_work',
            'state_changed': False,
            'delivery_acceptance_effect': 'none',
            'target_work_status': target_status,
            'target_waiting_for': target_waiting_for,
            'work_order_id': proposal.work_order_id, 'profile_id': proposal.profile_id,
            'goal': proposal.goal, 'reason': reason})
        return proposal.work_order_id

    def _materialize(self, store, task_id, proposal, research_inputs=(),
                      research_stage='product:1:open_research') -> str:
        from plumb.kernel.work_replacement import replacement_work, rebind_consumers
        from plumb.workflow.prerequisites import bind_requirements

        work_order_id = self._ids.mint('wo')
        goal = proposal.goal
        stage = research_stage if research_inputs else self._proposal_stage(store, task_id, proposal)
        work = replacement_work(store, WorkOrder(
                work_order_id=work_order_id,
                task_id=task_id,
                goal=goal,
                acceptance=proposal.acceptance,
                expert_id=proposal.profile_id,
                status=statuses.PENDING,
                targets=proposal.targets, operation=proposal.operation,
                priority=proposal.priority,
                inputs=tuple(research_inputs),
                research_stage=stage,
                depends_on=proposal.depends_on,
                material_requirements=proposal.material_requirements, production_kind=proposal.production_kind,
                port_bindings=dict(proposal.port_bindings),
            ), proposal)
        work = bind_requirements(store, self._ids, work)
        store.create_work_order(work)
        rebind_consumers(store, self._ids, work, proposal)
        if not research_inputs:
            goal_mode.record_admitted(store, self._ids, task_id, work_order_id, proposal)
        from plumb.kernel.port_bus import list_packets

        upstream_packet_ids = (
            [pkt.packet_id for pkt in list_packets(store, task_id)]
            if hasattr(store, '_repo') else []
        )
        store.append_decision(
            self._ids.mint('dec'),
            {
                'by': 'kernel',
                'task_id': task_id,
                'disposition': gate.ACCEPTED,
                'work_order_id': work_order_id,
                'profile_id': proposal.profile_id,
                'goal': proposal.goal,
                'upstream_packet_ids': upstream_packet_ids,
                'reason': 'Proposal admitted; work order materialized.',
            },
        )
        return work_order_id

    @staticmethod
    def _proposal_stage(store, task_id, proposal):
        from plumb.contracts.environment import DYNAMIC_EXPERTS, ENVIRONMENT_EXPERTS

        state = environment_for(store, task_id)
        if state is None:
            return ''
        purpose = proposal.purpose
        if not purpose:
            if proposal.profile_id in ENVIRONMENT_EXPERTS:
                purpose = 'environment'
            elif not lead_managed(state):
                purpose = 'dynamic' if proposal.profile_id in DYNAMIC_EXPERTS else 'static'
        if purpose == 'environment':
            if lead_managed(state):
                phase = {'predeploy_planner': 'planning', 'env_doctor': 'compatibility',
                         'deployment_engineer': 'deployment'}.get(proposal.profile_id)
                return 'lab:environment' + (':' + phase if phase else '')
            return 'lab:environment:' + preparation_phase(proposal.profile_id, state)
        if lead_managed(state) and not purpose:
            return ''
        return 'lab:' + purpose

    def _record_rejection(self, store, task_id, verdict) -> None:
        store.append_decision(
            self._ids.mint('dec'),
            {
                'by': 'kernel',
                'task_id': task_id,
                'disposition': gate.REJECTED,
                'profile_id': verdict.proposal.profile_id,
                'goal': verdict.proposal.goal,
                'reason': verdict.reason,
            },
        )

    def _reject_plan(self, store, task_id, lead_session_id, reason, result, *, interrupted=False,
                     format_error=False, execution_failed=False, record_status=True,
                     empty_model_output=False, malformed_model_output=False,
                     review_only=False, input_review_turn=False) -> PlanRoundResult:
        # A whole-plan reject (no output / Lead smuggled findings): the Lead overstepped as a session,
        # so its session is blocked and the reason is on the decisions trail (docs/02 §6).
        loaded_session = store.load_session(lead_session_id)
        session = loaded_session.record if loaded_session is not None else None
        owner_session_id = (session.repair_of_session_id or lead_session_id) if session is not None else lead_session_id
        if interrupted or execution_failed or result.stop_reason or not format_error:
            # Release any running correction owned by this Lead logical round before blocking it.
            # Correctable rejections already transitioned state to pending/exhausted so this is a no-op there.
            release_running_correction(store, task_id, owner_session_id)
        if interrupted or result.stop_reason:
            from plumb.kernel.format_recovery import rearm_format_after_cleanup
            from plumb.persistence.session_runtime import SessionRuntime

            receipt = SessionRuntime(self._kernel._evidence, task_id, lead_session_id).cleanup_receipt()
            rearm_format_after_cleanup(store, session, cleanup_confirmed=receipt['cleanup_confirmed'],
                                       evidence=self._kernel._evidence)
        store.append_decision(
            self._ids.mint('dec'),
            {'by': 'kernel', 'task_id': task_id, 'session_id': lead_session_id,
             'disposition': gate.REJECTED, 'reason': reason,
             'output': result.output,
             **archived_raw_events(lead_session_id, result.raw_events),
             'stop_reason': result.stop_reason, 'format_error': format_error,
             'execution_failed': execution_failed,
             **({'empty_model_output': True} if empty_model_output else {}),
             **({'malformed_model_output': True} if malformed_model_output else {})},
        )
        self._settle_lead_session(store, lead_session_id, statuses.SESSION_BLOCKED)
        outcome = PlanRoundResult(lead_session_id=lead_session_id, plan_rejected=True,
                                  reason=reason, interrupted=interrupted, format_error=format_error,
                                  execution_failed=execution_failed, review_only=review_only,
                                  empty_model_output=empty_model_output,
                                  malformed_model_output=malformed_model_output,
                                  input_review_turn=input_review_turn)
        if record_status:
            remember_outcome(store, self._ids, task_id, outcome, self._kernel._clock.now(),
                             review_only=review_only)
        return outcome

    # ---- helpers -----------------------------------------------------------
    @staticmethod
    def _lead_overstep(raw) -> str | None:
        # Two Lead-overstep guards before the per-proposal gate runs (docs/02 §6).
        if not isinstance(raw, dict):
            return 'Conductor produced no structured plan.'
        if raw.get('findings'):
            return 'Lead plan carries findings; the conductor must not produce research claims.'
        return None

    def _meter(self, session_id, task_id, result) -> None:
        if self._metering is not None:
            self._metering.append(session_id, task_id, result.usage)

    def _is_routine_active_environment_delta(
        self, task_id: str, changed_inputs: frozenset, observed: frozenset = frozenset(),
    ) -> bool:
        """Suppress back-to-back Lead turns caused solely by routine command-level generation
        bumps from an actively running environment-preparation work order."""
        if not changed_inputs or any(not item or item[0] != 'environment' for item in changed_inputs):
            return False
        if not enabled(self._store, task_id):
            return False
        plan = latest_plan(self._store, task_id)
        if plan is None:
            return False
        if (execution_block_reason(self._store, task_id)
                or input_wait_reason(self._store, task_id)
                or retry_requested(self._store, task_id)
                or has_unplanned_notes(self._store, task_id)
                or pending_messages(self._store, task_id)
                or any(row['status'] == 'queued' for row in list_leader_inputs(self._store, task_id))
                or correction_pending(self._store, task_id)
                or has_unplanned_environment(self._store, task_id)):
            return False
        if not self._kernel.has_active(task_id) or not hasattr(self._store, 'list_inflight_sessions'):
            return False
        running_env_work_ids = {
            row.record.work_order_id
            for row in self._store.list_work_orders(task_id)
            if row.record.status == statuses.RUNNING
            and not row.record.exit_review_for
            and (
                is_environment_changing(row.record)
                or work_purpose(row.record) == 'environment'
                or row.record.expert_id in ENVIRONMENT_EXPERTS
            )
        }
        if not running_env_work_ids:
            return False
        live_env_work_ids = {
            row.record.work_order_id
            for row in self._store.list_inflight_sessions()
            if row.record.task_id == task_id
            and row.record.role != LEAD_ROLE
            and row.record.work_order_id in running_env_work_ids
        }
        if not live_env_work_ids:
            return False
        state = environment_for(self._store, task_id)
        current_gen = state.get('generation') if state else None
        if isinstance(current_gen, bool) or not isinstance(current_gen, int):
            return False
        observed_gens = [
            item[1] for item in observed
            if item and item[0] == 'environment' and len(item) > 1
            and isinstance(item[1], int) and not isinstance(item[1], bool)
        ]
        if observed_gens:
            observed_gen = max(observed_gens)
        elif (isinstance(plan.get('environment_generation'), int)
              and not isinstance(plan.get('environment_generation'), bool)):
            observed_gen = plan['environment_generation']
        else:
            observed_gen = 0
        if current_gen <= observed_gen:
            return False
        progress_events = list_task_events(self._store, task_id, kinds=('environment_progress',))
        delta_events = [
            row for row in progress_events
            if row.get('kind') == 'environment_progress'
            and isinstance(row.get('generation'), int)
            and not isinstance(row.get('generation'), bool)
            and row['generation'] > observed_gen
        ]
        if not delta_events or not any(row['generation'] == current_gen for row in delta_events):
            return False
        return all(row.get('work_order_id') in live_env_work_ids for row in delta_events)

    @staticmethod
    def _is_benign_redundant_verdict(verdict) -> bool:
        return bool(getattr(verdict, 'benign_redundant', False))

    def _maybe_publish_shared_product_notes(self, store, task_id: str, session_id: str, assessments) -> None:
        """Broadcast Lead-vetted ('accepted' / 'partial') operator supplements onto SHARED_PRODUCT_NOTES.

        Strictly marks ``source='operator_advisory'`` so downstream specialists receive the lead/hint
        immediately while L0 mechanical gates never treat operator advice as proof or self-certification.
        """
        import hashlib
        import json
        from plumb.contracts.io_registry import PortType
        from plumb.kernel.port_bus import PACKET_ACCEPTED, publish_packet
        from plumb.kernel.port_publication import current_dag_epoch, has_port_bus

        if not hasattr(store, '_repo') or not has_port_bus(store, task_id):
            return
        accepted_ids = {
            str(row.get('input_id') or '')
            for row in (assessments or ())
            if isinstance(row, dict) and row.get('disposition') in ('accepted', 'partial')
        }
        if not accepted_ids:
            return
        all_inputs = list_leader_inputs(store, task_id)
        vetted_notes: list[dict] = []
        for row in all_inputs:
            iid = str(row.get('input_id') or '')
            prior_asm = row.get('assessment') if isinstance(row.get('assessment'), dict) else {}
            disp = prior_asm.get('disposition') or row.get('disposition')
            if iid in accepted_ids or disp in ('accepted', 'partial'):
                matched_asm = next((a for a in assessments if a.get('input_id') == iid), None)
                eff_disp = (matched_asm or {}).get('disposition') or disp or 'accepted'
                vetted_notes.append({
                    'input_id': iid,
                    'disposition': eff_disp,
                    'text': str(row.get('text') or row.get('note') or ''),
                    'lead_guidance': str(
                        (matched_asm or {}).get('next_step')
                        or prior_asm.get('next_step')
                        or row.get('next_step')
                        or ''
                    ),
                })
        if not vetted_notes:
            return
        doc = {
            'schema': 'shared-product-notes/v1',
            'source': 'operator_advisory',
            'trust_policy': 'advisory_lead_only_never_self_certification',
            'notes': vetted_notes,
        }
        artifacts: list[dict] = []
        evidence = getattr(self._kernel, '_evidence', None)
        if evidence is not None:
            blob = json.dumps(doc, ensure_ascii=False, indent=2).encode('utf-8')
            ref = self._ids.mint('notes')
            evidence.put(task_id, ref, blob, kind='shared_product_notes')
            artifacts.append({
                'relative_path': 'shared_product_notes.json',
                'artifact_ref': ref,
                'sha256': hashlib.sha256(blob).hexdigest(),
            })
        publish_packet(
            store,
            task_id=task_id,
            port_type=PortType.SHARED_PRODUCT_NOTES,
            producer_expert_id='conductor',
            work_order_id=f'host:operator_notes:{session_id}',
            session_id=session_id,
            artifacts=artifacts,
            summary_meta={
                'source': 'operator_advisory',
                'note_count': len(vetted_notes),
                'input_ids': [n['input_id'] for n in vetted_notes],
            },
            slot_name='shared_notes',
            status=PACKET_ACCEPTED,
            epoch=current_dag_epoch(store, task_id),
        )

    def _can_auto_requeue_without_lead(self, task_id: str, changed_inputs: frozenset) -> bool:
        """Coalesce clean static ``vuln_*`` wave completions up to ``_lead_every`` while queued work remains."""
        from plumb.workflow.dag_engine import _has_prober_runtime_env

        tx = self._store
        if (retry_requested(tx, task_id)
                or has_unplanned_notes(tx, task_id)
                or input_wait_reason(tx, task_id)
                or pending_messages(tx, task_id)
                or any(row['status'] == 'queued' for row in list_leader_inputs(tx, task_id))
                or correction_pending(tx, task_id)
                or bool(routeable_gaps(tx, task_id))):
            return False
        if latest_plan(tx, task_id) is None or not self._has_pending(task_id):
            return False

        now = self._kernel._clock.now()
        lead_every = max(1, int(getattr(self, '_lead_every', DEFAULT_LEAD_EVERY) or DEFAULT_LEAD_EVERY))
        prober_env_ok = _has_prober_runtime_env(tx, task_id)

        def _pending_order_requeueable(work) -> bool:
            if not dispatch_ready(tx, work):
                return False
            if (runtime_environment_sensitive(work) or work.expert_id == 'dynamic_prober') and not prober_env_ok:
                return False
            return bool(dispatch_guard(tx, work, now=now))

        if not changed_inputs:
            results = work_results(tx, task_id)
            if not any(row.get('transient_cancelled') for row in results.values()):
                return False
            if not any(_pending_order_requeueable(row.record) for row in tx.list_pending_work_orders(task_id)):
                if hasattr(self, '_coalesced_wave_counts'):
                    self._coalesced_wave_counts.pop(task_id, None)
                return False
            if not hasattr(self, '_coalesced_wave_counts'):
                self._coalesced_wave_counts: dict[str, int] = {}
            count = self._coalesced_wave_counts.get(task_id, 0) + 1
            if count >= max(2, lead_every):
                self._coalesced_wave_counts[task_id] = 0
                return False
            self._coalesced_wave_counts[task_id] = count
            return True

        # Wave coalescing: if changed_inputs are strictly completed static vuln_* results,
        # positive candidates are already picked up by streaming :auto_verify, and ready
        # admitted PENDING static vuln_* work orders still wait for slots, coalesce up to _lead_every!
        if lead_every <= 1 or not all(item and item[0] == 'result' for item in changed_inputs):
            return False
        for item in changed_inputs:
            wo_id = item[1] if len(item) > 1 else ''
            stored_wo = tx.load_work_order(wo_id) if wo_id else None
            if stored_wo is None:
                return False
            w = stored_wo.record
            if not str(w.expert_id or '').startswith('vuln_') or w.status != statuses.COMPLETED:
                return False
        has_ready_pending_static = any(
            str(row.record.expert_id or '').startswith('vuln_')
            and _pending_order_requeueable(row.record)
            for row in tx.list_pending_work_orders(task_id)
        )
        if not has_ready_pending_static:
            if hasattr(self, '_coalesced_wave_counts'):
                self._coalesced_wave_counts.pop(task_id, None)
            return False
        if not hasattr(self, '_coalesced_wave_counts'):
            self._coalesced_wave_counts = {}
        count = self._coalesced_wave_counts.get(task_id, 0) + 1
        if count >= lead_every:
            self._coalesced_wave_counts[task_id] = 0
            return False
        self._coalesced_wave_counts[task_id] = count
        return True

    def _has_pending(self, task_id: str) -> bool:
        refresh_dependencies(self._store, task_id)
        return bool(self._store.list_pending_work_orders(task_id))
