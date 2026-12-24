"""Native goal research with host-owned suspension and a separate Delivery turn."""

from dataclasses import replace
import hashlib
import json
import math
import time

from plumb.executor.app_server import (
    ProtocolTimeout, TIMELY_COMPLETION_DRAIN_SECONDS, _Runtime, _Cancelled, _TimedOut,
)
from plumb.executor.codex import CodexError, _parse_events, _schema_directive
from plumb.executor.output_schema import resolve_wire_output_schema
from plumb.executor.base import ExecutorError
from plumb.executor.host_calls import (
    FINALIZATION_STAGING_TOOLS,
    MAX_FINALIZATION_STAGING_CALLS,
    answer_tool,
)
from plumb.executor.session_lease import (
    effective_max_tool_calls,
    maybe_extend_session_lease,
)

DEFAULT_FINALIZATION_GRACE_S = 180.0
from plumb.executor.app_server_protocol import Notification
from plumb.executor.native_goal_control import NativeGoalControl
from plumb.executor.native_goal_state import NativeGoalState
from plumb.executor.tool_profiles import compatible_tool_contracts, tool_contract


RESEARCH_INSTRUCTIONS = (
    '\nThe host manages this native goal. Work until you have an evidence-backed candidate '
    'Delivery or must report unresolved work. Native goal completion is not Plumb acceptance. '
    'Judge readiness against this work order\'s original criterion IDs, not completion of the '
    'entire Task. When the evidence supports a reviewable candidate Delivery, or a real blocker '
    'requires an evidence-backed unresolved handoff, finish this research turn with a candidate '
    'Delivery in the supplied schema so the host can '
    'perform the existing paused Delivery finalization. Preserve partial results and unresolved '
    'criteria; independent review and acceptance remain required. Continued tool activity alone '
    'is not a reason to keep researching after that handoff is ready. '
    'Do not repeatedly restate a plan without performing work. A completed turn without any '
    'tool activity will be paused by the host for a structured Delivery handoff. '
    'Do not create or replace the goal, change its budget, or resume a paused goal yourself.'
)

FINAL_INSTRUCTIONS = (
    'The host has stopped native continuation for this attempt. Produce the final Delivery '
    'using the current taskpack and evidence already obtained in this thread. This is an '
    'explicit submission turn, not permission to continue research. Do not call research tools, '
    'change the goal, or claim acceptance. If you already wrote output files under PLUMB_SESSION_OUT '
    'that have not yet been staged for this delivery, you may invoke plumb_artifact_submit or '
    'plumb_artifact_submit_batch (bounded allowance) to stage them before returning the final JSON. '
    'Preserve unresolved criteria and concrete open_items; '
    'do not fabricate missing evidence or describe host finalization as proof of a blocker. '
    'Use the original criterion IDs and return the complete supplied output contract.'
)

SLICE_BUDGET_FINAL_NOTE = (
    '\n\nHost slice-budget finalization: this work order reached its per-work-order execution-slice, '
    'tool-call, or lab-op guardrail. Stop probing immediately, stage any already-written deliverables '
    'in PLUMB_SESSION_OUT via plumb_artifact_submit_batch or plumb_artifact_submit (bounded staging '
    'allowance remains available), and submit your final structured Delivery JSON now using '
    'already-observed evidence. If the required control-plane deliverables are already written and '
    'staged (including reproduced positive findings or truthful condition_blocked/untested records '
    'for remaining micro-batch points), set status="complete" (or "partial" with concrete open_items '
    'for untested scope) — do NOT set status="blocked" merely because the slice ended before testing '
    'remaining points or because plumb_lab_run is disabled during finalization (host L0 validation '
    'verifies staged JSON automatically). Only use status="blocked" when the authorized target '
    'instance itself was unreachable/invalid or no required deliverable exists.'
)

STAGNATION_FINAL_NOTE = (
    '\n\nHost stagnation finalization: consecutive research turns produced only failures or '
    'repeated errors with zero new evidence progress. Stop retrying failing commands and submit '
    'your final structured Delivery JSON now using already-observed evidence; mark stalled or '
    'blocked checks truthfully as condition_blocked, inconclusive, or partial with concrete open_items.'
)


def replay_terminal_content(messages, state):
    """Reobserve turn starts and completed app-server items without executing late tool calls."""
    for message in messages:
        event = Notification(message)
        if (event.thread_id == state.thread_id
                and event.method in ('turn/started', 'item/completed', 'turn/completed')):
            state.notification(message)


class NativeGoalRuntime(_Runtime):
    def __init__(self, transport, request, model, policy=None, *, enable_native_subagents=True,
                 output_schema_mode=None):
        self.objective = dict(request.capability_request.features.parameters).get('native_goal_objective')
        if (request.role != 'expert' or request.tool_profile != 'structured'
                or request.output_schema is None
                or 'subagents' in request.capability_request.features.required):
            raise CodexError('Native goals require an explicit structured author expert.')
        if not isinstance(self.objective, str) or not self.objective.strip() or len(self.objective) > 4000:
            raise CodexError('Native goal objective must contain 1–4000 characters.')
        self.resume_binding = request.native_goal_resume
        self.previous_thread_id = request.thread_id
        if self.resume_binding:
            self._validate_binding(request)
        else:
            request = replace(request, thread_id=None, prior_tool_contract=None)
        # Automatic turns inherit the thread cwd, so bind it to this attempt before activation.
        request = replace(request, agent_dir=request.session_dir)
        super().__init__(transport, request, model, policy, enable_native_subagents=False,
                         output_schema_mode=output_schema_mode)
        self.state = NativeGoalState(request)
        self.goal_control = NativeGoalControl(self)
        self.quiescing, self.finalizing, self.cleaning = True, False, False
        self.cancel_observed = False
        self.checked_completions = 0
        self.finalization_reason = None
        self.goal_created_at = None
        self.started_at = time.monotonic()
        raw_soft = getattr(self.request, 'soft_timeout_s', None)
        self.soft_timeout_s = (
            float(raw_soft)
            if raw_soft is not None and not isinstance(raw_soft, bool) and math.isfinite(raw_soft) and raw_soft > 0
            else None
        )
        self.soft_deadline = self.started_at + self.soft_timeout_s if self.soft_timeout_s is not None else None
        raw_lab = getattr(self.request, 'max_lab_ops', None)
        self.max_lab_ops = (
            int(raw_lab)
            if isinstance(raw_lab, int) and not isinstance(raw_lab, bool) and raw_lab > 0
            else None
        )
        raw_stag = getattr(self.request, 'max_stagnation_turns', None)
        self.max_stagnation_turns = (
            int(raw_stag)
            if isinstance(raw_stag, int) and not isinstance(raw_stag, bool) and raw_stag > 0
            else None
        )
        self.lab_op_calls = 0
        self.stagnation_turns = 0
        self._consecutive_all_failed_turns = 0
        self._turn_tool_outcomes = {}
        self._seen_progress_digests = set()
        self._seen_error_signatures = set()
        self._closed_stopped = None
        self._usage_finalized_key = None
        self.finalization_staging_calls = 0
        self._finalization_grace_applied = False

    def _validate_binding(self, request):
        binding = self.resume_binding
        goal = binding.get('goal') or {}
        current = tool_contract(request)
        if (binding.get('action') != 'paused' or binding.get('cleanup_confirmed') is not True
                or binding.get('thread_id') != request.thread_id or goal.get('status') != 'paused'
                or goal.get('objective') != self.objective
                or not compatible_tool_contracts(binding.get('tool_contract'), current)
                or not compatible_tool_contracts(request.prior_tool_contract, current)):
            raise CodexError('Native goal resume requires the same confirmed paused goal and tool contract.')

    def _execute(self, prompt):
        self._thread()
        self.transport.publish({'phase': 'native-goal-thread', 'thread_id': self.state.thread_id,
                                'rollout_path': self.thread_info.get('path'),
                                'resumed': bool(self.resume_binding)})
        if self.resume_binding:
            self._restore_goal()
        else:
            self.goal_control.set('paused', objective=self.objective)
        self.goal_created_at = self.state.goal['createdAt']
        if getattr(self, 'probe_setup', None):
            self.probe_setup(self)
        self.quiescing = False
        self.started_at = time.monotonic()
        self._lease_started_at = self.started_at
        self.soft_deadline = self.started_at + self.soft_timeout_s if self.soft_timeout_s is not None else None
        self._submit_turn(prompt + RESEARCH_INSTRUCTIONS + '\nCandidate Delivery schema (only '
                          'submit when ready; interim research progress may be prose):\n'
                          + json.dumps(self.request.output_schema, ensure_ascii=False))
        reason = self._research_reason()
        if reason is None:
            self.goal_control.set('active')
            self._drain_tools()
            reason = self._await_research()
        self._finalize_delivery(reason)
        return self._await_delivery()

    def _restore_goal(self):
        self.goal_control.created = True
        goal = self.goal_control.get()
        previous = self.resume_binding['goal']
        if (not goal or goal['status'] != 'paused' or goal['objective'] != self.objective
                or goal.get('createdAt') != previous.get('createdAt') or self.state.active_turns()):
            raise CodexError('Native goal resume did not restore the confirmed paused state.')
        self.transport.publish({'phase': 'native-goal-restored', 'thread_id': self.state.thread_id,
                                'goal_status': goal['status'], 'created_at': goal.get('createdAt'),
                                'tokens_used': goal.get('tokensUsed'),
                                'time_used_seconds': goal.get('timeUsedSeconds')})

    def _submit_turn(self, prompt):
        params = {'threadId': self.state.thread_id,
                  'input': [{'type': 'text', 'text': prompt}, *self.request.input_items],
                  'cwd': self.request.session_dir, 'permissions': 'plumb',
                  'approvalPolicy': 'never', 'runtimeWorkspaceRoots': []}
        if self.finalizing:
            wire_schema = resolve_wire_output_schema(
                self.request.output_schema, mode=self.output_schema_mode,
            )
            if wire_schema is not None:
                params['outputSchema'] = wire_schema
        if self.model:
            params['model'] = self.model
        self.state.starting = True
        self.state.explicit_starting = True
        try:
            result = self._call('turn/start', params)
            identifier = result['turn']['id']
            self.state.ensure_turn(identifier)
        finally:
            self.state.explicit_starting = False
        if self.finalizing:
            self.state.final_turn_id = identifier
        self.transport.publish({'phase': 'turn', 'thread_id': self.state.thread_id, 'turn_id': identifier})
        self.transport.publish({'phase': 'input_submitted'})

    def _observe_tool_outcome(self, turn_id, tool_name, arguments, output, success):
        if not turn_id:
            return
        body = output if isinstance(output, dict) else {'raw': str(output)}
        status = str(body.get('status') or '').strip().lower()
        exit_code = body.get('exit_code')
        command_failed = (
            not success
            or status in ('failed', 'blocked', 'error', 'timeout', 'tool_budget_exhausted', 'lab_op_budget_exhausted')
            or (isinstance(exit_code, int) and exit_code != 0)
        )
        try:
            args_canon = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError):
            args_canon = str(arguments)
        if command_failed:
            err_detail = str(body.get('code') or body.get('error') or body.get('stderr') or status or exit_code)[:160]
            err_sig = (str(tool_name or ''), err_detail)
            repeated_error = err_sig in self._seen_error_signatures
            self._seen_error_signatures.add(err_sig)
            self._turn_tool_outcomes.setdefault(turn_id, []).append({
                'tool': str(tool_name or ''),
                'success': False,
                'new_progress': False,
                'repeated_error': repeated_error,
            })
            return

        progress_tokens = []
        for key in ('host_observation_id', 'evidence_id', 'artifact_ref', 'staged_path'):
            val = body.get(key)
            if isinstance(val, str) and val.strip():
                progress_tokens.append(f'{key}:{val.strip()}')
        if isinstance(body.get('evidence_ids'), list):
            for ev_id in body['evidence_ids']:
                if isinstance(ev_id, str) and ev_id.strip():
                    progress_tokens.append(f'ev:{ev_id.strip()}')
        if not progress_tokens:
            digest_src = f'{tool_name}|{args_canon}|{status}|{str(body.get("stdout") or body.get("content") or body)[:240]}'
            progress_tokens.append(hashlib.sha256(digest_src.encode('utf-8', 'replace')).hexdigest()[:16])
        is_replayed = bool(body.get('replayed') or body.get('reused_from'))
        new_progress = (not is_replayed) and any(tok not in self._seen_progress_digests for tok in progress_tokens)
        self._seen_progress_digests.update(progress_tokens)
        self._turn_tool_outcomes.setdefault(turn_id, []).append({
            'tool': str(tool_name or ''),
            'success': True,
            'new_progress': new_progress,
            'repeated_error': False,
        })

    def _turn_is_stagnant(self, turn_id) -> bool:
        outcomes = self._turn_tool_outcomes.get(turn_id) or []
        if not outcomes:
            return False
        if any(item['success'] and item['new_progress'] for item in outcomes):
            return False
        return all((not item['success']) or (not item['new_progress']) for item in outcomes)

    def _turn_has_novel_failure(self, turn_id) -> bool:
        outcomes = self._turn_tool_outcomes.get(turn_id) or []
        failed = [item for item in outcomes if not item['success']]
        return bool(failed) and any(not item.get('repeated_error') for item in failed)

    def _slice_budget_reason(self) -> str | None:
        now = time.monotonic()
        if self.soft_deadline is not None and now >= self.soft_deadline:
            if not maybe_extend_session_lease(self, trigger='soft_timeout', now=now):
                return 'host_slice_budget_finalization'
        if self.max_lab_ops is not None and int(getattr(self, 'lab_op_calls', 0)) >= self.max_lab_ops:
            return 'host_slice_budget_finalization'
        max_calls = effective_max_tool_calls(self, self.request)
        if isinstance(max_calls, int) and max_calls > 0 and int(getattr(self, 'tool_calls_count', 0)) >= max_calls:
            if not maybe_extend_session_lease(self, trigger='tool_budget', now=now):
                return 'host_slice_budget_finalization'
        return None

    def _research_reason(self):
        goal = self.state.goal
        self._check_goal_contract()
        while self.checked_completions < len(self.state.completed_turns):
            identifier = self.state.completed_turns[self.checked_completions]
            self.checked_completions += 1
            turn = self.state.turns[identifier]
            if turn.completed['status'] != 'completed':
                turn.result(self.transport.raw)
            if self.state.delivery_candidate(identifier):
                return 'candidate_delivery'
            if not self.state.tools[identifier]:
                return 'host_no_progress_finalization'
            if self._turn_is_stagnant(identifier):
                self._consecutive_all_failed_turns += 1
                # Distinguish iterative troubleshooting/boot polling (distinct error signatures
                # progressing from connection refused -> 503 -> 302) from true repeated-error
                # loops. First stagnant turn always counts (preserving max_stagnation_turns=2 on
                # a repeated error at turn 2); novel subsequent errors cap stagnation_turns at 1
                # while enforcing an exact 2x consecutive-all-failed ceiling.
                if (
                    self.max_stagnation_turns is not None
                    and self._consecutive_all_failed_turns >= self.max_stagnation_turns * 2
                ):
                    return 'host_stagnation_finalization'
                if self.stagnation_turns == 0 or not self._turn_has_novel_failure(identifier):
                    self.stagnation_turns += 1
                if self.max_stagnation_turns is not None and self.stagnation_turns >= self.max_stagnation_turns:
                    return 'host_stagnation_finalization'
            else:
                self.stagnation_turns = 0
                self._consecutive_all_failed_turns = 0
        if budget_reason := self._slice_budget_reason():
            return budget_reason
        if goal and goal['status'] not in ('active', 'paused') and not self.state.active_turns():
            return 'native_goal_' + goal['status']
        if self.state.goal_observed and goal is None and not self.state.active_turns():
            return 'native_goal_cleared'
        return None

    def _await_research(self):
        while True:
            if self._cancelled():
                raise _Cancelled()
            if reason := self._research_reason():
                return reason
            if self._timed_out():
                # If a synchronous tool returned past the original wall deadline on a slice-budgeted
                # session before soft finalization could fire, grant one bounded finalization
                # chance instead of discarding all work with zero artifacts. Do NOT mask an idle
                # hang on a stalled backend connection as a slice-budget finalization.
                if (self.soft_timeout_s is not None
                        and getattr(self, 'last_timeout_kind', None) == 'wall_timeout'
                        and not self.finalizing
                        and not self._finalization_grace_applied):
                    return 'host_slice_budget_finalization'
                raise _TimedOut()
            if self.state.goal and self.state.goal['status'] == 'paused' and not self.state.active_turns():
                return 'native_goal_paused'
            self._steer()
            self._drain_tools()
            self.phase = 'native-goal/stream'
            # Pure side-effect-free stop predicate: NEVER call self._research_reason() here
            # because it advances self.checked_completions and would swallow candidate_delivery.
            self._drain_poll_batch(stop_condition=lambda: (
                self.checked_completions < len(self.state.completed_turns)
                or self._slice_budget_reason() is not None
                or (self.state.goal is not None and self.state.goal.get('status') != 'active')
                or (self.state.goal_observed and self.state.goal is None)
            ))

    def _finalize_delivery(self, reason):
        self.finalization_reason = reason
        self.steering.abort('finalizing')
        # Extend the deadline and reset idle activity BEFORE pause_and_stop() RPCs so an
        # already-expired wall deadline does not immediately raise _TimedOut inside pause_and_stop().
        if not self._finalization_grace_applied and self.deadline is not None:
            self._finalization_grace_applied = True
            base_budget = getattr(self.request, 'timeout_s', None) or DEFAULT_FINALIZATION_GRACE_S
            grace = (DEFAULT_FINALIZATION_GRACE_S if float(base_budget) >= 300.0
                     else max(1.0, min(DEFAULT_FINALIZATION_GRACE_S, float(base_budget) * 0.5)))
            self.deadline = max(self.deadline, time.monotonic() + grace)
        self.last_turn_activity = time.monotonic()
        if (reason == 'host_slice_budget_finalization'
                and getattr(self.goal_control, 'created', False)
                and self.state.active_turns()):
            self._drain_active_turns_before_interrupt()
        self.goal_control.pause_and_stop()
        # pause_and_stop() sets quiescing=True while draining the active research turn; clear it
        # now that the paused Delivery turn is starting so bounded artifact staging is reachable.
        self.quiescing = False
        self.finalizing = True
        self.state.stage = 'delivery'
        self.transport.publish({'phase': 'native-goal-finalizing', 'thread_id': self.state.thread_id,
                                'reason': reason, 'accepted': False})
        instructions = FINAL_INSTRUCTIONS
        if reason == 'host_slice_budget_finalization':
            instructions += SLICE_BUDGET_FINAL_NOTE
        elif reason == 'host_stagnation_finalization':
            instructions += STAGNATION_FINAL_NOTE
        self._submit_turn(instructions + '\n\n' + _schema_directive(self.request.output_schema))
        self._drain_tools()

    def _drain_active_turns_before_interrupt(self, max_drain_s: float = 15.0) -> None:
        """Pause auto-continuation and grant an in-flight turn a bounded chance to finish naturally.

        Preserves honest token usage receipts when an active turn is merely finishing its post-tool
        response; falls back to ``turn/interrupt`` in ``pause_and_stop()`` if still active after
        ``max_drain_s`` without ever fabricating missing turn usage.
        """
        pause_goal = getattr(self.goal_control, 'pause_goal', None)
        if not callable(pause_goal):
            return
        pause_goal()
        now = time.monotonic()
        budget_s = max_drain_s
        if self.deadline is not None:
            budget_s = min(budget_s, max(0.0, (self.deadline - now) * 0.25))
        drain_until = now + budget_s
        while self.state.active_turns() and time.monotonic() < drain_until:
            if self._cancelled():
                raise _Cancelled()
            self._drain_tools()
            self._poll(defer_tools=True)

    def _await_delivery(self):
        timely_drain_deadline = None
        while True:
            if self._cancelled():
                raise _Cancelled()
            self._check_delivery_goal()
            final_turn = self.state.turns[self.state.final_turn_id]
            if final_turn.completed is not None:
                if self.deadline is not None:
                    completed_at, _expired = self._turn_deadline_state(turn_id=self.state.final_turn_id)
                    if completed_at is not None and completed_at > self.deadline:
                        self.last_timeout_kind = 'wall_timeout'
                        raise _TimedOut()
                self.goal_control.get()
                self._check_delivery_goal()
                return None
            if timely_drain_deadline is not None:
                if time.monotonic() >= timely_drain_deadline:
                    self.last_timeout_kind = 'wall_timeout'
                    raise _TimedOut()
            elif self._has_timely_turn_completion(turn_id=self.state.final_turn_id):
                timely_drain_deadline = time.monotonic() + TIMELY_COMPLETION_DRAIN_SECONDS
            elif self._timed_out():
                raise _TimedOut()
            self._drain_tools()
            self.phase = 'native-goal/delivery'
            self._drain_poll_batch(
                stop_condition=lambda: self.state.turns[self.state.final_turn_id].completed is not None,
            )

    def _check_goal_contract(self):
        goal = self.state.goal
        if goal and (goal.get('objective') != self.objective or goal.get('tokenBudget') is not None
                     or goal.get('createdAt') != self.goal_created_at):
            raise CodexError('Native goal replaced the authorized objective, reset its identity, '
                             'or introduced a task budget.')

    def _check_delivery_goal(self):
        self._check_goal_contract()
        if self.state.goal and self.state.goal['status'] == 'active':
            raise CodexError('Native goal reactivated during the paused Delivery turn.')

    def _drain_tools(self):
        pending, self.pending_tools = self.pending_tools, []
        for message in pending:
            self._server_request(message)

    def _server_request(self, message):
        if message['method'] == 'item/tool/call':
            params = message.get('params', {})
            tool_name = str((params if isinstance(params, dict) else {}).get('tool') or '')
            if self.quiescing:
                self.transport.write({'id': message['id'], 'result': {'success': False,
                    'contentItems': [{'type': 'inputText', 'text':
                        'Research tools are stopped while the host pauses or finalizes this Delivery.'}]}})
                return
            if self.finalizing:
                used = int(getattr(self, 'finalization_staging_calls', 0))
                if (tool_name in FINALIZATION_STAGING_TOOLS
                        and used < MAX_FINALIZATION_STAGING_CALLS):
                    if params.get('threadId') == self.state.thread_id and params.get('turnId') in self.state.turns:
                        self.state.tools[params['turnId']].add(params.get('callId', str(message['id'])))
                    answer_tool(self, message)
                    return
                self.transport.write({'id': message['id'], 'result': {'success': False,
                    'contentItems': [{'type': 'inputText', 'text':
                        'Research tools are stopped while the host pauses or finalizes this Delivery. '
                        'Only bounded plumb_artifact_submit/_batch staging of already-written outputs is permitted.'}]}})
                return
            if params.get('threadId') == self.state.thread_id and params.get('turnId') in self.state.turns:
                self.state.tools[params['turnId']].add(params.get('callId', str(message['id'])))
            answer_tool(self, message)
            return
        super()._server_request(message)

    def _cancelled(self):
        if self.cleaning:
            return False
        cancelled = super()._cancelled()
        self.cancel_observed = self.cancel_observed or cancelled
        return cancelled

    def _close(self, *, failure=None, stopped=None):
        self.cleaning = True
        self._closed_stopped = stopped
        prior_phase, prior_rpc = self.phase, self.rpc
        prior_failure, failure, paused = failure, None, False
        prior_timeout = (isinstance(prior_failure, ProtocolTimeout)
                         or getattr(prior_failure, 'diagnostics', {}).get('error_kind') == 'protocol_timeout')
        if prior_timeout:
            self.pending_tools.clear()
        try:
            if self.goal_control.created and not prior_timeout:
                pause_requested = bool(stopped == 'cancelled' and prior_failure is None
                                       and self.request.native_goal_pause_requested
                                       and self.request.native_goal_pause_requested())
                preserve = bool(pause_requested or prior_failure is not None or stopped == 'timeout')
                paused = self._stop_goal(preserve, allow_exited_paused=(prior_failure is not None))
        except (ExecutorError, OSError, KeyError, TypeError, ValueError) as error:
            failure = error
        finally:
            try:
                self.transport.close()
            except CodexError as error:
                if failure is not None:
                    error.cleanup_confirmed = False
                    error.diagnostics['goal_cleanup_error'] = str(failure)
                raise
        self.phase, self.rpc = prior_phase, prior_rpc
        if prior_failure is None and failure is None:
            self._finalize_usage(stopped)
        try:
            self._publish_goal_binding(paused, failure)
        except Exception as error:
            raise CodexError('Could not publish native goal cleanup receipt: ' + str(error),
                cleanup_confirmed=failure is None, diagnostics={'error_kind': 'runtime_receipt_error',
                    'publication_phase': 'native-goal',
                    **({'goal_cleanup_error': str(failure)} if failure else {})}) from error
        if failure is not None:
            raise CodexError('Native goal cleanup could not be confirmed: ' + str(failure),
                             cleanup_confirmed=False, diagnostics={'error_kind': 'native_goal_cleanup',
                             'thread_id': self.state.thread_id}) from failure

    def _stop_goal(self, preserve, *, allow_exited_paused=False):
        if not preserve:
            self.goal_control.cleanup()
            return False
        try:
            self.goal_control.pause_and_stop()
        except (ExecutorError, OSError):
            process = self.transport.process
            if (allow_exited_paused and process is not None and process.poll() is not None
                    and self.state.goal and self.state.goal.get('status') == 'paused'):
                return True
            raise
        return bool(self.state.goal and self.state.goal['status'] == 'paused')

    def _publish_goal_binding(self, paused, failure):
        if not self.goal_control.created:
            return
        self.transport.publish({'phase': 'native-goal', 'action': 'paused' if paused else 'cleared',
            'thread_id': self.state.thread_id, 'goal': self.state.goal,
            'tool_contract': tool_contract(self.request), 'usage_total': (
                self.state.total if self.state.total is not None else
                self.state.baseline if not self.state.turns else None),
            'usage_complete': self._baseline_complete(),
            'cleanup_confirmed': failure is None,
            'previous_thread_id': self.previous_thread_id})

    def _confirmed_completed_usage(self, stopped=None) -> bool:
        """True when every turn including the final Delivery turn completed with full usage counters."""
        if stopped is not None:
            return False
        if not self.state.final_turn_id or self.state.final_turn_id not in self.state.turns:
            return False
        return bool(
            self.state.turns
            and self.state.total is not None
            and self.state.counters_consistent
            and set(self.state.turns) <= self.state.usage_turns
            and all(
                turn.completed and turn.completed.get('status') == 'completed'
                for turn in self.state.turns.values()
            )
        )

    def _baseline_complete(self):
        if not self.state.turns:
            return self.state.baseline is not None and self.state.usage_complete
        confirmed = self._confirmed_completed_usage(stopped=self._closed_stopped)
        return bool(self.state.total is not None and self.state.counters_consistent
                    and (not self.transport.forced_shutdown or confirmed)
                    and set(self.state.turns) <= self.state.usage_turns
                    and all(turn.completed and turn.completed['status'] == 'completed'
                            for turn in self.state.turns.values()))

    def _finalize_usage(self, stopped):
        raw = self.transport.raw
        finalization_key = (stopped, len(raw), bool(self.transport.forced_shutdown))
        if self._usage_finalized_key == finalization_key:
            return
        self.state.usage_finalization_observed = True
        self.state.usage_forced_shutdown = bool(self.transport.forced_shutdown)
        # A baseline is not an observed usage receipt for the new attempt.
        if stopped and not raw.endswith('\n'):
            raw = raw.rpartition('\n')[0]
        messages = _parse_events(raw)
        observed = self.state.total, set(self.state.usage_turns)
        self.state.total = None
        self.state.usage_turns.clear()
        try:
            # A provider can emit the terminal turn/answer while the host is already
            # shutting the process down. Replay completed turns BEFORE replaying
            # thread/tokenUsage/updated so NativeGoalState._usage recognizes late-drained
            # turn IDs instead of dropping their token receipts as unknown turns.
            replay_terminal_content(messages, self.state)
            for message in messages:
                if message.get('method') == 'thread/tokenUsage/updated':
                    self.state.notification(message)
        except (CodexError, KeyError, TypeError, ValueError):
            # A malformed replay must not erase valid counters observed during cleanup.
            self.state.total, self.state.usage_turns = observed
            raise
        confirmed_usage = self._confirmed_completed_usage(stopped=stopped)
        if self.transport.forced_shutdown and not confirmed_usage:
            self.state.usage_complete = False
            self.state.usage_forced_shutdown_invalidated = True
        self._usage_finalized_key = finalization_key
