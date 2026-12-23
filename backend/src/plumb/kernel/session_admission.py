"""Classify the authoritative session gate without treating every denial as a timer."""

from dataclasses import dataclass

from plumb.kernel.admission import capacity_reason
from plumb.kernel.dialogue_admission import input_wait_reason
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.format_recovery import format_block_reason
from plumb.kernel.research_admission import research_wait_refusal
from plumb.kernel.runtime_failures import retry_wait_reason
from plumb.kernel.review_protocol_recovery import protocol_recovery_admission


@dataclass(frozen=True, slots=True)
class AdmissionProblem:
    reason: str
    automatic_wait: bool = False
    research_refusal: dict | None = None


def admission_problem(kernel, store, task_id, *, role='expert', work=None):
    if reason := execution_block_reason(store, task_id):
        return AdmissionProblem(reason)
    if reason := input_wait_reason(store, task_id):
        return AdmissionProblem(reason)
    if work and work.exit_review_for and (reason := protocol_recovery_admission(store, kernel._evidence, work)):
        return AdmissionProblem(reason)
    if work:
        from plumb.kernel.goal_review import admission_problem as goal_problem

        if reason := goal_problem(store, work):
            return AdmissionProblem(reason)
    now = kernel._clock.now()
    if work and (refusal := research_wait_refusal(store, work, now=now)):
        return AdmissionProblem(refusal['reason'], refusal['automatic_wait'], refusal)
    if work and (reason := format_block_reason(store, work)):
        return AdmissionProblem(reason)
    if reason := retry_wait_reason(store, task_id, work, now):
        return AdmissionProblem(reason, automatic_wait=True)
    reason = capacity_reason(store, task_id, kernel.scheduling, role=role, work=work, now=now)
    if not reason:
        return None
    if (reason.startswith('Yielding target_lane ')
            and not any(r.record.task_id == task_id for r in store.list_inflight_sessions())):
        return AdmissionProblem(reason, automatic_wait=False)
    return AdmissionProblem(reason, automatic_wait=True)
