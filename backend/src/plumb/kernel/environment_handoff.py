"""A recorded preparation dependency can suspend a role without accepting its research."""

from plumb.kernel import gates
from plumb.kernel.orchestration_ports import get_orchestration_ports
from plumb.kernel.scheduling import waiting_work
from plumb.kernel.store import Stored


def judge_checkpoint_handoff(store, work, delivery, evidence):
    if work.exit_review_for or work.expert_id != 'predeploy_planner':
        return None
    if delivery.status not in ('partial', 'blocked'):
        return None
    problem = gates._check_schema(delivery, work.work_order_id)
    if problem:
        return problem
    problem = gates._check_evidence(delivery, evidence, work.task_id)
    if problem:
        return problem
    reason = get_orchestration_ports().checkpoint_wait(store, work, delivery.as_dict())
    if not reason:
        return None
    if delivery.findings or delivery.evidence_produced or delivery.artifacts or delivery.artifact_refs:
        return gates.GateOutcome(gates.BLOCKED, 'A preparation handoff cannot publish research or artifacts.')
    return gates.GateOutcome(gates.PARTIAL, reason, deferred=True)


def settle_checkpoint_handoff(store, ids, work, session_id, reason):
    fresh = store.load_work_order(work.work_order_id)
    store.save_work_order(Stored(waiting_work(store, fresh.record, reason), fresh.revision))
    store.append_event(ids.mint('evt'), {
        'kind': 'session_deferred', 'task_id': work.task_id, 'session_id': session_id,
        'work_order_id': work.work_order_id, 'attempt': work.attempts,
        'reason': reason, 'simulation': True})
