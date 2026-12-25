"""Preparation checkpoints defer research only with a verified consumer-specific request."""

from dataclasses import replace

from plumb.contracts.prerequisite import PHASE
from plumb.kernel import gates, statuses
from plumb.kernel.prerequisites import handoff_basis
from plumb.kernel.review_scope import assigned_evidence_review
from plumb.kernel.store import Stored


def judge_prerequisite_handoff(store, work, delivery, evidence):
    from plumb.kernel.assigned_inputs import is_code_restoration_handoff, is_inventory_handoff_extraction

    if (delivery.artifacts or delivery.artifact_refs) and (
        is_code_restoration_handoff(work) or is_inventory_handoff_extraction(work)
    ):
        return None
    reason, terminal = handoff_basis(store, work, delivery.as_dict())
    if not reason:
        return None
    if assigned_evidence_review(store, work) or work.research_stage == PHASE:
        return gates.GateOutcome(gates.BLOCKED, 'Assigned-evidence reviews and fixed helpers cannot hand off preparation.')
    if problem := gates._check_schema(delivery, work.work_order_id):
        return problem
    if problem := gates._check_evidence(delivery, evidence, work.task_id):
        return problem
    if delivery.findings or delivery.evidence_produced or delivery.artifacts or delivery.artifact_refs:
        return gates.GateOutcome(gates.BLOCKED, 'A preparation handoff cannot publish research or artifacts.')
    coverage = {row.criterion_id: row for row in delivery.goal_coverage}
    if len(coverage) != len(delivery.goal_coverage) or set(coverage) != set(work.acceptance):
        return gates.GateOutcome(gates.BLOCKED, 'Preparation handoff must cover each original criterion exactly.')
    if terminal:
        return gates.GateOutcome(gates.BLOCKED, reason, prerequisite_terminal=True)
    return gates.GateOutcome(gates.PARTIAL, reason, deferred=True)


def settle_terminal_prerequisite(store, fresh, outcome):
    updated = replace(fresh.record, status=statuses.BLOCKED, waiting_for='prerequisite_blocked',
                      wait_reason=outcome.reason, wait_generation=None)
    store.save_work_order(Stored(updated, fresh.revision))
