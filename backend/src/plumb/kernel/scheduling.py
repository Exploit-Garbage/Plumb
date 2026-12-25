"""Wait for observed prerequisites without spending attempts on unavailable material."""

from dataclasses import replace

from plumb.contracts.environment import environment_for, work_purpose
from plumb.kernel.environment_dispatch import dispatch_block_reason
from plumb.contracts.deployment_policy import lead_managed
from plumb.kernel import statuses
from plumb.kernel.store import Stored, work_dispatch_key

# NON-STOPPING 0day Closure Priority tiers:
# Verified chains/PoCs/reports close and stream-export immediately without starving behind
# queued dynamic_prober batches, while remaining static & dynamic discovery keeps running.
TIER_0DAY_CLOSURE = 0
TIER_CHAIN_EXPLOIT = 1
TIER_DYNAMIC_VERIFY = 2
TIER_STATIC_DISCOVERY = 3

CLOSURE_PRIORITY_EXPERTS = frozenset({
    'review_attack_validator',
    'report_writer',
    'report_compliance',
    'poc_author',
})
CHAIN_EXPLOIT_EXPERTS = frozenset({
    'chain_analyst',
    'auth_rce_expert',
    'unauth_identity_harvester',
    'bypass_tester',
})
DYNAMIC_VERIFY_EXPERTS = frozenset({
    'dynamic_prober',
})


def dispatch_priority_tier(work) -> int:
    """Return dispatch priority tier (0 = highest 0day closure fast-track, 3 = static discovery)."""
    expert_id = str(getattr(work, 'expert_id', '') or '').strip()
    if expert_id in CLOSURE_PRIORITY_EXPERTS:
        return TIER_0DAY_CLOSURE
    if expert_id in CHAIN_EXPLOIT_EXPERTS:
        return TIER_CHAIN_EXPLOIT
    if expert_id in DYNAMIC_VERIFY_EXPERTS:
        return TIER_DYNAMIC_VERIFY
    return TIER_STATIC_DISCOVERY


def order_pending(store, task_id, pending):
    state = environment_for(store, task_id)
    if state is None or lead_managed(state):
        return sorted(pending, key=lambda row: (
            dispatch_priority_tier(row.record), *work_dispatch_key(row)))
    if not state['material_ready']:
        return sorted(pending, key=lambda row: (
            bool(dispatch_block_reason(store, row.record)),
            work_purpose(row.record) != 'environment',
            dispatch_priority_tier(row.record), *work_dispatch_key(row)))
    # Installation repairs must not starve already-readable static research. The last owned
    # session is durable, so restarting the planner or changing generation cannot reset turns.
    last = store.last_dispatched_work(task_id)
    prefer_environment = last is None or work_purpose(last) != 'environment'
    return sorted(pending, key=lambda row: (
        bool(dispatch_block_reason(store, row.record)),
        (work_purpose(row.record) == 'environment') != prefer_environment,
        dispatch_priority_tier(row.record), *work_dispatch_key(row)))


def refresh_dependencies(store, task_id):
    from plumb.kernel.external_input import pending_requests
    from plumb.kernel.runtime_prerequisites import pending_gap_requests
    from plumb.kernel.host_waits import pending_host_waits
    from plumb.kernel.prerequisites import terminal_block_reason
    from plumb.kernel.material_admission import capability_problem
    from plumb.kernel.format_recovery import (
    format_block_reason, format_repair_review_pending, local_format_continuation_pending,
    revalidated_format_repair,
)
    from plumb.kernel.work_dependencies import dependency_problem
    from plumb.kernel.wait_classification import classification_dispatch_allowed

    with store.transaction() as transaction:
        requests = pending_requests(transaction, task_id)
        gap_requests = pending_gap_requests(transaction, task_id)
        host_waits = pending_host_waits(transaction, task_id)
        for stored in transaction.list_work_orders(task_id):
            work = stored.record
            format_terminal_review = work.status == statuses.BLOCKED and (
                work.waiting_for == 'format_blocked' or format_repair_review_pending(transaction, work))
            if ((work.status not in (statuses.PENDING, statuses.WAITING) and not format_terminal_review)
                    or work.waiting_for == 'exit_gate_review'
                    or classification_dispatch_allowed(transaction, work)
                    or local_format_continuation_pending(transaction, work)):
                continue
            waiting = _input_wait(work, requests.get(work.work_order_id),
                                  gap_requests.get(work.work_order_id), host_waits.get(work.work_order_id))
            if waiting is not None:
                _save_changed(transaction, stored, waiting)
                continue
            if dependency := dependency_problem(transaction, task_id, work.work_order_id, work.depends_on):
                updated = replace(work, status=statuses.BLOCKED, waiting_for='dependency_blocked',
                                  wait_reason=dependency, wait_generation=None)
                transaction.save_work_order(Stored(updated, stored.revision))
                continue
            if protocol := format_block_reason(transaction, work):
                terminal = format_block_reason(transaction, work, terminal_only=True)
                updated = replace(work, status=statuses.BLOCKED if terminal else statuses.WAITING,
                    waiting_for='format_blocked' if terminal else 'format_repair', wait_reason=protocol)
                _save_changed(transaction, stored, updated)
                continue
            if format_terminal_review and (work.waiting_for == 'format_blocked'
                                            or revalidated_format_repair(transaction, work)):
                # A pre-model refund or exact completed-final revalidation may clear a prior block.
                updated = replace(work, status=statuses.PENDING, waiting_for='',
                                   wait_reason='', wait_generation=None)
                _save_changed(transaction, stored, updated)
                continue
            if terminal := (capability_problem(transaction, work) or terminal_block_reason(transaction, work)):
                updated = replace(work, status=statuses.BLOCKED, waiting_for='prerequisite_blocked',
                                  wait_reason=terminal, wait_generation=None)
                transaction.save_work_order(Stored(updated, stored.revision))
                continue
            reason = dispatch_block_reason(transaction, work)
            if reason:
                updated = waiting_work(transaction, work, reason)
            elif work.status == statuses.WAITING:
                updated = replace(work, status=statuses.PENDING, waiting_for='',
                                  wait_reason='', wait_generation=None)
            else:
                continue
            _save_changed(transaction, stored, updated)


def _input_wait(work, external, runtime_gap, host_wait=None):
    request = runtime_gap or external or host_wait
    if request is None:
        return None
    waiting_for = 'runtime_prerequisite_gap' if runtime_gap else 'external_input' if external else 'host_control'
    return replace(work, status=statuses.WAITING, waiting_for=waiting_for,
                   wait_reason=request['reason'], wait_generation=None)


def _save_changed(store, stored, updated):
    if updated != stored.record:
        store.save_work_order(Stored(updated, stored.revision))


def waiting_work(store, work, reason):
    state = environment_for(store, work.task_id)
    return replace(work, status=statuses.WAITING, waiting_for='dependency', wait_reason=reason,
                   wait_generation=state['generation'] if state else None)


def blocked_delivery_work(store, work, outcome, output):
    # Only a valid, incomplete delivery can declare a research blocker. Malformed output still
    # follows format rework; a model's prose cannot manufacture a host dependency or readiness.
    # For dynamic_prober work orders, KernelLoop pairs this BLOCKED transition with
    # VulnLedgerReducer.rollback_verifying so candidates return to STATIC_CANDIDATE for retry.
    if outcome.disposition != 'partial' or not isinstance(output, dict) or output.get('status') != 'blocked':
        return None
    reason = dispatch_block_reason(store, work)
    if reason:
        return waiting_work(store, work, reason)
    reason = '\n'.join(output.get('open_items', [])) or outcome.reason
    return replace(work, status=statuses.BLOCKED, wait_reason=reason)
