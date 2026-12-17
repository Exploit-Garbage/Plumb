"""Separate protocol correction from evidence-backed research acceptance."""

from dataclasses import replace

from plumb.kernel import gates, statuses
from plumb.kernel.delivery_identity import (
    DeliveryIdentityError, coverage_set_diagnostics, normalize_delivery_output,
)
from plumb.kernel.format_recovery import (
    validate_delivery_result, record_format_failure, finish_format, repair_content_problem,
    normalize_structural_inventories,
    normalize_wire_boundary_noise,
    normalize_exempted_exit_gate_refs,
)
from plumb.kernel.store import Stored
from plumb.kernel.artifacts import collect_artifacts
from plumb.kernel.delivery_correction import (
    acceptance_diagnostics, correction_outcome, normalize_staged_inline_descriptors,
)


def prepare_submission(evidence, work, session, result, *, store=None):
    # Harmless omitted inventories are deterministic defaults, not a reason to give a tool-free
    # repair model an opportunity to rewrite unrelated claims or artifact references.
    result = normalize_structural_inventories(result, session)
    result = normalize_staged_inline_descriptors(store, session, result)
    result = normalize_wire_boundary_noise(result, session)
    result = normalize_exempted_exit_gate_refs(result, work, session)
    diagnostics = validate_delivery_result(result, work, session)
    if (coverage := coverage_set_diagnostics(result.output, session,
                                             'goal_coverage must contain each frozen acceptance ID exactly once.')):
        # The complete set is diagnosed before any one-pointer author correction can consume a
        # format round and turn a cardinality error into repeated ID-rename retries.
        diagnostics = (*coverage, *diagnostics)
    if result.stop_reason:
        return result, diagnostics, None
    content_problem = repair_content_problem(evidence, session, result, store=store,
                                            allow_empty_artifacts=session.delivery_contract_version >= 2)
    if diagnostics or content_problem:
        return result, diagnostics, content_problem
    try:
        normalized = normalize_delivery_output(result.output, work, session)
    except DeliveryIdentityError as error:
        return result, (error.diagnostic,), None
    except ValueError as error:
        return result, acceptance_diagnostics(result.output, session, str(error)), None
    return replace(result, output=normalized), (), content_problem


def protocol_outcome(store, evidence, session, result, diagnostics, content_problem):
    if content_problem:
        finish_format(store, session, content_problem=content_problem)
        return _content_rejection(store, session, content_problem)
    if diagnostics:
        work = store.load_work_order(session.work_order_id).record
        if outcome := correction_outcome(store, evidence, work, session, result, diagnostics):
            return outcome
        state = record_format_failure(store, evidence, session, result, diagnostics)
        normalized_checks = _protocol_checks(diagnostics)
        if state['state'] == 'contract_rejected':
            # A wrong frozen ID or forbidden audit field needs the same owner's corrected reply,
            # not a format-only session or a verdict against the author's underlying research.
            return gates.GateOutcome(gates.BLOCKED, state['reason'], checks=normalized_checks,
                                     protocol_rejected=True)
        if state['state'] == 'content_rejected' and not store.load_work_order(session.work_order_id).record.exit_review_for:
            return gates.GateOutcome(gates.BLOCKED, state['reason'], checks=normalized_checks)
        return gates.GateOutcome(gates.BLOCKED, state['reason'],
                                 checks=normalized_checks, format_state=state['state'])
    finish_format(store, session, content_problem=content_problem)
    return None


def _protocol_checks(diagnostics):
    rows = []
    for diag in diagnostics:
        if isinstance(diag, dict):
            path = str(diag.get('path') or diag.get('code') or '$')
            reason = str(diag.get('message') or diag.get('reason') or diag.get('code') or 'delivery protocol error')
            rows.append({
                **diag,
                'gate_id': diag.get('gate_id') or 'delivery_protocol',
                'item_id': diag.get('item_id') or path,
                'verdict': diag.get('verdict') or 'unmet',
                'reason': reason,
                'check_kind': diag.get('check_kind') or 'schema',
                'semantic_review_required': bool(diag.get('semantic_review_required', False)),
            })
        else:
            rows.append({
                'gate_id': 'delivery_protocol', 'item_id': '$', 'verdict': 'unmet',
                'reason': str(diag), 'check_kind': 'schema', 'semantic_review_required': False,
            })
    return tuple(rows)


def _content_rejection(store, session, reason):
    from plumb.kernel.format_recovery import format_state

    state = format_state(store, session)
    if (store.load_work_order(session.work_order_id).record.exit_review_for
            or (state and state.get('mode') == 'author_correction')):
        return gates.GateOutcome(gates.BLOCKED, reason, format_state='content_rejected')
    return gates.GateOutcome(gates.BLOCKED, reason)


def settle_format_work(store, fresh, outcome):
    blocked = outcome.format_state in ('exhausted', 'content_rejected')
    updated = replace(fresh.record, status=statuses.BLOCKED if blocked else statuses.PENDING,
                      waiting_for='format_blocked' if blocked else 'format_repair',
                      wait_reason=outcome.reason, wait_generation=None)
    store.save_work_order(Stored(updated, fresh.revision))


def submission_outcome(store, evidence, work, session, result, diagnostics, content_problem,
                       artifacts, artifact_problem, judge, *, raw_output=None):
    outcome = protocol_outcome(store, evidence, session, result, diagnostics, content_problem)
    if outcome is None:
        outcome = correction_outcome(store, evidence, work, session, result,
                                     artifacts=artifacts, artifact_problem=artifact_problem,
                                     raw_output=raw_output)
    if outcome is not None:
        return outcome
    if artifact_problem:
        return gates.GateOutcome(gates.BLOCKED, artifact_problem)
    from plumb.kernel.wait_classification import classification_outcome

    return classification_outcome(store, evidence, work, session, result, judge(), raw_output=raw_output)


def collect_candidate(store, evidence, directory, work, session, result):
    """Files are append-only candidates until the settlement transaction accepts this identity."""
    output = result.output
    if not isinstance(output, dict) or result.output_error or result.stop_reason:
        return (), None
    # Preparation history can change before settlement. Archive ordinary candidates
    # here; only the settlement gate decides whether this is a real handoff.
    if output.get('material_dependencies'):
        return (), None
    if output.get('status') in ('blocked', 'partial') and not (
            output.get('artifacts') or output.get('artifact_refs')):
        return (), None
    if work.exit_review_for and any(output.get(name) for name in
                                    ('findings', 'evidence_produced', 'artifacts', 'artifact_refs')):
        return (), 'Exit review cannot create findings, evidence or artifacts.'
    try:
        artifacts = collect_artifacts(output, directory, evidence, task_id=session.task_id,
            session_id=session.session_id, work_order_id=work.work_order_id,
            attempt=work.attempts, store=store, session=session)
    except ValueError as error:
        return (), str(error)
    return artifacts, None


def judge_final_delivery(store, evidence, work, session_id, delivery, *, artifacts=(), static_checks=None):
    from plumb.kernel.ledger import BudgetLedger
    from plumb.kernel.host_waits import wait_outcome

    task = store.load_task(work.task_id).record
    ledger = BudgetLedger.from_dict(store.load_budget(work.task_id)[0], task.budget)
    outcome = gates.gate_delivery(delivery, work.acceptance, evidence, work.task_id, ledger,
        expected_work_order_id=work.work_order_id, work_order=work, artifacts=artifacts,
        static_checks=static_checks, store=store)
    return wait_outcome(store, evidence, work, session_id, delivery, outcome)
