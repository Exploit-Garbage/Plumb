"""Kernel gates: the authorization gate and the Delivery gate (docs/02 §5, docs/06 §7.4).

Two of these are product identity, not defensive bloat (docs/06 §7.4):

- **Authorization gate**: no task contract → no start. One clean line.
- **Delivery gate**: did the work meet the goal? That is the system's actual job (judging a
  delivery), domain logic, kept simple and direct. Fixed order: schema → evidence existence →
  goal_coverage (per acceptance criterion). The first step that fails decides the
  disposition; later steps don't run (a malformed delivery isn't worth an evidence check).
"""

from dataclasses import dataclass, field

from plumb.contracts.delivery import COVERAGE_VERDICTS, MET, NOT_APPLICABLE, UNMET, UNRESOLVED, Delivery
from plumb.kernel.ledger import BudgetLedger

# Delivery dispositions the kernel assigns (distinct from the expert's self-reported status).
ACCEPTED = 'accepted'
PARTIAL = 'partial'
BLOCKED = 'blocked'
REVIEW_REQUIRED = 'review_required'


class AuthorizationError(RuntimeError):
    """Raised when a task without an authorization contract tries to start (docs/06 §7.4)."""


def authorize_start(authorization) -> None:
    # The line that can't be sanded (docs/06 §7.4): no contract → reject. Nothing more.
    if authorization is None:
        raise AuthorizationError('Task has no authorization contract; refusing to start.')


@dataclass(frozen=True, slots=True)
class GateOutcome:
    """The kernel's verdict on one Delivery and why it landed there."""

    disposition: str
    reason: str
    checks: tuple[dict, ...] = field(default_factory=tuple)
    audit_complete: bool = False
    deferred: bool = False
    material_dependencies: tuple[dict, ...] = ()
    format_state: str = ''
    prerequisite_terminal: bool = False
    protocol_rejected: bool = False
    external_input_requests: tuple[dict, ...] = ()
    runtime_prerequisite_gaps: tuple[dict, ...] = ()
    host_control_waits: tuple[dict, ...] = ()
    advisory_runtime_gaps: tuple[dict, ...] = ()
    accepted_with_gaps: bool = False


def gate_delivery(
    delivery: Delivery,
    acceptance: tuple[str, ...],
    evidence_store,
    task_id: str,
    ledger: BudgetLedger,
    *,
    expected_work_order_id: str,
    work_order=None, artifacts=(), static_checks=None, store=None,
) -> GateOutcome:
    """Judge schema, original evidence and criteria; usage is recorded separately, not a veto."""
    schema = _check_schema(delivery, expected_work_order_id)
    if schema is not None:
        return schema
    if purpose := _purpose_outcome(delivery, work_order, evidence_store, store):
        return purpose

    # 2. Land inline observations only after binding the delivery to the dispatched work order.
    harvested = _harvest_evidence(delivery, evidence_store, task_id)
    if harvested is not None:
        return harvested
    evidence = _check_evidence(delivery, evidence_store, task_id)
    if evidence is not None:
        return evidence
    if work_order is not None and work_order.exit_review_for:
        return _audit_outcome(delivery, work_order, evidence_store, task_id)

    # 3. goal_coverage — each acceptance criterion judged met; unmet/unresolved → partial.
    coverage = _check_goal_coverage(delivery, acceptance)
    completion = _completion_problem(delivery.status, allow_candidate=True)
    status_norm = delivery.status.strip().lower()
    if work_order is not None and status_norm != 'blocked' and not (
        delivery.external_input_requests or delivery.host_control_waits
    ):
        from plumb.kernel.assigned_inputs import (
            dynamic_prober_partial_usable,
            has_interface_handoff_gaps,
            is_inventory_handoff_extraction,
            restoration_partial_usable,
            static_audit_partial_usable,
        )

        partial_usable_handoff = (
            is_inventory_handoff_extraction(work_order)
            and (
                delivery.open_items
                or has_interface_handoff_gaps(artifacts, evidence_store, task_id)
            )
        ) or (
            restoration_partial_usable(delivery, work_order, artifacts, evidence_store, task_id)
            and bool(delivery.open_items)
        )
        static_partial_usable = static_audit_partial_usable(
            delivery, work_order, artifacts, evidence_store, task_id, store=store,
        )
        dynamic_partial_usable = dynamic_prober_partial_usable(
            delivery, work_order, artifacts, evidence_store, task_id, store=store,
        )
        if partial_usable_handoff:
            completion = None
            if coverage is not None and _goal_coverage_allows_partial_usable(delivery, acceptance):
                coverage = None
        elif static_partial_usable or dynamic_partial_usable:
            completion = None
            if coverage is not None and _goal_coverage_allows_static_partial_usable(delivery, acceptance):
                coverage = None
    if work_order is not None:
        from plumb.kernel.assigned_inputs import restoration_completion_problem

        restoration = restoration_completion_problem(
            delivery, work_order, artifacts, evidence_store, task_id)
        if restoration:
            if restoration.startswith('restoration_partial_closure_contradiction'):
                coverage = GateOutcome(PARTIAL, restoration)
            else:
                coverage = coverage or GateOutcome(PARTIAL, restoration)
    problem = (
        completion if (completion is not None and completion.disposition == BLOCKED)
        else (coverage or completion)
    )
    if work_order is not None:
        return _author_outcome(delivery, work_order, artifacts, evidence_store, task_id,
                               problem, static_checks, store=store)
    return problem or GateOutcome(ACCEPTED, 'All acceptance criteria met with existing evidence.')


def _purpose_outcome(delivery, work, evidence, store):
    from plumb.kernel.goal_review import is_goal_review, assess
    from plumb.kernel.external_input import requests_allowed
    from plumb.kernel.limited_report import family_current, request_for_work

    if is_goal_review(work):
        return assess(delivery, work, evidence, store)
    if delivery.material_dependencies:
        waits = [name for name in ('runtime_prerequisite_gaps', 'external_input_requests', 'host_control_waits')
                 if getattr(delivery, name)]
        reason = ('material_dependencies cannot settle together with ' + ', '.join(waits)
                  + '; select the applicable wait channel without changing unmet assessments.' if waits else
                  'Material dependencies require host-validated handoff settlement.')
        return GateOutcome(BLOCKED, reason)
    if (delivery.external_input_requests or delivery.host_control_waits) and not requests_allowed(work):
        return GateOutcome(BLOCKED, 'Assigned-evidence reviews and fixed workflows cannot request external inputs.')
    if work is not None and work.exit_review_for and _audit_produces(delivery):
        return GateOutcome(BLOCKED, 'Exit audits must not produce findings, evidence or artifacts.')
    if store is not None and work is not None and request_for_work(store, work):
        if not family_current(store, work):
            return GateOutcome(BLOCKED, 'The frozen limited-report basis is no longer current.')
        if delivery.evidence_produced or delivery.findings:
            return GateOutcome(BLOCKED, 'Limited reporting cannot create research findings or observations.')
    return None


def _author_outcome(delivery, work, artifacts, evidence, task_id, problem, static_checks, *, store=None):
    from plumb.kernel.external_input import request_outcome
    from plumb.kernel.runtime_prerequisites import gap_request_outcome

    outcome = _expert_outcome(delivery, work, artifacts, evidence, task_id,
                              static_checks=static_checks, store=store)
    if outcome.format_state:
        return outcome
    if (delivery.external_input_requests or delivery.runtime_prerequisite_gaps
            or delivery.host_control_waits) and outcome.disposition == BLOCKED:
        return outcome  # Neither kind of wait can hide an invalid original exit contract.
    if problem:
        outcome = GateOutcome(problem.disposition, problem.reason, outcome.checks,
                              runtime_prerequisite_gaps=outcome.runtime_prerequisite_gaps)
        if str(problem.reason).startswith('restoration_partial_closure_contradiction'):
            return outcome
    outcome = gap_request_outcome(delivery, work, evidence, task_id, outcome)
    if outcome.runtime_prerequisite_gaps or outcome.disposition == BLOCKED:
        return outcome
    return request_outcome(delivery, work, evidence, task_id, outcome)


def _audit_outcome(delivery, work, evidence, task_id):
    from plumb.kernel.exit_gate import check_exit_audit

    # Repeating a valid rejection cannot repair the immutable submission under audit.
    try:
        checks = check_exit_audit(delivery, work, evidence, task_id)
    except ValueError as error:
        return GateOutcome(BLOCKED, str(error))
    status = delivery.status.strip().lower()
    if status == 'achieved':
        return GateOutcome(BLOCKED, 'Experts cannot self-declare achieved.')
    completion = _completion_problem(delivery.status)
    if completion and status not in {'partial', 'blocked', 'unresolved'}:
        return GateOutcome(BLOCKED, 'Exit audit status must describe a completed assessment or specific gaps.')
    failures = [f'{row.criterion_id}: {row.reason}' for row in delivery.goal_coverage
                if row.verdict != MET]
    failures.extend(f'{row["item_id"]}: {row["reason"]}' for row in checks
                if row['verdict'] not in (MET, NOT_APPLICABLE))
    if failures or completion:
        reason = '\n'.join(failures) or completion.reason
        return GateOutcome(PARTIAL, reason, checks, audit_complete=True)
    return GateOutcome(ACCEPTED, 'Independent audit found every original criterion met.',
                       checks, audit_complete=True)


def _expert_outcome(delivery, work, artifacts, evidence, task_id, *, static_checks=None, store=None):
    from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, REVIEW_MACHINE_ONLY
    from plumb.kernel.assigned_inputs import (
        dynamic_prober_partial_usable,
        has_interface_handoff_gaps,
        is_archive_handoff_extraction,
        is_inventory_handoff_extraction,
        restoration_partial_usable,
        static_audit_partial_usable,
    )
    from plumb.kernel.exit_gate import ExitGateFormatError, check_exit_gate
    from plumb.kernel.port_gate import validate_expert_outputs
    from plumb.kernel.port_publication import has_port_bus, has_positive_findings

    try:
        checks = check_exit_gate(delivery, work, artifacts, evidence, task_id,
                                 static_checks=static_checks)
    except ExitGateFormatError as error:
        return GateOutcome(BLOCKED, str(error), checks=error.diagnostics, format_state='pending')
    except ValueError as error:
        return GateOutcome(BLOCKED, str(error))
    if (has_port_bus(store, task_id) and work.expert_id in EXPERT_IO_REGISTRY
            and artifacts and not work.exit_review_for
            and work.acceptance_scope != 'delivery_repair'):
        port_errors = validate_expert_outputs(
            work.expert_id, artifacts, evidence, task_id, store=store, work=work,
        )
        if port_errors:
            return GateOutcome(PARTIAL, '\n'.join(port_errors), checks)
    has_inventory_gaps = is_inventory_handoff_extraction(work) and (
        bool(delivery.open_items) or has_interface_handoff_gaps(artifacts, evidence, task_id)
    )
    has_restoration_gaps = restoration_partial_usable(delivery, work, artifacts, evidence, task_id)
    allow_handoff_gap_promotion = (
        has_inventory_gaps
        or (has_restoration_gaps and bool(delivery.open_items))
    ) and not (delivery.external_input_requests or delivery.host_control_waits)
    if allow_handoff_gap_promotion:
        artifact_failures = [row for row in checks
                            if row['gate_id'] == 'artifacts' and row['verdict'] != MET]
        if not artifact_failures:
            checks = tuple(row if row['gate_id'] == 'artifacts' else {
                **row,
                'verdict': MET,
                'reason': row['reason'] or (
                    'Asset handoff completed; its remaining candidates are explicit structured gaps '
                    'for the downstream owner.'),
            } for row in checks)
    static_partial_eligible = static_audit_partial_usable(
        delivery, work, artifacts, evidence, task_id, store=store,
    )
    promoted_static_gaps = False
    if static_partial_eligible:
        mechanical_failures = [
            row for row in checks
            if row['gate_id'] in ('artifacts', 'static_audit') and row['verdict'] != MET
        ]
        expert_failures = [
            row for row in checks
            if row['gate_id'] not in ('artifacts', 'static_audit') and row['verdict'] != MET
        ]
        if not mechanical_failures and expert_failures:
            raw_index = {
                (row.get('gate_id'), row.get('item_id')): row
                for row in (delivery.exit_gate_coverage or ())
                if isinstance(row, dict)
            }
            artifact_names = {row.get('relative_path') for row in (artifacts or ()) if isinstance(row, dict)}
            if all(
                _is_honest_static_audit_gap_row(
                    raw_index.get((row['gate_id'], row['item_id'])),
                    artifact_names,
                    evidence,
                    task_id,
                )
                for row in expert_failures
            ):
                promoted_static_gaps = True
                checks = tuple(
                    row if row['verdict'] == MET else {
                        **row,
                        'verdict': MET,
                        'reason': f'[accepted_with_gaps] {row["reason"]}',
                    }
                    for row in checks
                )
    dynamic_partial_eligible = dynamic_prober_partial_usable(
        delivery, work, artifacts, evidence, task_id, store=store,
    )
    promoted_dynamic_gaps = False
    if dynamic_partial_eligible:
        mechanical_failures = [
            row for row in checks
            if row['gate_id'] in ('artifacts', 'dynamic-verifier', 'static_audit') and row['verdict'] != MET
        ]
        expert_failures = [
            row for row in checks
            if row['gate_id'] not in ('artifacts', 'dynamic-verifier', 'static_audit') and row['verdict'] != MET
        ]
        if (not mechanical_failures
                and expert_failures
                and all(
                    row['gate_id'] == 'gate-dynamic_prober'
                    and row['item_id'] in ('g1', 'gz')
                    for row in expert_failures
                )):
            raw_index = {
                (row.get('gate_id'), row.get('item_id')): row
                for row in (delivery.exit_gate_coverage or ())
                if isinstance(row, dict)
            }
            artifact_names = {row.get('relative_path') for row in (artifacts or ()) if isinstance(row, dict)}
            if all(
                _is_honest_static_audit_gap_row(
                    raw_index.get((row['gate_id'], row['item_id'])),
                    artifact_names,
                    evidence,
                    task_id,
                )
                for row in expert_failures
            ):
                promoted_dynamic_gaps = True
                checks = tuple(
                    row if row['verdict'] == MET else {
                        **row,
                        'verdict': MET,
                        'reason': f'[accepted_with_gaps] {row["reason"]}',
                    }
                    for row in checks
                )
    failures = [row for row in checks if row['verdict'] != MET]
    if failures:
        reason = '\n'.join(f'{row["item_id"]}: {row["reason"]}' for row in failures)
        return GateOutcome(PARTIAL, reason, checks)
    if store is not None and not work.exit_review_for:
        from plumb.kernel.limited_report import request_for_work

        if work.expert_id == 'report_writer' or request_for_work(store, work):
            return GateOutcome(REVIEW_REQUIRED,
                               'Mechanical checks passed; this exact report requires independent review.', checks)
    status_norm = str(delivery.status or '').strip().lower()
    has_static_audit_gaps = static_partial_eligible and (
        status_norm == 'partial'
        or promoted_static_gaps
        or any(item.verdict in (UNRESOLVED, UNMET) for item in delivery.goal_coverage)
    )
    has_dynamic_prober_gaps = dynamic_partial_eligible and (
        status_norm == 'partial'
        or promoted_dynamic_gaps
        or any(item.verdict in (UNRESOLVED, UNMET) for item in delivery.goal_coverage)
    )
    partial_usable = (
        has_inventory_gaps
        or has_restoration_gaps
        or has_static_audit_gaps
        or has_dynamic_prober_gaps
    )
    if not work.exit_review_for and work.acceptance_scope != 'delivery_repair':
        contract = EXPERT_IO_REGISTRY.get(work.expert_id)
        if contract is not None:
            if contract.review.tier == REVIEW_MACHINE_ONLY:
                reason = (
                    'accepted_with_gaps: All acceptance criteria and L0 machine checks passed with explicit open gaps.'
                    if partial_usable else 'All acceptance criteria and L0 machine checks passed.'
                )
                return GateOutcome(ACCEPTED, reason, checks, accepted_with_gaps=partial_usable)
            if (contract.review.trigger_when == 'has_positive_findings'
                    and not has_positive_findings(work.expert_id, delivery, artifacts, evidence, task_id)):
                return GateOutcome(
                    ACCEPTED,
                    'L0 machine checks passed with zero positive claims; fast-passing without LLM review.',
                    checks,
                )
            if has_port_bus(store, task_id):
                reason = (
                    'accepted_with_gaps: L0 port and static machine checks passed with positive candidates '
                    'and explicit open gaps; streaming candidates via DAG PortBus.'
                    if partial_usable else
                    'All acceptance criteria and L0 port checks passed; specialist review routes via DAG PortBus.'
                )
                return GateOutcome(
                    ACCEPTED,
                    reason,
                    checks,
                    accepted_with_gaps=partial_usable,
                )
    if checks and not work.exit_review_for and any(row['semantic_review_required'] for row in checks):
        if not is_archive_handoff_extraction(work):
            return GateOutcome(REVIEW_REQUIRED, 'Mechanical checks passed; independent exit review is pending.', checks)
    reason = (
        'accepted_with_gaps: All acceptance criteria and applicable expert checks passed with explicit open gaps.'
        if partial_usable else 'All acceptance criteria and applicable expert checks passed.'
    )
    return GateOutcome(ACCEPTED, reason, checks, accepted_with_gaps=partial_usable)


def _audit_produces(delivery):
    return delivery.findings or delivery.evidence_produced or delivery.artifacts or delivery.artifact_refs


def _completion_problem(status, *, allow_candidate=False):
    normalized = status.strip().lower()
    if normalized == 'achieved':
        return GateOutcome(BLOCKED, 'Experts cannot self-declare achieved.')
    complete = {'complete', 'completed', 'done', 'pass', 'passed', 'balanced', 'success', 'succeeded', 'ok'}
    if allow_candidate:
        complete.add('candidate')
    if normalized not in complete:
        return GateOutcome(PARTIAL, f'Expert reported {status!r}; completion requires complete/pass/balanced, not incomplete work.')
    return None


def _check_schema(delivery: Delivery, expected_work_order_id: str) -> GateOutcome | None:
    if not all(isinstance(value, str) and value for value in (
        delivery.work_order_id, delivery.status,
    )):
        return GateOutcome(BLOCKED, 'Delivery missing work_order_id or status.')
    if delivery.work_order_id != expected_work_order_id:
        return GateOutcome(BLOCKED, 'Delivery work_order_id does not match dispatched work order.')
    if not all(isinstance(value, str) for value in (*delivery.findings, *delivery.open_items)):
        return GateOutcome(BLOCKED, 'Delivery findings and open_items must contain strings.')
    seen = set()
    for item in delivery.goal_coverage:
        if not isinstance(item.criterion_id, str) or not item.criterion_id:
            return GateOutcome(BLOCKED, 'Delivery has an invalid criterion_id.')
        if item.verdict not in COVERAGE_VERDICTS or item.criterion_id in seen:
            return GateOutcome(BLOCKED, 'Delivery has an invalid verdict or duplicate criterion.')
        if not isinstance(item.reason, str):
            return GateOutcome(BLOCKED, 'Delivery criterion reason must be a string.')
        if not all(isinstance(ref, str) for ref in item.evidence_ref):
            return GateOutcome(BLOCKED, 'Delivery evidence references must be strings.')
        seen.add(item.criterion_id)
    for item in delivery.evidence_produced:
        if not all(isinstance(value, str) for value in (item.evidence_id, item.kind, item.content)):
            return GateOutcome(BLOCKED, 'Produced evidence id, kind and content must be strings.')
    return None


def _harvest_evidence(delivery: Delivery, evidence_store, task_id: str) -> GateOutcome | None:
    for item in delivery.evidence_produced:
        # Host tools already persist their authoritative observation receipt.  A final may
        # repeat that ID in a compact human summary; such a row must not compete with the
        # append-only original.  Removing only that duplicate row is safe because every
        # citation still resolves to the stored host bytes.
        if (item.evidence_id.startswith('host-observation-')
                and evidence_store.exists(task_id, item.evidence_id)):
            continue
        try:
            evidence_store.put(
                task_id, item.evidence_id, item.content.encode('utf-8'), kind=item.kind
            )
        except ValueError as exc:
            # A conflicting id still resolves to old bytes; ignoring the conflict would accept a
            # claim backed by different observations. Infrastructure errors must still propagate.
            reason = f'Cannot store evidence {item.evidence_id!r}: {exc}'
            if item.evidence_id.startswith('host-observation-') and evidence_store.exists(task_id, item.evidence_id):
                reason += (' This host observation is already stored. Remove it from evidence_produced '
                           'and cite its original ID directly in goal_coverage[].evidence_ref after reading '
                           'the receipt. Keep summaries in findings/reason; do not rename them as new evidence. '
                           'Repair the Delivery without repeating completed host observations or checkpoints.')
            return GateOutcome(BLOCKED, reason)
    return None


def _check_evidence(delivery: Delivery, evidence_store, task_id: str) -> GateOutcome | None:
    for item in delivery.goal_coverage:
        if item.verdict == MET and not item.evidence_ref:
            return GateOutcome(BLOCKED, f'Met criterion {item.criterion_id!r} has no evidence.')
        for evidence_id in item.evidence_ref:
            if not evidence_store.exists(task_id, evidence_id):
                return GateOutcome(
                    BLOCKED,
                    f'Cited evidence {evidence_id!r} for {item.criterion_id!r} does not exist.',
                )
    return None


def _check_goal_coverage(delivery: Delivery, acceptance: tuple[str, ...]) -> GateOutcome | None:
    verdicts = {item.criterion_id: item.verdict for item in delivery.goal_coverage}
    for criterion_id in acceptance:
        verdict = verdicts.get(criterion_id)
        if verdict != MET:
            # unresolved and unmet both fall short; the reason distinguishes them for the record.
            shortfall = verdict if verdict in (None, UNRESOLVED) else 'unmet'
            return GateOutcome(
                PARTIAL,
                f'Criterion {criterion_id!r} is {shortfall or "uncovered"}, not met.',
            )
    return None


def _goal_coverage_allows_partial_usable(delivery: Delivery, acceptance: tuple[str, ...]) -> bool:
    items = {item.criterion_id: item for item in delivery.goal_coverage}
    for criterion_id in acceptance:
        item = items.get(criterion_id)
        if item is None or item.verdict not in (MET, UNRESOLVED) or not item.evidence_ref:
            return False
    return True


def _goal_coverage_allows_static_partial_usable(delivery: Delivery, acceptance: tuple[str, ...]) -> bool:
    items = {item.criterion_id: item for item in delivery.goal_coverage}
    for criterion_id in acceptance:
        item = items.get(criterion_id)
        if (item is None
                or item.verdict not in (MET, UNRESOLVED, UNMET)
                or not item.evidence_ref
                or not item.reason.strip()):
            return False
    return True


def _is_honest_static_audit_gap_row(raw_row, artifact_names: set[str], evidence, task_id: str) -> bool:
    if not isinstance(raw_row, dict):
        return False
    if raw_row.get('verdict') not in (UNMET, UNRESOLVED):
        return False
    reason = raw_row.get('reason')
    if not isinstance(reason, str) or not reason.strip():
        return False
    refs = raw_row.get('evidence_refs') or ()
    paths = raw_row.get('artifact_paths') or ()
    if not refs and not paths:
        return False
    if any(not evidence.exists(task_id, ref) for ref in refs):
        return False
    if any(path not in artifact_names for path in paths):
        return False
    return True
