"""Coverage matrix — which acceptance criteria are met, and where the gaps are (docs/02 §4).

Coverage describes the acceptance criteria of existing work, not completion of the whole user goal.
Both ends of the loop need the same read — the Lead brief lists the *gaps* so the
conductor knows what to propose next, and the convergence report lists the *matrix* so the operator
sees what landed. So the join lives here once (DRY), computed from stored facts only.

A criterion's verdict is the one the kernel's Delivery gate recorded on the **latest** delivery for
its work order (append-only, so the last body is the freshest attempt). A criterion with no delivery
yet is ``UNCOVERED`` — distinct from ``UNMET``/``UNRESOLVED``, which mean a session looked and could
not confirm. This module reads; it never judges (the gate already did that, docs/06 §7.2).
"""

from dataclasses import dataclass

from plumb.contracts.delivery import MET, UNMET, UNRESOLVED
from plumb.kernel import statuses
from plumb.kernel.gates import ACCEPTED, PARTIAL

# A criterion nobody has delivered against yet — no attempt, as opposed to an attempt that fell short.
UNCOVERED = 'uncovered'


@dataclass(frozen=True, slots=True)
class CoverageRow:
    """One acceptance criterion's standing: which work order owns it and the latest verdict."""

    criterion_id: str
    work_order_id: str
    verdict: str
    superseded_by: str = ''
    supporting_fact_recorded: bool = False

    def as_dict(self) -> dict:
        return {
            'criterion_id': self.criterion_id,
            'work_order_id': self.work_order_id,
            'verdict': self.verdict,
            **({'superseded_by': self.superseded_by} if self.superseded_by else {}),
            **({'supporting_fact_recorded': True} if self.supporting_fact_recorded else {}),
        }


def coverage_matrix(store, task_id: str) -> list[CoverageRow]:
    """One row per (work order, acceptance criterion) for a task, in work-order id order.

    Only an accepted delivery can contribute ``MET``. No delivery means ``UNCOVERED``;
    a rejected or incomplete attempt leaves missing criteria ``UNRESOLVED``.
    """
    rows = []
    from plumb.kernel.work_replacement import replacements

    successors = replacements(store, task_id)
    closed_exploratory = {
        row['work_order_id']
        for row in store.list_events(task_id, kinds=('exploratory_wait_closed_on_goal_verified',))
        if isinstance(row, dict) and row.get('work_order_id')
    }
    latest = store.latest_deliveries_for_task(task_id)
    for stored in store.list_work_orders(task_id):
        work_order = stored.record
        if work_order.exit_review_for or work_order.research_stage == 'host:limited_report':
            continue  # Exit reviews and blocked-state snapshots are not open research obligations.
        if work_order.status == statuses.CANCELLED and work_order.work_order_id in closed_exploratory:
            continue  # Exploratory waits explicitly closed after independent Goal verification.
        delivery = latest.get(work_order.work_order_id)
        supporting_fact = _supporting_fact_recorded(store, work_order)
        deliveries = [delivery] if delivery is not None else []
        verdicts = _latest_verdicts(deliveries)
        fallback = UNRESOLVED if deliveries else UNCOVERED
        for criterion_id in work_order.acceptance:
            rows.append(
                CoverageRow(
                    criterion_id=criterion_id,
                    work_order_id=work_order.work_order_id,
                    verdict=verdicts.get(criterion_id, fallback),
                    superseded_by=successors.get(work_order.work_order_id, ''),
                    supporting_fact_recorded=supporting_fact,
                )
            )
    return rows


def open_criteria(store, task_id: str) -> list[CoverageRow]:
    """The gap list: every coverage row not yet ``MET`` — what the Lead still has to close."""
    return [row for row in coverage_matrix(store, task_id)
            if row.verdict != MET and not row.superseded_by and not row.supporting_fact_recorded]


def is_fully_covered(store, task_id: str) -> bool:
    """True when existing work has at least one criterion and every one of them is ``MET``.

    An empty matrix (no work orders / no acceptance yet) is *not* covered — there is nothing to have
    met, so "done" would be a false positive (the honest-partial stance, docs/00 principle 6).
    """
    rows = [row for row in coverage_matrix(store, task_id)
            if not row.superseded_by and not row.supporting_fact_recorded]
    return bool(rows) and all(row.verdict == MET for row in rows)


def _supporting_fact_recorded(store, work):
    if work.research_stage != 'lab:environment:prerequisite':
        return False
    from plumb.workflow.prerequisites import worker_request, current

    request = worker_request(store, work)
    return bool(request and request['status'] == 'satisfied' and current(store, request))


def _latest_verdicts(deliveries: list[dict]) -> dict[str, str]:
    if not deliveries:
        return {}
    latest = deliveries[-1]
    disposition = latest['disposition']
    if disposition not in (ACCEPTED, PARTIAL):
        return {}  # Blocked output may be malformed; it has no authoritative coverage.
    verdicts = {
        item['criterion_id']: item['verdict'] for item in latest['output'].get('goal_coverage', ())
    }
    if disposition == ACCEPTED:
        return verdicts
    # Keep shortfall diagnostics, but a partial delivery cannot award completion to a criterion.
    return {key: value if value == UNMET else UNRESOLVED for key, value in verdicts.items()}
