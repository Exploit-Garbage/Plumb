"""Runtime prerequisite gaps are first-class waits, not all external-owner input.

Dynamic and research experts can observe that an assigned semantic action is blocked by a
target runtime condition, but they cannot repair that condition and should not classify it as
material owned by the user. This module registers those observations, keeps the consumer waiting,
and exposes the gap facts that the Lead must route while preserving its zero-execution-authority
boundary.
"""

from dataclasses import replace
import json

from plumb.contracts.delivery import INCOMPLETE_EXIT_GATE_VERDICTS
from plumb.kernel.environment_work import gap_resolver_problem
from plumb.kernel.repair_graph import ACTIVE_RESOLVER_STATUSES, assignment_cycles, routing_view
from plumb.kernel.store import Stored

RUNTIME_PREREQUISITE_WAIT = 'runtime_prerequisite_gap'
RECORDED = 'runtime_prerequisite_gap_recorded'
ASSIGNED = 'runtime_prerequisite_gap_assigned'
RECHECK = 'runtime_prerequisite_gap_recheck_requested'
RESOLVED = 'runtime_prerequisite_gap_resolved'


class PlanGapProblem(str):
    def __new__(cls, reason, diagnostics):
        problem = super().__new__(cls, reason)
        problem.diagnostics = tuple(diagnostics)
        return problem


def runtime_gaps_allowed(work):
    """Allow author work in lab:, dag:, product:, or unstaged workflows to report runtime gaps.

    Independent reviews, challengers, conductor, and analysis-isolated review roles remain
    strictly prohibited from declaring runtime prerequisite gaps.
    """
    if not work:
        return False
    if (work.exit_review_for or work.parent_delivery
            or work.expert_id.startswith('review_') or work.expert_id == 'conductor'):
        return False
    if {'read_source_expert_narrative_body', 'read_prior_review_body'}.intersection(
            getattr(work, 'expert_forbidden', ())):
        return False
    stage = getattr(work, 'research_stage', '') or ''
    if stage.endswith(':challenge'):
        return False
    return not stage or stage.startswith(('lab:', 'dag:', 'product:'))


def gap_request_outcome(delivery, work, evidence, task_id, outcome):
    """Turn well-formed runtime-gap rows into an incomplete wait, or preserve advisory gaps on completed work."""
    from plumb.kernel.gates import ACCEPTED, BLOCKED, PARTIAL, REVIEW_REQUIRED

    rows = delivery.runtime_prerequisite_gaps
    if not rows:
        return outcome
    if not runtime_gaps_allowed(work):
        return _blocked('Assigned-evidence reviews and fixed workflows cannot request runtime prerequisites.')
    if delivery.external_input_requests:
        return _blocked('Use runtime_prerequisite_gaps for target runtime conditions '
                        'and external_input_requests for true external-owner input; do not combine them.')
    status_norm = str(delivery.status or '').strip().lower()
    is_complete_status = status_norm in {
        'complete', 'completed', 'done', 'pass', 'passed', 'balanced', 'success', 'succeeded', 'ok', 'candidate',
    }
    if outcome.disposition in (ACCEPTED, REVIEW_REQUIRED) or (
        is_complete_status and outcome.disposition != BLOCKED
    ):
        # Completed main-line work (or non-blocked rework) with secondary runtime gaps must never
        # be discarded as BLOCKED or hijacked into a blocking wait. Preserve the gaps as advisory
        # metadata for optional downstream routing while releasing the main-line delivery.
        advisory_checks = tuple(
            {
                'gate_id': 'runtime_prerequisite_advisory',
                'item_id': f"advisory:{row.get('gap_id') or idx}",
                'verdict': 'met',
                'advisory': True,
                'check_kind': 'advisory',
                'semantic_review_required': False,
                'reason': (
                    f"Advisory runtime prerequisite gap (non-blocking): "
                    f"{row.get('condition_kind', 'runtime_gap')} at "
                    f"{row.get('target_instance_ref', '')} "
                    f"(minimum_unlock: {row.get('minimum_unlock_condition', '')})"
                ),
                'gap': dict(row),
            }
            for idx, row in enumerate(rows, 1)
        )
        return replace(
            outcome,
            checks=(*outcome.checks, *advisory_checks),
            runtime_prerequisite_gaps=(),
            advisory_runtime_gaps=tuple(rows),
        )
    if delivery.status not in ('partial', 'blocked') or outcome.disposition != PARTIAL:
        return _blocked('Runtime prerequisite gaps require incomplete work with unmet checks.')
    if delivery.material_dependencies:
        return _blocked('Runtime prerequisite waiting cannot also hand off material preparation.')
    coverage = {row.criterion_id: row.verdict for row in delivery.goal_coverage}
    if set(coverage) != set(work.acceptance):
        return _blocked('Runtime prerequisite gaps must assess every original criterion.')
    declared = {row['id'] for row in (work.expert_exit_gate or {}).get('items', ())}
    reported = {row['item_id']: row['verdict'] for row in delivery.exit_gate_coverage}
    checks = {row['item_id']: row['verdict'] for row in outcome.checks
              if row['item_id'] in declared and reported.get(row['item_id']) in INCOMPLETE_EXIT_GATE_VERDICTS}
    seen = set()
    for row in rows:
        if problem := _row_problem(row, coverage, checks, evidence, task_id, seen):
            return _blocked(problem, outcome.checks)
    reason = '运行态前置缺口：' + '；'.join(
        row['condition_kind'] + ' at ' + row['target_instance_ref']
        + '（最小条件：' + row['minimum_unlock_condition'] + '）' for row in rows)
    return type(outcome)(PARTIAL, reason, outcome.checks,
                         runtime_prerequisite_gaps=tuple(rows))


def _blocked(reason, checks=()):
    from plumb.kernel.gates import BLOCKED, GateOutcome

    return GateOutcome(BLOCKED, reason, checks)


def _row_problem(row, coverage, checks, evidence, task_id, seen):
    criteria, exits = row['criterion_ids'], row['exit_gate_item_ids']
    if not criteria and not exits:
        return 'Runtime prerequisite gaps must identify affected acceptance or exit checks.'
    if any(coverage.get(identifier) not in ('unmet', 'unresolved') for identifier in criteria):
        return 'Runtime prerequisite criterion IDs must identify currently unmet/unresolved checks.'
    invalid = [identifier for identifier in exits if checks.get(identifier) not in INCOMPLETE_EXIT_GATE_VERDICTS]
    if invalid:
        eligible = sorted(key for key, verdict in checks.items() if verdict in INCOMPLETE_EXIT_GATE_VERDICTS)
        return ('Runtime prerequisite exit IDs must identify currently unmet/unresolved checks. '
                f'Invalid exit IDs: {invalid!r}; eligible exit IDs: {eligible!r}. '
                'Keep the original verdicts; use only affected incomplete criterion or exit IDs.')
    if row['gap_id'] in seen:
        return 'Runtime prerequisite gap_id values must be unique in this delivery.'
    seen.add(row['gap_id'])
    if not row['evidence_refs'] or any(not evidence.exists(task_id, ref) for ref in row['evidence_refs']):
        return 'Runtime prerequisite gaps need existing evidence in this Task.'
    return ''


def pending_gap_requests(store, task_id):
    """Return the latest active runtime request per waiting consumer.

    Legacy tasks wrote target runtime conditions to ``external_input_requested``. Project only
    requests whose accepted operator advice explicitly reclassified that wait as an internal repair
    condition; true user/owner inputs stay in the external-input projection.

    A legacy recheck only clears the gap if that recheck targets the same request that is
    currently pending. Historical rechecks for older request IDs must not clear a newer
    re-request.
    """
    from plumb.kernel.work_replacement import MICRO_BATCH_SUPERSEDED_EVENT, replacements

    legacy = _legacy_gap_requests(store, task_id)
    superseded = replacements(store, task_id)
    requests: dict[str, dict] = {}
    events = store.list_events(task_id, kinds=(
        RECORDED, RECHECK, RESOLVED, 'external_input_recheck_requested',
        'exploratory_wait_closed_on_goal_verified', MICRO_BATCH_SUPERSEDED_EVENT))
    for event in events:
        kind = event.get('kind')
        work_id = event.get('work_order_id')
        if kind == RECORDED:
            requests[work_id] = event
        elif kind == 'exploratory_wait_closed_on_goal_verified':
            stored = store.load_work_order(work_id) if work_id else None
            if stored is not None and stored.record.status == 'cancelled':
                requests.pop(work_id, None)
        elif kind == MICRO_BATCH_SUPERSEDED_EVENT:
            if work_id in superseded:
                requests.pop(work_id, None)
        elif kind in (RECHECK, RESOLVED, 'external_input_recheck_requested'):
            current = requests.get(work_id)
            if current and event.get('request_id') == current['request_id']:
                requests.pop(work_id, None)
    # Add legacy projections that were not cleared by a recheck for the same request.
    for work_id, source in legacy.items():
        req_id = source.get('request_id', '')
        cleared = any(
            event.get('work_order_id') == work_id
            and event.get('kind') in ('external_input_recheck_requested', RESOLVED, RECHECK)
            and event.get('request_id') == req_id
            for event in events
        )
        if work_id not in requests and not cleared:
            requests[work_id] = source
    for work_id in list(requests):
        if work_id in superseded:
            requests.pop(work_id, None)
    return requests



def _legacy_gap_requests(store, task_id):
    from plumb.kernel.external_input import pending_requests

    approved_inputs = _approved_internal_repair_inputs(store, task_id)
    if not approved_inputs:
        return {}
    out = {}
    for work_id, source in pending_requests(store, task_id).items():
        work = store.load_work_order(work_id)
        if (not work or work.record.status != 'waiting'
                or work.record.waiting_for not in ('external_input', RUNTIME_PREREQUISITE_WAIT)):
            continue
        if not set(source.get('existing_input_ids', ())) & approved_inputs:
            continue
        rows = [_legacy_gap(source, row, number)
                for number, row in enumerate(source.get('requests', ()), 1)
                if _runtime_condition_hint(row)]
        if not rows:
            continue
        out[work_id] = {
            'kind': RECORDED, 'task_id': task_id, 'work_order_id': work_id,
            'session_id': source.get('session_id'), 'attempt': source.get('attempt'),
            'request_id': source['request_id'], 'reason': source.get('reason', ''),
            'gaps': rows, 'legacy_external_input': True, 'simulation': True,
        }
    return out


def _approved_internal_repair_inputs(store, task_id):
    from plumb.persistence.leader_inputs import list_leader_inputs

    out = set()
    for row in list_leader_inputs(store, task_id):
        assessment = row.get('assessment') or {}
        if row.get('status') != 'assessed' or assessment.get('disposition') != 'accepted':
            continue
        text = ' '.join((row.get('text', ''), assessment.get('reason', ''),
                         assessment.get('next_step', ''))).lower()
        if not _internal_repair_authorization_hint(text):
            continue
        out.add(row['input_id'])
    return out


def _internal_repair_authorization_hint(text):
    explicit = 'internal repair condition' in text or 'not an operator-only input' in text
    owner = ('deployment_engineer' in text
             and any(word in text for word in ('restore', 'restart', 'recover')))
    return explicit or owner


def _runtime_condition_hint(row):
    text = ' '.join((row.get('reason', ''), row.get('required_input', ''))).lower()
    return any(term in text for term in (
        'service', 'listener', 'listening', 'port', 'process', 'container',
        'runtime', 'stack', 'route', 'endpoint', 'binding', 'bind',
    ))


def _legacy_gap(source, row, number):
    kind = _legacy_condition_kind(row)
    return {
        'gap_id': f'legacy:{source["request_id"]}:{number}:{kind}', 'condition_kind': kind,
        'target_instance_ref': 'legacy-request:' + source['request_id'],
        'observed_state': row.get('reason', ''),
        'criterion_ids': list(row.get('criterion_ids', ())),
        'exit_gate_item_ids': list(row.get('exit_gate_item_ids', ())),
        'evidence_refs': list(row.get('evidence_refs', ())),
        'suggested_owner_expert_id': 'deployment_engineer',
        'minimum_unlock_condition': row.get('required_input', ''),
    }


def _legacy_condition_kind(row):
    text = ' '.join((row.get('reason', ''), row.get('required_input', ''))).lower()
    if any(term in text for term in ('listener', 'listening', 'service', 'port', 'process')):
        return 'missing_listener'
    if any(term in text for term in ('route', 'endpoint')):
        return 'missing_route'
    if 'bind' in text:
        return 'binding_failure'
    if any(term in text for term in ('login', 'authenticated', 'identity')):
        return 'missing_login_context'
    if any(term in text for term in ('business', 'certificate')):
        return 'missing_business_context'
    return 'missing_lifecycle_input'


def pending_runtime_gaps(store, task_id):
    """Keep each consumer/request/gap distinct while projecting its recorded resolver."""
    requests = pending_gap_requests(store, task_id)
    rows = _gap_rows(requests)
    events = store.list_events(
        task_id,
        kinds=(RECORDED, 'external_input_requested', ASSIGNED),
    )
    positions = {(event.get('work_order_id'), event.get('request_id')): index
                 for index, event in enumerate(events)
                 if event.get('kind') in (RECORDED, 'external_input_requested')}
    for index, event in enumerate(events):
        if event.get('kind') == ASSIGNED:
            _apply_assignment(rows, event, index, positions)
    for row in rows.values():
        _resolver_state(store, row)
    return list(rows.values())


def _gap_rows(requests):
    rows = {}
    for source in requests.values():
        for gap in source.get('gaps', ()):
            identity = source['work_order_id'], source['request_id'], gap['gap_id']
            rows[identity] = {**gap, 'request_id': source['request_id'],
                'consumer_work_order_id': source['work_order_id'],
                'consumer_session_id': source.get('session_id'), 'resolution_state': 'unassigned',
                'resolver_work_order_id': '', 'resolver_events': [],
                'legacy_external_input': bool(source.get('legacy_external_input'))}
    return rows


def _apply_assignment(rows, event, index, positions):
    for row in rows.values():
        if not _assignment_matches(row, event, index, positions):
            continue
        row['resolver_events'].append({
            'resolver_work_order_id': event['resolver_work_order_id'],
            'lead_session_id': event.get('lead_session_id'), 'gap_id': event['gap_id'],
            'request_id': row['request_id'], 'reason': event.get('reason', '')})
        row['resolver_work_order_id'] = event['resolver_work_order_id']
        row['resolution_state'] = 'assigned'
        row['assignment_scope'] = 'gap'
        if event['gap_id'] != row['gap_id']:
            row['assignment_scope'] = 'legacy_request'
            identifiers = row.setdefault('legacy_resolver_work_order_ids', [])
            if event['resolver_work_order_id'] not in identifiers:
                identifiers.append(event['resolver_work_order_id'])


def _resolver_state(store, row):
    current = row['resolver_work_order_id']
    if not current:
        return
    identifiers = tuple(dict.fromkeys((current, *row.get('legacy_resolver_work_order_ids', ()))))
    states = {}
    for identifier in identifiers:
        stored = store.load_work_order(identifier)
        states[identifier] = stored.record.status if stored else 'missing'
    row['legacy_request_resolvers'] = [
        {'work_order_id': identifier, 'status': states[identifier]}
        for identifier in row.get('legacy_resolver_work_order_ids', ())]
    active = next((identifier for identifier in identifiers
                   if states[identifier] in ACTIVE_RESOLVER_STATUSES), None)
    # A legacy request may already own several opaque resolver assignments. Keep all
    # of them visible; one completed diagnosis cannot release another active resolver.
    if active is not None and active != current:
        row['resolver_work_order_id'] = active
        row['assignment_scope'] = 'legacy_request'
    status = states[active or current]
    row['resolver_status'] = status
    row['resolution_state'] = 'diagnosed_unresolved' if status in ('completed', 'blocked') else 'assigned'


def _assignment_matches(row, event, index, positions):
    consumer, request = row['consumer_work_order_id'], row['request_id']
    if event.get('consumer_work_order_id') != consumer:
        return False
    if index <= positions[(consumer, request)]:
        return False  # An earlier resolver cannot own a new report of the same named gap.
    if event.get('request_id') and event['request_id'] != request:
        return False
    if event['gap_id'] == row['gap_id']:
        return True
    # Old legacy assignments stored only an opaque digest and consumer identity. Their
    # chronological request scope is known, but the old per-row mapping is not. Preserve
    # that active request-level resolver without recalculating hashes or claiming repair.
    return bool(row['legacy_external_input'] and not event.get('request_id')
                and event['gap_id'].startswith('legacy-'))


def record_gap_request(store, ids, work, session_id, delivery_id, outcome):
    store.append_event(ids.mint('evt'), {
        'kind': RECORDED, 'task_id': work.task_id, 'work_order_id': work.work_order_id,
        'session_id': session_id, 'attempt': work.attempts, 'request_id': delivery_id,
        'reason': outcome.reason, 'gaps': list(outcome.runtime_prerequisite_gaps),
        'simulation': True,
    })


def block_reason(store, work):
    request = pending_gap_requests(store, work.task_id).get(work.work_order_id)
    return request['reason'] if request else ''


def settle_wait(store, fresh, outcome):
    updated = replace(fresh.record, status='waiting', waiting_for=RUNTIME_PREREQUISITE_WAIT,
                      wait_reason=outcome.reason, wait_generation=None)
    store.save_work_order(Stored(updated, fresh.revision))


def gap_brief(store, task_id):
    rows = gap_routing_view(store, task_id)
    return ('runtime_prerequisite_waits: ' + json.dumps(rows, ensure_ascii=False),) if rows else ()


def gap_routing_view(store, task_id):
    return routing_view(store, pending_runtime_gaps(store, task_id))


def routeable_gaps(store, task_id, *, exclude_observed_diagnosed=False):
    """Gaps with no active resolver; a completed unresolved diagnosis may need a successor.

    When ``exclude_observed_diagnosed`` is true (used by ``_planning_required``), a gap whose
    completed/blocked resolver has already been observed by the latest non-review-only accepted
    plan (matching its exact latest delivery ID) no longer preempts ordinary dispatch of other
    branches in an endless planning loop.
    """
    rows = [row for row in pending_runtime_gaps(store, task_id)
            if row.get('resolver_status') not in ACTIVE_RESOLVER_STATUSES]
    if not exclude_observed_diagnosed or not rows:
        return rows
    plans = [row for row in store.list_events(task_id, kinds=('plan',)) if not row.get('review_only')]
    if not plans:
        return rows
    latest = plans[-1]
    observed = {tuple(item) for item in (latest.get('planning_inputs') or ()) if item}
    # Union with work_results so non-research-contract plans and replacement results remain visible.
    for wid, res in (latest.get('work_results') or {}).items():
        if not isinstance(res, dict):
            continue
        st = 'active' if res.get('status') in ('pending', 'running', 'waiting') else res.get('status')
        observed.add(('result', wid, st, res.get('delivery_id')))
    if not observed:
        return rows
    filtered = []
    for row in rows:
        resolver_id = row.get('resolver_work_order_id', '')
        if not resolver_id:
            filtered.append(row)
            continue
        resolver_status = row.get('resolver_status', '')
        if resolver_status not in ('completed', 'blocked'):
            filtered.append(row)
            continue
        deliveries = store.list_deliveries_for_work_order(resolver_id)
        latest_del_id = deliveries[-1]['delivery_id'] if deliveries else None
        if latest_del_id:
            resolver_seen = ('result', resolver_id, resolver_status, latest_del_id) in observed
        else:
            resolver_seen = ('result', resolver_id, resolver_status, None) in observed
        # plan_results.result_inputs writes 'active' for pending/running/waiting orders; also accept
        # explicit 'waiting' for backward compatibility.
        consumer_seen = (
            ('result', row['consumer_work_order_id'], 'active', row['request_id']) in observed
            or ('result', row['consumer_work_order_id'], 'waiting', row['request_id']) in observed
        )
        if not (resolver_seen and consumer_seen):
            filtered.append(row)
    return filtered


def gap_resolver_consumers(store, task_id, plan, verdicts):
    """Exempt only valid repair relations from the ordinary active-work conflict check."""
    from plumb.kernel.work_dependencies import dependency_problem

    gaps = pending_runtime_gaps(store, task_id)
    observed = {row['consumer_work_order_id']: {'status': 'waiting', 'delivery_id': row['request_id']}
                for row in gaps}
    problems = _assignment_problems(store, task_id, plan, verdicts, observed, gaps)
    rejected = {index for problem in problems for diagnostic in problem.diagnostics
                for index in diagnostic['proposal_indexes']}
    relations = {}
    for row in plan.gap_assignments:
        index = row['work_order_index']
        if type(index) is not int or not 0 <= index < len(verdicts) or index in rejected:
            continue
        consumer_id = row['consumer_work_order_id']
        consumer = store.load_work_order(consumer_id)
        if (not consumer or consumer.record.task_id != task_id
                or consumer.record.status != 'waiting'
                or consumer.record.waiting_for != RUNTIME_PREREQUISITE_WAIT):
            continue
        proposal = verdicts[index].proposal
        if dependency_problem(store, task_id, proposal.work_order_id, proposal.depends_on):
            continue
        relations.setdefault(index, set()).add(consumer_id)
    return relations


def gap_assignment_problem(store, task_id, plan, verdicts, observed_results):
    problems = gap_assignment_problems(store, task_id, plan, verdicts, observed_results)
    return problems[0] if problems else ''


def gap_assignment_problems(store, task_id, plan, verdicts, observed_results):
    if not plan.gap_assignments:
        return []
    return _assignment_problems(store, task_id, plan, verdicts, observed_results,
                                pending_runtime_gaps(store, task_id))


def _assignment_problems(store, task_id, plan, verdicts, observed_results, rows):
    gaps = {(row['consumer_work_order_id'], row['gap_id']): row for row in rows}
    rechecked = {row['work_order_id'] for row in (*plan.input_resolutions, *plan.repair_resolutions)}
    seen, valid, problems = {}, [], []
    for position, row in enumerate(plan.gap_assignments):
        identity = row['consumer_work_order_id'], row['gap_id']
        indexes = [row['work_order_index']] if type(row['work_order_index']) is int else []
        if identity in seen:
            indexes = sorted(set(indexes + seen[identity]))
            problems.append(_assignment_problem(position, indexes, 'duplicate_gap_assignment',
                'Each runtime prerequisite gap may be assigned at most once in a plan.'))
        elif problem := _assignment_row_problem(position, row, gaps, verdicts, observed_results, rechecked):
            problems.append(problem)
        else:
            valid.append((position, row))
        seen[identity] = indexes
    if not valid:
        return problems
    for position, indexes, path in assignment_cycles(store, task_id, rows, valid, verdicts):
        problems.append(_assignment_problem(position, indexes, 'runtime_gap_cycle',
            'A runtime prerequisite gap resolver cannot depend on its waiting consumer, '
            'directly or through another active wait: ' + ' -> '.join(path), cycle_path=path))
    return problems


def _assignment_row_problem(position, row, gaps, verdicts, observed_results, rechecked):
    index, consumer = row['work_order_index'], row['consumer_work_order_id']
    indexes = [index] if type(index) is int else []
    if consumer in rechecked:
        return _assignment_problem(position, indexes, 'gap_already_rechecked',
            'A runtime prerequisite request cannot be rechecked and assigned a new resolver in the same plan.')
    gap = gaps.get((consumer, row['gap_id']))
    if not gap:
        return _assignment_problem(position, indexes, 'gap_request_not_current',
            'gap_assignments.consumer_work_order_id must match a current gap_id reported '
            'by that work order; independent work cannot steal or relabel this wait.', field='consumer_work_order_id')
    if observed_results.get(consumer) != {'status': 'waiting', 'delivery_id': gap['request_id']}:
        return _assignment_problem(position, indexes, 'gap_request_not_observed',
            'The current runtime prerequisite request must belong to this planning snapshot.',
            field='consumer_work_order_id', current_request_id=gap['request_id'])
    if problem := _resolver_proposal_problem(position, index, verdicts):
        return problem
    proposal = verdicts[index].proposal
    if problem := gap_resolver_problem(proposal, gap):
        return _assignment_problem(position, indexes, 'gap_resolver_ineligible', problem,
                                   field='work_order_index')
    if gap.get('resolver_status') in ACTIVE_RESOLVER_STATUSES:
        return _assignment_problem(position, indexes, 'gap_has_active_resolver',
            'A runtime prerequisite gap already has an active resolver; do not duplicate the same '
            'work. Assess its accepted result or propose a distinct successor after it completes.',
            resolver_work_order_id=gap['resolver_work_order_id'])
    return None


def _resolver_proposal_problem(position, index, verdicts):
    if type(index) is int and 0 <= index < len(verdicts):
        verdict = verdicts[index]
        if verdict.disposition == 'accepted' and not verdict.proposal.work_order_id:
            return None
        reason = verdict.reason
        upstream_path = f'$.next_work_orders[{index}]' + ('.' + verdict.field if verdict.field else '')
    else:
        reason, upstream_path = 'no proposal exists at this index', ''
    return _assignment_problem(position, [index] if type(index) is int else [],
        'gap_reference_rejected_proposal',
        'gap_assignments.work_order_index must identify an accepted new '
        'next_work_orders[].work_order_id="" proposal in the same plan. '
        f'The referenced next_work_orders[{index}] was rejected: {reason}', field='work_order_index',
        upstream_path=upstream_path, upstream_message=reason)


def _assignment_problem(position, indexes, code, reason, *, field='', **details):
    path = f'$.gap_assignments[{position}]' + ('.' + field if field else '')
    return PlanGapProblem(reason, ({'path': path, 'code': code, 'message': reason,
                                   'proposal_indexes': indexes, **details},))


def apply_gap_assignments(store, ids, task_id, session_id, plan, verdicts, materialized=(), *,
                          materialized_by_index=None):
    requests = pending_gap_requests(store, task_id)
    if materialized_by_index is None:
        indexes = [index for index, verdict in enumerate(verdicts)
                   if verdict.disposition == 'accepted' and not verdict.proposal.work_order_id]
        materialized_by_index = dict(zip(indexes, materialized))
    for row in plan.gap_assignments:
        index = row['work_order_index']
        resolver = verdicts[index].proposal
        store.append_event(ids.mint('evt'), {
            'kind': ASSIGNED, 'task_id': task_id, 'lead_session_id': session_id,
            'gap_id': row['gap_id'], 'consumer_work_order_id': row['consumer_work_order_id'],
            'request_id': requests[row['consumer_work_order_id']]['request_id'],
            'resolver_work_order_id': materialized_by_index[index],
            'proposal': {'goal': resolver.goal, 'profile_id': resolver.profile_id,
                         'acceptance': list(resolver.acceptance)},
            'reason': row['reason'], 'simulation': True,
        })
