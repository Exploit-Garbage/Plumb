"""Register and settle original-Goal assessments separately from Task completion."""

from dataclasses import replace
import json

from plumb.contracts.deployment_policy import lead_managed
from plumb.contracts.environment import environment_for, preparation_pending, has_unplanned_environment
from plumb.kernel import statuses
from plumb.kernel.dialogue_admission import input_wait_reason
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.goal_review import (
    HOST_ID, STAGE, SCOPE, PROTOCOL, LEGACY_PROTOCOL, PROTOCOLS, REQUESTED,
    authority, is_goal_review, cleanup_confirmed,
)
from plumb.kernel.records import WorkOrder
from plumb.kernel.store import Stored
from plumb.persistence.conversation_messages import pending_messages
from plumb.workflow.conductor.lead_context import has_unplanned_notes
from plumb.workflow.conductor.plan_results import latest_plan

ACTIVE = (statuses.PENDING, statuses.RUNNING, statuses.WAITING)
RESULT = 'goal_verification_result'


def request_verification(store, ids, task_id, report, *, evidence=None):
    from plumb.workflow.conductor import goal

    with store.transaction() as transaction:
        if not _request_ready(transaction, task_id, evidence=evidence):
            return False
        previous = goal._latest_request(transaction, task_id)
        if previous and previous.get('protocol') == LEGACY_PROTOCOL and _current(transaction, task_id, previous):
            return _recover(transaction, ids, task_id, previous, evidence)
        report_ready, queued = _report_ready(transaction, ids, task_id, evidence)
        if not report_ready:
            return queued
        protocol = PROTOCOL if evidence is not None else LEGACY_PROTOCOL
        originals = raw_inputs(transaction, task_id, version=2 if evidence is not None else 1)
        inputs = originals
        if not inputs:
            return False
        epoch = goal._epoch(transaction, task_id)
        task = transaction.load_task(task_id).record
        facts = _process_facts(transaction, task_id) if evidence is not None else None
        ports = _source_packets(transaction, task_id, inputs)
        previous_inputs = previous.get('raw_inputs', previous['inputs']) if previous else []
        if previous and previous_inputs == list(inputs) and previous['epoch'] == epoch:
            if (previous.get('authority', authority(task)) == authority(task)
                    and previous.get('source_packets', ports) == ports
                    and _facts_without_publication(previous.get('process_facts'))
                    == _facts_without_publication(facts)):
                return _recover(transaction, ids, task_id, previous, evidence)
        _create_verification(transaction, ids, task, originals, facts, ports, epoch, protocol, evidence)
        return True


def _create_verification(store, ids, task, originals, facts, ports, epoch, protocol, evidence):
    from plumb.workflow.conductor import goal

    work_id = ids.mint('wo')
    process_ref = work_id + '-process-facts' if facts is not None else ''
    inputs = originals
    if process_ref:
        evidence.put(task.task_id, process_ref, json.dumps(facts, ensure_ascii=False).encode(),
                     kind='goal_process_facts')
        inputs = tuple(dict.fromkeys((*originals, *facts['report']['artifact_refs'], process_ref)))
    work = WorkOrder(work_id, task.task_id,
        'Independently assess the complete original user goal: ' + task.goal + '\n'
        'User clarifications (cannot weaken original criteria): '
        + json.dumps(goal._operator_notes(store, task.task_id), ensure_ascii=False),
        task.goal_criteria, HOST_ID, inputs=inputs, research_stage=STAGE,
        acceptance_scope=SCOPE, artifact_contract={'goal_verification': protocol})
    store.create_work_order(work)
    goal._record(store, ids, task.task_id, REQUESTED, work_order_id=work.work_order_id,
        responsibility_id=work.work_order_id, protocol=protocol, recovery=0,
        criteria=list(task.goal_criteria), inputs=list(inputs), epoch=epoch,
        authority=authority(task), source_packets=ports, raw_inputs=list(originals),
        process_snapshot_ref=process_ref, process_facts=facts)


def _process_facts(store, task_id):
    from plumb.kernel.goal_process_facts import process_facts

    return process_facts(store, task_id)


def _report_ready(store, ids, task_id, evidence):
    from plumb.kernel.limited_report import PURPOSE_CLOSURE_REPORT, ensure_request
    from plumb.kernel.report_closure import report_state
    from plumb.workflow.conductor.convergence import product_report_required

    if not product_report_required(store, task_id):
        return True, False
    if report_state(store, task_id)['reviewed']:
        return True, False
    request = ensure_request(
        store, ids, evidence, task_id,
        'The product research needs an exact independently reviewed report before original-Goal assessment.',
        purpose=PURPOSE_CLOSURE_REPORT,
    )
    return False, bool(request)


def _request_ready(store, task_id, *, evidence=None):
    from plumb.kernel.limited_report import family_ids
    from plumb.workflow.conductor import goal

    if preparation_pending(store, task_id) or has_unplanned_environment(store, task_id):
        return False
    if execution_block_reason(store, task_id) or _pending_input(store, task_id):
        return False
    orders = [row.record for row in store.list_work_orders(task_id)]
    if _active_work(store, task_id, allow_optional=True):
        if not _can_arbitrate_exploratory_waits(
            store, task_id, evidence=evidence, require_report=False,
        ):
            return False
    plan = latest_plan(store, task_id)
    if plan is None:
        return False
    excluded = {row['work_order_id'] for row in goal._events(store, task_id, REQUESTED)} | family_ids(store, task_id)
    if not any(work.status == statuses.COMPLETED and not work.exit_review_for
               and work.work_order_id not in excluded and not goal._is_environment_work(work)
               for work in orders):
        return False
    return (not goal._is_dag_research_flow(store, task_id, orders)
            or bool(plan.get('stop_recommendation')) and not plan.get('rejected')
            or goal._has_terminal_dag_bundle(store, task_id))


def _recover(store, ids, task_id, request, evidence):
    from plumb.kernel.review_protocol_recovery import MAX_PROTOCOL_SUCCESSORS
    from plumb.workflow.conductor import goal

    source = store.load_work_order(request['work_order_id']).record
    if not is_goal_review(source) or source.status != statuses.BLOCKED:
        return False  # Legacy requests keep their frozen contract; valid negative audits completed.
    deliveries = store.list_deliveries_for_work_order(source.work_order_id)
    delivery = deliveries[-1] if deliveries else None
    if (not delivery or delivery.get('audit_complete') or delivery.get('interrupted')
            or delivery.get('stop_reason') or request['recovery'] >= MAX_PROTOCOL_SUCCESSORS):
        return False
    family = {row['work_order_id'] for row in goal._events(store, task_id, REQUESTED)
              if row.get('responsibility_id') == request['responsibility_id']}
    if not cleanup_confirmed(store, task_id, evidence, work_ids=family,
                             include_applications=request['protocol'] != PROTOCOL):
        return False
    successor = replace(source, work_order_id=ids.mint('wo'), status=statuses.PENDING,
        attempts=0, replacement_of=source.work_order_id,
        replacement_reason='Host Goal protocol recovery for the unchanged frozen assessment.',
        waiting_for='', wait_reason='', wait_generation=None)
    store.create_work_order(successor)
    goal._record(store, ids, task_id, REQUESTED, work_order_id=successor.work_order_id,
        responsibility_id=request['responsibility_id'], protocol=request['protocol'],
        recovery=request['recovery'] + 1, predecessor_work_order_id=source.work_order_id,
        failed_delivery_id=delivery['delivery_id'], criteria=request['criteria'],
        inputs=request['inputs'], epoch=request['epoch'], authority=request['authority'],
        source_packets=request['source_packets'], raw_inputs=request.get('raw_inputs', request['inputs']),
        process_snapshot_ref=request.get('process_snapshot_ref', ''),
        process_facts=request.get('process_facts'))
    return True


def _pending_input(store, task_id):
    return (input_wait_reason(store, task_id) or pending_messages(store, task_id)
            or has_unplanned_notes(store, task_id))


def _current(store, task_id, request):
    from plumb.workflow.conductor import goal

    if request['epoch'] != goal._epoch(store, task_id):
        return False
    if request.get('protocol') not in PROTOCOLS:
        return True  # Interpret old receipts by their original epoch contract.
    task = store.load_task(task_id).record
    if request['protocol'] == PROTOCOL:
        closed_wait_ids = {
            row['work_order_id']
            for row in store.list_events(task_id, kinds=('exploratory_wait_closed_on_goal_verified',))
            if row.get('goal_verification_work_order_id') == request['work_order_id']
            and row.get('work_order_id')
        }
        return (request['authority'] == authority(task)
                and request['raw_inputs'] == list(raw_inputs(store, task_id))
                and _research_process(request['process_facts'], closed_wait_ids=closed_wait_ids)
                == _research_process(_process_facts(store, task_id), closed_wait_ids=closed_wait_ids)
                and request['source_packets'] == _source_packets(store, task_id, request['raw_inputs']))
    return (request['authority'] == authority(task)
            and request['inputs'] == list(raw_inputs(store, task_id, version=1))
            and request['source_packets'] == _source_packets(store, task_id, request['inputs']))


def _facts_without_publication(facts):
    if not isinstance(facts, dict):
        return facts
    return {key: value for key, value in facts.items() if key != 'publication'}


def _research_process(facts, *, closed_wait_ids=()):
    # Cleanup and 0day publication each have their own independent lifecycle.
    # Later operator cleanup or post-Goal publication/retry must never withdraw
    # or invalidate an assessment of the frozen research; a valid negative may
    # still request a new snapshot when independently recorded research facts change.
    # Exploratory waits atomically closed by this exact Goal verification settle
    # into CANCELLED without invalidating the assessment that closed them.
    projected = {key: value for key, value in facts.items() if key not in ('cleanup', 'publication')}
    if closed_wait_ids and isinstance(projected.get('unresolved_waits'), list):
        projected['unresolved_waits'] = [
            row for row in projected['unresolved_waits']
            if not (isinstance(row, dict) and row.get('work_order_id') in closed_wait_ids)
        ]
    return projected


def _source_packets(store, task_id, inputs):
    assigned = set(inputs)
    return sorted([row['packet_id'], row['status'], row.get('delivery_id', '')]
        for _, row, _ in store._repo.list_collection('port_packets', task_id=task_id)
        if any(item.get('artifact_ref') in assigned for item in row.get('artifacts', ())))


def _assessment_valid(work, delivery, request):
    if delivery.get('interrupted') or delivery.get('format_invalid'):
        return False
    if request.get('protocol') in PROTOCOLS:
        return is_goal_review(work) and delivery.get('audit_complete', False)
    from plumb.workflow.conductor import goal

    return delivery['disposition'] == 'accepted' and work.expert_id == goal.REVIEWER


def settle_verification(store, ids, task_id, *, evidence=None):
    from plumb.workflow.conductor import goal

    with store.transaction() as transaction:
        request = goal._latest_request(transaction, task_id)
        if request is None:
            return False
        work = transaction.load_work_order(request['work_order_id']).record
        deliveries = transaction.list_deliveries_for_work_order(work.work_order_id)
        if not deliveries or work.status not in (statuses.COMPLETED, statuses.BLOCKED):
            return False
        delivery = deliveries[-1]
        valid = _assessment_valid(work, delivery, request)
        output = _validated_output(delivery)
        current = _current(transaction, task_id, request)
        coverage = {row['criterion_id']: row['verdict'] for row in output.get('goal_coverage', ())}
        task = transaction.load_task(task_id)
        met = (valid and set(task.record.goal_criteria) <= set(work.acceptance)
               and all(coverage.get(item) == 'met' for item in task.record.goal_criteria))
        _record_result(transaction, ids, task_id, request, delivery, valid, current, met)
        if not (met and current and _completion_ready(transaction, task_id, evidence,
                                                      protocol=request.get('protocol'))):
            return False
        _close_exploratory_waits_on_goal_verified(transaction, ids, task_id, work.work_order_id,
                                                  delivery['delivery_id'], evidence=evidence)
        transaction.save_task(Stored(task.record.with_status(statuses.COMPLETED), task.revision))
        goal._record(transaction, ids, task_id, goal.VERIFIED, work_order_id=work.work_order_id,
                     delivery_id=delivery['delivery_id'], criteria=list(task.record.goal_criteria))
        return True


def _record_result(store, ids, task_id, request, delivery, valid, current, met):
    from plumb.workflow.conductor import goal

    recorded = goal._events(store, task_id, RESULT)
    if any(row['delivery_id'] == delivery['delivery_id'] for row in recorded):
        return
    output = _validated_output(delivery)
    goal._record(store, ids, task_id, RESULT, work_order_id=request['work_order_id'],
        delivery_id=delivery['delivery_id'], accepted=met and current,
        assessment_status='valid' if valid else 'invalid', assessment_current=current,
        reason=delivery['reason'] if current else 'Assessment basis changed; a fresh assessment is required.',
        coverage=output.get('goal_coverage', []), open_items=output.get('open_items', []),
        checks=delivery.get('checks', []))


def _completion_ready(store, task_id, evidence, *, protocol=None):
    if execution_block_reason(store, task_id) or _pending_input(store, task_id):
        return False
    if any(row.record.task_id == task_id for row in store.list_inflight_sessions()):
        return False
    if _active_work(store, task_id, allow_optional=protocol == PROTOCOL):
        if not (protocol == PROTOCOL and _can_arbitrate_exploratory_waits(store, task_id, evidence=evidence)):
            return False
    return cleanup_confirmed(store, task_id, evidence, include_applications=protocol != PROTOCOL)


def _active_work(store, task_id, *, allow_optional):
    from plumb.workflow.conductor.convergence import has_accepted_report_bundle, is_nonblocking_optional_wait

    has_report = allow_optional and has_accepted_report_bundle(store, task_id)
    return any(work.status in ACTIVE and not is_nonblocking_optional_wait(
        store, task_id, work, has_report_bundle=has_report)
        for work in (row.record for row in store.list_work_orders(task_id)))


def _exploratory_runtime_wait_orders(store, task_id, *, evidence=None, require_report: bool = True):
    """Return exploratory waiting work orders that may be independently arbitrated by read-only
    host:goal_verification, or None when any pending/running work or hard_wait still blocks."""
    from plumb.kernel.runtime_prerequisites import RUNTIME_PREREQUISITE_WAIT
    from plumb.workflow.conductor.convergence import has_accepted_report_bundle, is_nonblocking_optional_wait
    from plumb.workflow.conductor.repair_resolution import repair_candidates

    has_report = has_accepted_report_bundle(store, task_id)
    if require_report and not has_report:
        return None
    orders = [row.record for row in store.list_work_orders(task_id)]
    if any(work.status in (statuses.PENDING, statuses.RUNNING) for work in orders):
        return None
    env_state = environment_for(store, task_id)
    env_not_ready = bool(
        isinstance(env_state, dict)
        and not lead_managed(env_state)
        and (env_state.get('status') in ('blocked', 'static_only', 'failed')
             or env_state.get('needs_reverify'))
    )
    eligible_wait_ids = {
        row['work_order_id'] for row in repair_candidates(store, task_id, evidence=evidence)
        if row.get('accepted_candidates')
    }
    exploratory = []
    for work in orders:
        if work.status != statuses.WAITING:
            continue
        if is_nonblocking_optional_wait(store, task_id, work, has_report_bundle=has_report):
            continue
        if work.waiting_for == RUNTIME_PREREQUISITE_WAIT:
            if work.work_order_id in eligible_wait_ids:
                return None  # An eligible repair candidate exists; Lead must assess it first.
            exploratory.append(work)
            continue
        if (work.waiting_for == 'dependency'
                and work.expert_id == 'dynamic_prober'
                and not work.exit_review_for
                and work.attempts == 0
                and not work.depends_on
                and env_not_ready):
            exploratory.append(work)
            continue
        return None  # Hard wait (external_input, host_control, prerequisite, format, exit_gate).
    return exploratory


def _can_arbitrate_exploratory_waits(store, task_id, *, evidence=None, require_report: bool = True):
    """Narrow gate: allow read-only host:goal_verification when formal report is reviewed
    (or pre-report admission to host:closure_report when require_report=False), Lead recommended
    stop (without rejection), no pending/running/hard_wait exists, and only unresolvable
    exploratory waits remain."""
    plan = latest_plan(store, task_id)
    if not (plan and plan.get('stop_recommendation') and not plan.get('rejected')):
        return False
    if any(row.record.task_id == task_id for row in store.list_inflight_sessions()):
        return False
    exploratory = _exploratory_runtime_wait_orders(
        store, task_id, evidence=evidence, require_report=require_report,
    )
    return bool(exploratory)


def _close_exploratory_waits_on_goal_verified(store, ids, task_id, goal_wo_id, goal_del_id, *, evidence=None):
    """Inside the goal_verified transaction, atomically settle remaining exploratory waiting
    branches to CANCELLED (preserving unresolved coverage; never marking criteria met)."""
    exploratory = _exploratory_runtime_wait_orders(store, task_id, evidence=evidence)
    if not exploratory:
        return
    for work in exploratory:
        stored = store.load_work_order(work.work_order_id)
        if stored is None or stored.record.status != statuses.WAITING:
            continue
        wait_kind = stored.record.waiting_for or 'runtime_prerequisite_gap'
        reason = (
            f'Exploratory {wait_kind} wait closed after independent original-Goal '
            f'verification ({goal_wo_id}/{goal_del_id}); branch criteria remain unresolved.'
        )
        updated = replace(
            stored.record,
            status=statuses.CANCELLED,
            waiting_for='',
            wait_reason=reason,
            wait_generation=None,
        )
        store.save_work_order(Stored(updated, stored.revision))
        store.append_event(ids.mint('evt'), {
            'kind': 'exploratory_wait_closed_on_goal_verified',
            'task_id': task_id,
            'work_order_id': work.work_order_id,
            'goal_verification_work_order_id': goal_wo_id,
            'goal_verification_delivery_id': goal_del_id,
            'reason': reason,
            'criteria_marked_met': False,
            'simulation': True,
        })


def goal_summary(store, task_id):
    from plumb.workflow.conductor import goal

    task = store.load_task(task_id).record
    if not task.goal_criteria:
        return None
    request = goal._latest_request(store, task_id)
    deliveries = store.list_deliveries_for_work_order(request['work_order_id']) if request else []
    delivery = deliveries[-1] if deliveries else None
    output = _validated_output(delivery)
    work = store.load_work_order(request['work_order_id']).record if request else None
    valid = bool(delivery and _assessment_valid(work, delivery, request))
    current = bool(request and _current(store, task_id, request))
    rows = {row['criterion_id']: row for row in output.get('goal_coverage', ())}
    coverage = [{'criterion_id': item,
        'verdict': rows.get(item, {}).get('verdict', 'unresolved') if valid and current else 'unresolved',
        'evidence_ref': rows.get(item, {}).get('evidence_ref', [])} for item in task.goal_criteria]
    verified = task.status == statuses.COMPLETED and bool(goal._events(store, task_id, goal.VERIFIED))
    submitted = delivery.get('output') if delivery else None
    return {'criteria': list(task.goal_criteria), 'verified': verified,
        'verification_work_order_id': request['work_order_id'] if request else None,
        'verification_delivery_id': delivery['delivery_id'] if delivery else None,
        'verification_disposition': delivery['disposition'] if delivery else None,
        'assessment_status': ('valid' if valid else 'invalid') if delivery else 'pending',
        'assessment_current': current,
        'author_coverage': submitted.get('goal_coverage', []) if isinstance(submitted, dict) else [],
        'verification_checks': delivery.get('checks', []) if delivery else [],
        'coverage': coverage, 'open_criteria': [row for row in coverage if row['verdict'] != 'met'],
        'feedback': _current_feedback(store, task_id, delivery) if not verified else None}


def _current_feedback(store, task_id, delivery):
    from plumb.kernel.store import list_task_events

    events = list_task_events(store, task_id, kinds=('recovery', RESULT))
    feedback = None
    for event in events:
        if event.get('kind') == 'recovery' and event.get('resumed'):
            feedback = None
        elif event.get('kind') == RESULT:
            feedback = event['reason']
    return feedback or (delivery['reason'] if delivery else None)


def _validated_output(delivery):
    return delivery['output'] if delivery and delivery['disposition'] in ('accepted', 'partial') else {}


def raw_inputs(store, task_id, *, version=2):
    from plumb.kernel.limited_report import family_ids
    from plumb.workflow.conductor import goal

    adaptive = lead_managed(environment_for(store, task_id))
    verification_ids = {row['work_order_id'] for row in goal._events(store, task_id, REQUESTED)} | family_ids(store, task_id)
    host_refs = {row['evidence_id'] for row in goal._events(store, task_id, 'host_tool')
                 if row['tool'].startswith('plumb_lab_') or row['tool'] == 'plumb_docs_read'}
    if adaptive:
        host_refs.update(_diagnostic_originals(store, task_id))
    refs = set()
    for item in store.list_work_orders(task_id):
        work = item.record
        if (work.exit_review_for or work.work_order_id in verification_ids or work.status != statuses.COMPLETED
                or goal._is_environment_work(work)):
            continue
        deliveries = store.list_deliveries_for_work_order(work.work_order_id)
        if not deliveries or deliveries[-1]['disposition'] != 'accepted':
            continue
        refs.update(_delivery_inputs(work, deliveries[-1], host_refs, adaptive, version=version))
    return tuple(sorted(refs))


def _delivery_inputs(work, delivery, host_refs, adaptive, *, version=2):
    output = delivery.get('output') or {}
    artifacts = {row['artifact_ref'] for row in delivery.get('artifacts', ())
                 if isinstance(row, dict) and row.get('artifact_ref')}
    artifacts.update(ref for ref in output.get('artifact_refs', ()) if isinstance(ref, str) and ref)
    originals = {*work.inputs, *artifacts,
        *(row['evidence_id'] for row in output.get('evidence_produced', ())
          if isinstance(row, dict) and row.get('evidence_id'))}
    if adaptive or work.research_stage.startswith('lab:'):
        originals.update(host_refs)
    cited = {ref for row in output.get('goal_coverage', ()) if isinstance(row, dict)
             for ref in row.get('evidence_ref', ()) if isinstance(ref, str) and ref}
    if version >= 2:
        originals.update(work.dependency_inputs)
        originals.update(host_refs)
        extra = {ref for row in output.get('exit_gate_coverage', ()) for ref in row.get('evidence_refs', ())}
        extra.update(ref for row in delivery.get('artifacts', ()) for ref in row.get('evidence_refs', ()))
        originals.update(extra)
        cited.update(extra)
    # Accepted files remain explicit submissions, not proof of their own conclusions.
    return (originals & cited) | artifacts


def _diagnostic_originals(store, task_id):
    from plumb.contracts.prerequisite import DIAGNOSTICS

    refs = set()
    for _, call, _ in store._repo.list_collection('host_tool_calls', task_id=task_id):
        if (call['name'] not in ('plumb_prerequisite_execute', 'plumb_prerequisite_request')
                or call['status'] != 'finished'
                or call.get('reused_from')):
            continue
        result = call.get('result', {})
        # A request is raw diagnostic evidence only when the referenced fixed action
        # completed. Historical queued requests prove no observation.
        if call['name'] == 'plumb_prerequisite_request' and (
                result.get('status') != 'succeeded' or result.get('fixed_action_completed') is not True):
            continue
        if (result.get('prerequisite', {}).get('action_kind') in DIAGNOSTICS
                and result.get('host_observation_id')):
            refs.add(result['host_observation_id'])
    return refs
