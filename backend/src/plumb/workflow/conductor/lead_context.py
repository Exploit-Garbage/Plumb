"""Compose the Lead's historical view with provenance and no artificial context budget."""

import json
from collections import Counter

from plumb.context import accepted_records, select_records
from plumb.kernel.delivery_feedback import delivery_feedback
from plumb.kernel.impact_basis import operator_notes
from plumb.kernel.research_admission import research_admission_waits
from plumb.kernel.store import list_task_events
from plumb.workflow.conductor.coverage import open_criteria
from plumb.contracts.environment import work_purpose
from plumb.workflow.conductor.leader_inputs import pending_leader_inputs
from plumb.contracts.deployment_handoff import accepted_carrier_claims

_HISTORY_RULE = (
    'history_policy: These are historical context projections, not a complete reading of original evidence. '
    'Originals remain on disk. You have no file tools: dispatch an expert to search this task\'s '
    'context/index.jsonl and delivery records for accepted details; context/task-state.json holds '
    'task status, gaps, goal feedback and stage metadata. Then check original evidence. '
    'Historical context grants no additional read, network or execution authority.'
)


def history_lines(store, task_id, *, notes=None, evidence=None):
    task = store.load_task(task_id).record
    notes = operator_notes(store, task_id) if notes is None else notes
    query = '\n'.join((task.goal, *task.goal_criteria, *(notes[-1:])))
    records = _history_records(store, task_id, evidence=evidence)
    overview = 'history_overview: ' + json.dumps(_overview(records), ensure_ascii=False)
    packet = select_records(records, query)
    return (_HISTORY_RULE, overview, 'history_context: ' + json.dumps(packet, ensure_ascii=False))


_MAX_GOAL_CHARS = 240
_MAX_REASON_CHARS = 240
_MAX_OPEN_ITEMS = 5
_MAX_STRUCTURED_OPEN_ITEMS = 5
_MAX_OPEN_ITEM_CHARS = 160
_STRUCTURED_OPEN_ITEM_PREFIXES = (
    'handoff_exposure',
    'observed_surface_signals',
    'prerequisite_handoff',
)


def _clip_text(value, limit: int) -> str:
    text = str(value or '')
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + '…'


def _is_structured_open_item(item) -> bool:
    if isinstance(item, dict):
        return True
    if isinstance(item, str):
        return item.lstrip().startswith(_STRUCTURED_OPEN_ITEM_PREFIXES)
    return False


def _compact_open_items(items) -> list:
    # Always preserve structured handoff items (dicts and handoff_exposure / observed_surface_signals /
    # prerequisite_handoff prefixed strings) ahead of plain prose bullets while bounding total
    # open_items to _MAX_OPEN_ITEMS (<= 5).
    raw_list = list(items or ())
    structured = [it for it in raw_list if _is_structured_open_item(it)][:_MAX_STRUCTURED_OPEN_ITEMS]
    remaining_prose_slots = max(0, _MAX_OPEN_ITEMS - len(structured))
    prose = [it for it in raw_list if not _is_structured_open_item(it)][:remaining_prose_slots]
    out = []
    for item in [*structured, *prose]:
        if isinstance(item, str):
            out.append(_clip_text(item, _MAX_OPEN_ITEM_CHARS))
        elif isinstance(item, dict):
            compact = {
                k: (_clip_text(v, _MAX_OPEN_ITEM_CHARS) if isinstance(v, str) else v)
                for k, v in list(item.items())[:6]
            }
            out.append(compact)
        else:
            out.append(_clip_text(item, _MAX_OPEN_ITEM_CHARS))
    return out


def _compact_diagnostics(diagnostics):
    if not isinstance(diagnostics, dict):
        return diagnostics
    out = dict(diagnostics)
    if 'reason' in out and isinstance(out['reason'], str):
        out['reason'] = _clip_text(out['reason'], _MAX_REASON_CHARS)
    return out


def _blocked_prereqs_by_consumer(store, task_id: str) -> dict[str, list[dict]]:
    from plumb.contracts.prerequisite import COLLECTION

    grouped: dict[str, list[dict]] = {}
    if not hasattr(store, '_repo'):
        return grouped
    for pid, row, _rev in store._repo.list_collection(COLLECTION, task_id=task_id):
        if (not isinstance(row, dict) or row.get('superseded_by')
                or row.get('status') != 'blocked'):
            continue
        cid = str(row.get('consumer_work_order_id') or '').strip()
        if not cid:
            continue
        grouped.setdefault(cid, []).append({
            'request_id': str(row.get('request_id') or pid),
            'action_kind': row.get('action_kind', ''),
            'blocker_code': row.get('blocker_code', ''),
            'blocker_scope': row.get('blocker_scope', ''),
            'repairable_by_expert': bool(row.get('repairable_by_expert', True)),
            'optional_for_degraded_progress': bool(row.get('optional_for_degraded_progress', False)),
            'resume_condition': _clip_text(row.get('resume_condition', ''), 160),
        })
    return grouped


def _work_prerequisite_projection(
    store,
    task_id: str,
    work,
    *,
    prereqs_by_consumer: dict[str, list[dict]] | None = None,
    pending_ext: dict | None = None,
) -> dict:
    from plumb.kernel.external_input import (
        SCOPE_CONTROLLER_CONFIG_OPTIONAL,
        pending_requests,
        work_external_input_scope,
    )

    projection: dict = {}
    by_consumer = (
        prereqs_by_consumer
        if prereqs_by_consumer is not None
        else _blocked_prereqs_by_consumer(store, task_id)
    )
    blocked_prereqs = by_consumer.get(work.work_order_id)
    if blocked_prereqs:
        projection['blocked_prerequisites'] = list(blocked_prereqs)
    if work.status == 'waiting' and work.waiting_for == 'external_input':
        ext_map = pending_ext if pending_ext is not None else pending_requests(store, task_id)
        if work.work_order_id in ext_map:
            scope_info = work_external_input_scope(store, task_id, work.work_order_id)
            projection['external_input_dependency_scope'] = scope_info['dependency_scope']
            if scope_info.get('linked_prerequisite_ids'):
                projection['linked_prerequisite_ids'] = list(scope_info['linked_prerequisite_ids'])
            if scope_info.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL:
                projection['lead_action'] = 'dispatch_ready_branches_or_replace_for_fallback_do_not_reuse'
            else:
                projection['lead_action'] = 'await_external_input_do_not_reuse_dispatch_other_branches'
    return projection


def work_state_line(store, task_id):
    from plumb.kernel.external_input import pending_requests
    from plumb.kernel.work_replacement import replacements

    latest = store.latest_deliveries_for_task(task_id)
    admission = {row['work_order_id']: row['admission']
                 for row in research_admission_waits(store, task_id, include_paused=True)}
    replaced_sources = set(replacements(store, task_id))
    prereqs_by_consumer = _blocked_prereqs_by_consumer(store, task_id)
    pending_ext = pending_requests(store, task_id)
    rows = []
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if work.status not in ('pending', 'running', 'waiting', 'blocked', 'paused'):
            continue
        # Hide superseded BLOCKED dead orders that already have a replacement successor.
        if work.status == 'blocked' and work.work_order_id in replaced_sources:
            continue
        delivery = latest.get(work.work_order_id)
        output = (delivery['output'] if delivery and delivery['disposition'] in ('accepted', 'partial')
                  else {})
        # A running audit supersedes the previous rejection as actionable feedback.
        diagnostics = None if work.waiting_for == 'exit_gate_review' else _compact_diagnostics(
            delivery_feedback(delivery, compact_reason=True)
        )
        fault_fields = _execution_fault_projection(store, work, replaced_sources)
        prereq_fields = _work_prerequisite_projection(
            store, task_id, work,
            prereqs_by_consumer=prereqs_by_consumer,
            pending_ext=pending_ext,
        )
        if 'lead_action' in fault_fields:
            prereq_fields.pop('lead_action', None)
        raw_wait_reason = work.wait_reason or admission.get(work.work_order_id, {}).get('reason', '')
        raw_feedback = (work.wait_reason if work.waiting_for == 'exit_gate_review'
                        else diagnostics['reason'] if diagnostics else '')
        rows.append({'work_order_id': work.work_order_id, 'expert_id': work.expert_id,
                     'reuse': {'work_order_id': work.work_order_id}, 'contract_projection_complete': False,
                     'profile_id': work.expert_id,
                     'goal': _clip_text(work.goal, _MAX_GOAL_CHARS),
                     'status': work.status, 'priority': work.priority,
                     'acceptance': [_clip_text(c, 200) for c in work.acceptance],
                     'targets': list(work.targets),
                     'operation': work.operation, 'purpose': work_purpose(work),
                     'attempts': work.attempts,
                     'stage': work.research_stage, 'waiting_for': work.waiting_for,
                     'depends_on': list(work.depends_on),
                     'material_dependencies': list(work.material_dependencies),
                     'replacement_of': work.replacement_of,
                     'replacement_reason': _clip_text(work.replacement_reason, 200),
                     'material_requirements': list(work.material_requirements),
                     'dependency_kinds': _dependency_kinds(work),
                     'production_kind': work.production_kind,
                     'wait_reason': _clip_text(raw_wait_reason, _MAX_REASON_CHARS),
                     'admission': admission.get(work.work_order_id),
                     'feedback': _clip_text(raw_feedback, _MAX_REASON_CHARS),
                     'latest_delivery': diagnostics,
                     'open_items': _compact_open_items(output.get('open_items', [])),
                     **fault_fields,
                     **prereq_fields,
                     **({'static_audit_contract': _static_audit_contract(work)}
                        if _static_audit_contract(work) else {})})
    return 'current_work: ' + json.dumps(rows, ensure_ascii=False)


def _execution_fault_projection(store, work, replaced_sources):
    from plumb.kernel.replacement_failures import cleanup_problem, current_failure

    failure = current_failure(store, work)
    if not failure:
        return {}
    problem = cleanup_problem(store, failure)
    cleaned = problem == ''
    if work.status == 'pending' and failure.get('retry_at') is not None:
        retry_status = 'scheduled'
        lead_action = 'await_automatic_retry_do_not_replace_or_duplicate'
    elif not cleaned:
        retry_status = 'cleanup_pending'
        lead_action = 'await_operator_continue_do_not_replace_or_reuse'
    elif work.work_order_id in replaced_sources:
        retry_status = 'replaced'
        lead_action = 'superseded_by_replacement_do_not_replace_again'
    else:
        retry_status = ('exhausted' if (
            failure.get('retryable_startup') or failure.get('retryable_transport')
            or failure.get('retryable_rate_limit') or failure.get('retryable_protocol_timeout')
        ) else 'blocked')
        lead_action = ('await_host_review_recovery' if work.exit_review_for
                       else 'replace_with_frozen_contract_once')
    return {
        'unresolved_execution_fault': work.work_order_id not in replaced_sources,
        'lead_action': lead_action,
        'execution_fault': {
            'session_id': failure['session_id'],
            'phase': failure.get('phase'),
            'error_kind': failure.get('error_kind'),
            'cleanup_confirmed': cleaned,
            'cleanup_problem': problem,
            'retry_state': retry_status,
            'retry_at': failure.get('retry_at'),
            'lead_action': lead_action,
        },
    }


def _static_audit_contract(work):
    static_audit = work.artifact_contract.get('static_audit', {})
    if not static_audit.get('schema'):
        return {}
    coverage = static_audit.get('coverage_policy') or {
        'version': 1, 'unit': 'interface_identity', 'required_sub_item_ids': []}
    ids = list(coverage.get('required_sub_item_ids', ()))
    anchors = static_audit.get('assigned_baseline_identities', ())
    projected = {
        'coverage_unit': coverage.get('unit'),
        'required_sub_item_ids': ids,
        'required_sub_item_count': len(ids),
        'assigned_baseline_identities': list(anchors),
        'assigned_baseline_identity_count': len(anchors),
        'provenance_anchor_role': static_audit.get('provenance_anchor_role', ''),
        'materials_index_ref': static_audit.get('materials_index_ref', ''),
    }
    if static_audit.get('contract_rebase'):
        projected['contract_rebase_kind'] = static_audit['contract_rebase'].get('kind')
    return {key: value for key, value in projected.items() if value != ''}


def _dependency_kinds(work):
    return ([{'kind': 'accepted_delivery', 'work_order_id': identifier} for identifier in work.depends_on]
            + [{'kind': 'direct_original' if row.get('access') == 'direct' else 'prepared_material',
                'source_scope': row['source_scope'], 'representation': row['representation'],
                'access': row.get('access', 'legacy'), 'request_id': row['request_id'],
                'source_refs': row['source_refs'], 'criterion_ids': row['criterion_ids']}
               for row in work.material_requirements])


def has_unplanned_notes(store, task_id):
    # An expert's delivery ACK or a review_only deferral cannot stand in for a real Lead plan.
    plan_events = list_task_events(store, task_id, kinds=('plan',))
    plans = [row for row in plan_events
             if row.get('kind') == 'plan' and not row.get('review_only')]
    seen = plans[-1].get('operator_note_count', 0) if plans else 0
    return len(operator_notes(store, task_id)) > seen or bool(pending_leader_inputs(store, task_id))


def _history_records(store, task_id, *, evidence=None):
    _HISTORY_KINDS = (
        'host_tool', 'product_research_registered', 'product_research_stage',
        'goal_verification_result', 'goal_no_action', 'goal_blocked', 'recovery',
    )
    events = list_task_events(store, task_id, kinds=_HISTORY_KINDS)
    records = [*_artifact_records(events), *_progress_records(events), *_gap_records(store, task_id)]
    records.extend({**row, 'record_id': row['delivery_id'], 'kind': 'accepted_delivery_projection',
                    'carrier_claims': accepted_carrier_claims(row, evidence)}
                   for row in accepted_records(store, task_id, events=events))
    # Keep each history channel represented before filling the remaining room by relevance.
    latest = {row['kind']: index for index, row in enumerate(records)}
    records = [{**row, 'priority': index == latest[row['kind']]} for index, row in enumerate(records)]
    current = _current_goal_events(events)
    records.extend(_verification_records(current))
    feedback = [(index, row) for index, row in enumerate(current)
                if row.get('kind') in ('goal_no_action', 'goal_blocked')]
    if feedback:
        index, row = feedback[-1]
        records.append({'record_id': f'goal-feedback-{index}', 'kind': 'goal_feedback',
                        'stage': 'goal_verification', 'summary': row['reason'], 'priority': True})
    return records


def _current_goal_events(events):
    # A resumed goal starts a new attempt; old blockers stay searchable as history, not advice
    # for the current planner to repeat after the operator supplied the missing material.
    start = max((index + 1 for index, row in enumerate(events)
                 if row.get('kind') == 'recovery' and row.get('resumed')), default=0)
    return events[start:]


def _artifact_records(events):
    registration = next((row for row in events if row.get('kind') == 'product_research_registered'), None)
    if registration is None:
        return []
    return [{'record_id': item['artifact_id'], 'kind': 'artifact_metadata', 'stage': 'import',
             'targets': [item['path']], 'evidence_refs': [item['evidence_id']],
             'summary': json.dumps({key: item.get(key) for key in
                                    ('artifact_type', 'version', 'encoding')}, ensure_ascii=False)}
            for item in registration['manifest']['artifacts']]


def _progress_records(events):
    return [{'record_id': f'stage-{row["index"]}', 'kind': 'research_progress', 'stage': row['stage'],
             'summary': f'cycle={row["cycle"]}; status={row["status"]}',
             'open_items': row.get('open_items', [])}
            for row in events if row.get('kind') == 'product_research_stage']


def _gap_records(store, task_id):
    return [{'record_id': f'gap-{index}', 'kind': 'gap', 'work_order_id': row.work_order_id,
             'stage': 'coverage', 'acceptance': [row.criterion_id],
             'summary': f'{row.criterion_id} is {row.verdict} on {row.work_order_id}'}
            for index, row in enumerate(open_criteria(store, task_id))]


def _verification_records(events):
    results = [row for row in events if row.get('kind') == 'goal_verification_result']
    if not results:
        return []
    latest = results[-1]
    return [{'record_id': latest['delivery_id'], 'kind': 'goal_verification_feedback',
             'work_order_id': latest['work_order_id'], 'stage': 'goal_verification', 'priority': True,
             'summary': latest['reason'], 'open_items': latest['open_items'],
             'goal_coverage': latest['coverage']}]


def _overview(records):
    stages = Counter(row.get('stage', '').split(':')[-1] or 'open_research' for row in records)
    selected = sorted(stages.items(), key=lambda item: (-item[1], item[0]))
    return {'total_records': len(records), 'kinds': dict(Counter(row['kind'] for row in records)),
            'stages': dict(selected), 'omitted_stage_groups': len(stages) - len(selected),
            'meaning': 'Counts describe persisted history, not independently verified findings.'}
