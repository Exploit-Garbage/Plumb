"""Lead protocol repair uses the same durable two-call limit and isolated executor lane."""

from types import SimpleNamespace
from copy import deepcopy
import json

from plumb.contracts.plan import FULL_PROPOSAL_SCHEMA, PLAN_OUTPUT_SCHEMA, _input_assessments, plan_defaults
from plumb.kernel.delivery_validation import schema_problems
from plumb.kernel.format_recovery import (FORMATS, claim_format_session, record_format_failure,
    finish_format)
from plumb.workflow.conductor.lead_preservation import lead_repair_content_problem
from plumb.workflow.conductor.leader_inputs import assessment_problem


def latest_lead_format(store, task_id):
    rows = [row for _, row, _ in store._repo.list_collection(FORMATS, task_id=task_id)
            if row.get('role') == 'lead']
    return max(rows, key=lambda row: row['delivery_round']) if rows else None


def lead_schema(session, *, compatibility=False, input_ids=(), review_only=False,
                input_resolutions_allowed=False, repair_resolutions_allowed=False, roster=None,
                planning_choices=None):
    schema = deepcopy(PLAN_OUTPUT_SCHEMA)
    _reform_schema(schema, session, compatibility, review_only)
    if not compatibility:
        _proposal_generation_schema(schema, session, roster)
    # Existing v2 repairs predate the index field; they must retain their frozen wire contract.
    if session.delivery_contract_version < 3:
        schema['required'].remove('materials_index')
    # Invalid rechecks need domain feedback, not a format-only repair that freezes their meaning.
    if not compatibility and (review_only or not input_resolutions_allowed):
        schema['properties']['input_resolutions']['maxItems'] = 0
    if not compatibility and (review_only or not repair_resolutions_allowed):
        schema['properties']['repair_resolutions']['maxItems'] = 0
        if 'runtime_gap_resolutions' in schema['properties']:
            schema['properties']['runtime_gap_resolutions']['maxItems'] = 0
    if input_ids:
        schema['properties']['input_assessments']['items']['properties']['input_id']['enum'] = list(input_ids)
    else:
        schema['required'].remove('input_assessments')
        if not compatibility:
            schema['properties'].pop('input_assessments')
    if review_only:
        schema['properties']['gap_assignments']['maxItems'] = 0
        schema['properties']['next_work_orders']['maxItems'] = 0
        schema['properties']['stop_recommendation']['enum'] = [False]
        if input_ids:
            schema['properties']['input_assessments']['items']['properties']['disposition']['enum'] = [
                'deferred', 'rejected']
    if session.delivery_contract_version >= 2:
        if session.delivery_contract_version >= 5 and not compatibility:
            from plumb.contracts.planning_actions import action_schema

            return action_schema(schema, choices=planning_choices)
        return schema
    schema['required'].remove('input_resolutions')
    schema['required'].remove('repair_resolutions')
    schema['required'].remove('gap_assignments')
    if not compatibility:
        schema['properties'].pop('input_resolutions')
        schema['properties'].pop('repair_resolutions')
        schema['properties'].pop('gap_assignments')
    proposal = deepcopy(FULL_PROPOSAL_SCHEMA)
    schema['properties']['next_work_orders']['items'] = proposal
    for name in ('replacement_of', 'replacement_reason', 'rebind_dependents',
                 'material_requirements', 'production_kind'):
        if name in proposal['required']:
            proposal['required'].remove(name)
        if not compatibility:
            proposal['properties'].pop(name, None)
    return schema


def _proposal_generation_schema(schema, session, roster):
    full = schema['properties']['next_work_orders']['items']['anyOf'][0]['properties']
    if roster is not None:
        # Empty IDs remain valid placeholders for frozen full references.
        full['profile_id']['enum'] = ['', *roster]
    if session.delivery_contract_version >= 4:
        full['material_requirements']['items']['required'].append('access')


def _reform_schema(schema, session, compatibility, review_only):
    for name in ('environment_responsibilities', 'runtime_gap_resolutions'):
        if session.delivery_contract_version < 4:
            schema['required'].remove(name)
            if not compatibility:
                schema['properties'].pop(name)
        if review_only and name in schema['properties']:
            schema['properties'][name]['maxItems'] = 0


def lead_format_block(store, task_id):
    state = latest_lead_format(store, task_id)
    if state and state['state'] in ('running', 'exhausted'):
        return state
    return None


def blocked_input_review(store, task_id):
    from plumb.workflow.conductor.plan_correction import current_correction

    correction = current_correction(store, task_id)
    if correction and correction['state'] == 'exhausted' and (
            correction.get('planning_input_ids') or correction.get('review_only')):
        return correction
    state = latest_lead_format(store, task_id)
    return state if state and state['state'] == 'exhausted' and (
        state.get('planning_input_ids') or state.get('review_only')) else None


def lead_session_fields(store, task_id, identifier):
    state = latest_lead_format(store, task_id)
    if state and state['state'] in ('pending', 'running', 'exhausted'):
        work = SimpleNamespace(work_order_id=state['work_order_id'])
        return {'work_order_id': state['work_order_id'], **claim_format_session(store, work, identifier)}
    sessions = store._repo.list_collection('sessions', task_id=task_id)
    number = max((row.get('delivery_round', 0) for _, row, _ in sessions if row['role'] == 'lead'), default=0) + 1
    from plumb.workflow.conductor.planning_protocol import protocol_version

    return {'work_order_id': identifier, 'logical_delivery_id': identifier,
            'delivery_round': number, 'delivery_contract_version': protocol_version(store, task_id)}


def compact_plan_diagnostics(problems):
    """Drop bloated anyOf alternative matrices when concrete leaf errors are already present."""
    if not problems:
        return []
    concrete = [row for row in problems if isinstance(row, dict) and row.get('code') != 'anyOf']
    compacted = []
    for row in problems:
        if not isinstance(row, dict) or row.get('code') != 'anyOf':
            compacted.append(row)
            continue
        path = str(row.get('path', ''))
        has_leaf = any(
            item.get('path') == path or str(item.get('path', '')).startswith((path + '.', path + '['))
            for item in concrete
        )
        if has_leaf:
            continue
        alternatives = row.get('alternatives') or ()
        nearest = min((branch for branch in alternatives if isinstance(branch, list)), key=len, default=())
        if nearest:
            compacted.extend(nearest)
        else:
            compacted.append({'path': path, 'code': 'anyOf'})
    return compacted


def judge_lead_format(store, evidence, session, result, *, note_count=0, input_ids=(), review_only=False,
                      allow_block=True):
    if result.stop_reason:
        return None
    from plumb.contracts.planning_actions import action_defaults

    defaults = action_defaults if session.delivery_contract_version >= 5 else plan_defaults
    normalized = None if result.output_error else defaults(result.output)
    problems = _protocol_diagnostics(session, result, normalized, input_ids, review_only)
    if not problems:
        problems = _assessment_diagnostics(normalized, input_ids, review_only)
    if problems:
        compact = compact_plan_diagnostics(problems)
        # Any valid JSON plan that still fails schema/assessment after plan_defaults cannot be
        # repaired by content-preserving format repair (deleting unknown keys or inventing
        # substantive fields violates preservation). Route directly to bounded replanning with
        # concise leaf diagnostics instead of toxic anyOf alternative noise.
        if (not session.repair_of_session_id and not result.output_error
                and isinstance(result.output, dict) and result.output):
            return {'reason': 'Planning protocol rejected: ' + json.dumps(compact, ensure_ascii=False),
                    'format_error': False, 'state': 'content_rejected', 'replan': True,
                    'diagnostics': compact}
        state = record_format_failure(store, evidence, session, result, problems)
        _remember_input_snapshot(store, session, state, note_count, input_ids, review_only)
        if state['state'] in ('content_rejected', 'contract_rejected'):
            is_unrecoverable = (
                state['state'] == 'content_rejected'
                and state['reason'].startswith('protocol_content_unrecoverable:')
            )
            reason = state['reason']
            if is_unrecoverable and result.output_error and result.output_error not in reason:
                reason = f'{reason} Parse error: {result.output_error}'
            if input_ids or review_only:
                if is_unrecoverable and not allow_block:
                    return {'reason': reason, 'format_error': False,
                            'state': state['state'], 'malformed_model_output': True,
                            'diagnostics': problems}
                exhausted_reason = _exhaust_input_review(store, session, reason)
                return {'reason': exhausted_reason, 'format_error': False, 'state': 'exhausted',
                        **({'malformed_model_output': True} if is_unrecoverable else {})}
            # An unrecoverable original still contains planning effort, but its malformed syntax
            # cannot be safely repaired without possibly changing values. Route to bounded
            # clean-thread Lead execution retry rather than halting the task on a single turn.
            if is_unrecoverable:
                return {'reason': reason, 'format_error': False,
                        'state': state['state'], 'malformed_model_output': True,
                        'diagnostics': problems}
            return {'reason': state['reason'], 'format_error': False, 'state': state['state']}
        if state['state'] == 'exhausted':
            if not allow_block:
                return {'reason': state['reason'], 'format_error': False,
                        'state': 'exhausted', 'malformed_model_output': True,
                        'diagnostics': problems}
            return {'reason': state['reason'], 'format_error': True, 'state': 'exhausted',
                    'malformed_model_output': True, 'diagnostics': problems}
        return {'reason': state['reason'], 'format_error': True, 'state': state['state']}
    problem = lead_repair_content_problem(evidence, session, result, store=store)
    finish_format(store, session, content_problem=problem)
    if problem:
        if input_ids or review_only:
            if not allow_block:
                return {'reason': problem, 'format_error': False, 'state': 'content_rejected',
                        'malformed_model_output': True}
            problem = _exhaust_input_review(store, session, problem)
            return {'reason': problem, 'format_error': False, 'state': 'exhausted',
                    'malformed_model_output': True}
        return {'reason': problem, 'format_error': False, 'state': 'content_rejected',
                'malformed_model_output': True}
    return None


def _protocol_diagnostics(session, result, normalized, input_ids, review_only):
    if result.output_error:
        return [{'path': '$', 'code': 'json_syntax', 'message': result.output_error}]
    schema = lead_schema(session, compatibility=True, input_ids=input_ids, review_only=review_only)
    if session.delivery_contract_version >= 5:
        from plumb.contracts.planning_actions import envelope_schema

        schema = envelope_schema(schema)
    return schema_problems(normalized, schema)


def reject_input_assessment(store, evidence, session, result, reason, *, note_count=0, input_ids=(),
                            review_only=False):
    state = record_format_failure(store, evidence, session, result,
        [{'path': '$', 'code': 'content_rejected', 'message': reason}])
    _remember_input_snapshot(store, session, state, note_count, input_ids, review_only)
    return _exhaust_input_review(store, session, reason)


def _remember_input_snapshot(store, session, state, note_count, input_ids, review_only):
    if session.repair_of_session_id or 'planning_note_count' in state:
        return
    current, revision = store._repo.load(FORMATS, state['logical_delivery_id'])
    store._repo.save(FORMATS, state['logical_delivery_id'],
                    {**current, 'planning_note_count': note_count,
                     'planning_input_ids': list(input_ids), 'review_only': review_only}, revision)


def _assessment_diagnostics(output, input_ids, review_only):
    if not input_ids and not review_only and not output.get('input_assessments'):
        return []
    try:
        # A malformed recheck or proposal must not be mislabeled as an advice assessment error.
        assessment = SimpleNamespace(input_assessments=_input_assessments(output.get('input_assessments', ())),
                                     next_work_orders=output['next_work_orders'],
                                     stop_recommendation=output['stop_recommendation'])
        problem = assessment_problem(assessment, input_ids, review_only=review_only)
    except (KeyError, TypeError, ValueError) as error:
        problem = str(error)
    return [{'path': '$.input_assessments', 'code': 'input_assessment', 'message': problem}] if problem else []


def _exhaust_input_review(store, session, problem):
    # A new research turn must not endlessly invent the assessment that isolated repair could not preserve.
    identifier = session.logical_delivery_id or session.session_id
    state, revision = store._repo.load(FORMATS, identifier)
    reason = 'protocol_blocked: Leader input assessment could not be repaired. ' + problem
    store._repo.save(FORMATS, identifier, {**state, 'state': 'exhausted', 'reason': reason}, revision)
    return reason
