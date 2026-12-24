"""Experimental app-server dynamic tools, bound to the current thread and turn."""

import json
import threading
import time

from plumb.contracts.tool_errors import ToolArgumentError
from plumb.executor.base import ExecutorError
from plumb.executor.tool_result_view import model_result
from plumb.context.accounting import tool_result_accounting
from plumb.executor.dialogue_profile import tool_call_allowed
from plumb.executor.lead_tools import names as planning_tool_names
from plumb.executor.codex_environment import executor_environment
from plumb.executor.session_lease import (
    effective_max_tool_calls,
    maybe_extend_session_lease,
    record_lease_progress,
)

MAX_PROTOCOL_FAILURES = 12
SAME_ARGUMENT_FAILURE_LIMIT = 10
EMPTY_ARTIFACT_FAILURE_LIMIT = 11
FINALIZATION_STAGING_TOOLS = frozenset({'plumb_artifact_submit', 'plumb_artifact_submit_batch'})
LOCAL_READONLY_TOOLS = frozenset({'plumb_session_read', 'plumb_docs_read', 'plumb_observations'})
MAX_FINALIZATION_STAGING_CALLS = 16
MAX_EXPERT_READONLY_CALLS = 160
MAX_NORMAL_STAGING_CALLS = 64

_ACTIVE_RUNTIME_LOCAL = threading.local()


def _push_active_runtime(runtime):
    stack = getattr(_ACTIVE_RUNTIME_LOCAL, 'stack', None)
    if stack is None:
        stack = []
        _ACTIVE_RUNTIME_LOCAL.stack = stack
    stack.append(runtime)
    return stack


def _pop_active_runtime(stack):
    if stack:
        stack.pop()


def active_tool_budget_hook():
    """Return ``(remaining_s, is_cutoff_fn, total_budget_s, has_soft_deadline)`` for the current tool thread.

    Allows synchronous host tools (e.g. ``plumb_lab_run``, ``plumb_lab_process``) to clip their
    execution timeout to the owning session's remaining execution-slice budget without coupling
    ``HostTools`` to any concrete executor runtime class.
    """
    stack = getattr(_ACTIVE_RUNTIME_LOCAL, 'stack', None)
    if not stack:
        return None, None, None, False
    runtime = stack[-1]
    soft_deadline = getattr(runtime, 'soft_deadline', None)
    hard_deadline = getattr(runtime, 'deadline', None)
    has_soft = soft_deadline is not None
    effective_deadline = (min(soft_deadline, hard_deadline)
                          if (soft_deadline is not None and hard_deadline is not None)
                          else soft_deadline if soft_deadline is not None
                          else hard_deadline)
    if effective_deadline is None:
        return None, None, None, False
    total_budget = getattr(runtime, 'soft_timeout_s', None) or getattr(runtime.request, 'timeout_s', None)
    remaining = max(0.0, effective_deadline - time.monotonic())

    def _cutoff() -> bool:
        if getattr(runtime, 'cleaning', False):
            return False
        return time.monotonic() >= effective_deadline

    return remaining, _cutoff, total_budget, has_soft


def subprocess_environment(request, *, codex_home=None):
    return executor_environment(request.secret_env_names, codex_home=codex_home)


def _role_allows_tool(request, name):
    if request.tool_profile == 'dialogue':
        return tool_call_allowed(request, name)
    if request.role == 'expert':
        return True
    # Lead decisions use host tools without inheriting the expert's execution grant.
    return (request.role == 'lead' and request.tool_profile == 'lead'
            and name in planning_tool_names()
            and any(tool['name'] == name for tool in request.dynamic_tools))


def answer_tool(runtime, message):
    params = message.get('params', {})
    if not isinstance(params, dict):
        params = {}
    request, state = runtime.request, runtime.state
    permitted_role = _role_allows_tool(request, params.get('tool'))
    valid = (permitted_role and request.call_tool is not None
             and state.turn_id is not None and state.completed is None
             and params.get('threadId') == state.thread_id
             and params.get('turnId') == state.turn_id and not params.get('namespace')
             and isinstance(params.get('callId'), str) and bool(params['callId'])
             and not runtime._cancelled())
    if not valid:
        result = _response(False, {'error': 'Tool call is outside the current authorized turn.'})
        runtime.transport.write({'id': message['id'], 'result': result})
        return
    tool_name = str(params.get('tool') or '')
    max_calls = effective_max_tool_calls(runtime, request)
    is_finalizing = bool(getattr(runtime, 'finalizing', False))
    is_finalization_only = bool(getattr(request, 'finalization_only', False))
    is_finalization_staging = (
        request.role == 'expert'
        and tool_name in FINALIZATION_STAGING_TOOLS
    )
    is_local_readonly = (
        request.role == 'expert'
        and not is_finalizing
        and not is_finalization_only
        and tool_name in LOCAL_READONLY_TOOLS
    )
    exempt_budget = False
    staging_allowance_exhausted = False
    current_count = int(getattr(runtime, 'tool_calls_count', 0))
    over_budget = isinstance(max_calls, int) and max_calls > 0 and (current_count + 1) > max_calls
    if over_budget and maybe_extend_session_lease(runtime, trigger='tool_budget'):
        max_calls = effective_max_tool_calls(runtime, request)
        over_budget = isinstance(max_calls, int) and max_calls > 0 and (current_count + 1) > max_calls
    if is_finalization_staging and (over_budget or is_finalizing):
        used_staging = int(getattr(runtime, 'finalization_staging_calls', 0))
        if used_staging < MAX_FINALIZATION_STAGING_CALLS:
            runtime.finalization_staging_calls = used_staging + 1
            exempt_budget = True
        else:
            staging_allowance_exhausted = True
    elif is_finalization_staging and not is_finalization_only:
        used_normal_staging = int(getattr(runtime, 'normal_staging_calls', 0))
        if used_normal_staging < MAX_NORMAL_STAGING_CALLS:
            runtime.normal_staging_calls = used_normal_staging + 1
            exempt_budget = True
    elif is_local_readonly and not over_budget:
        used_readonly = int(getattr(runtime, 'readonly_tool_calls_count', 0))
        if used_readonly < MAX_EXPERT_READONLY_CALLS:
            runtime.readonly_tool_calls_count = used_readonly + 1
            exempt_budget = True
    counted_tool_call = not exempt_budget and not (staging_allowance_exhausted and is_finalizing)
    if counted_tool_call:
        runtime.tool_calls_count = current_count + 1
    if staging_allowance_exhausted and is_finalizing:
        soft_output = {
            'status': 'tool_budget_exhausted',
            'error': (
                f'Finalization staging allowance ({MAX_FINALIZATION_STAGING_CALLS} calls) is exhausted.'
            ),
            'instruction': (
                'Stop calling tools immediately and emit your final structured Delivery JSON '
                'referencing the artifact_refs already staged. If required deliverables and L0 '
                'checks are satisfied, set status="complete" with concrete open_items for any '
                'unclosed scope; only use status="partial" or "blocked" if required outputs or '
                'core inputs are genuinely missing.'
            ),
        }
        result = _response(False, soft_output)
        try:
            _publish_result(state, params, soft_output, False, soft_output)
        finally:
            runtime.last_turn_activity = time.monotonic()
            runtime.transport.write({'id': message['id'], 'result': result})
        observer = getattr(runtime, '_observe_tool_outcome', None)
        if callable(observer):
            observer(params.get('turnId'), tool_name, params.get('arguments'), soft_output, False)
        return
    if (not exempt_budget
            and isinstance(max_calls, int) and max_calls > 0 and runtime.tool_calls_count > max_calls):
        if runtime.tool_calls_count > max_calls + 6:
            raise ExecutorError(
                f'Session exceeded soft-steer tool call budget ({max_calls}) without finalizing JSON output.',
                diagnostics={'error_kind': 'tool_budget_exceeded', 'tool': params.get('tool')},
            )
        if request.role == 'lead':
            soft_output = {
                'status': 'tool_budget_exhausted',
                'error': 'Planning tool call budget for this turn is exhausted.',
                'instruction': (
                    'Stop calling tools immediately and emit the final plan/v1 JSON object now.'
                ),
            }
        else:
            soft_output = {
                'status': 'tool_budget_exhausted',
                'error': f'Work-order tool call budget ({max_calls}) for this execution slice is exhausted.',
                'instruction': (
                    'Stop calling research tools immediately. Stage any already-written files under '
                    'PLUMB_SESSION_OUT via plumb_artifact_submit_batch or plumb_artifact_submit '
                    f'(up to {MAX_FINALIZATION_STAGING_CALLS} bounded staging calls remain available), '
                    'then emit your final structured Delivery JSON now. If all required deliverables '
                    'and L0 checks are satisfied with real evidence, set status="complete" and list '
                    'any unclosed scope in open_items; only use status="partial" or "blocked" when '
                    'required deliverables or core inputs are genuinely missing.'
                ),
            }
        result = _response(False, soft_output)
        try:
            _publish_result(state, params, soft_output, False, soft_output)
        finally:
            runtime.last_turn_activity = time.monotonic()
            runtime.transport.write({'id': message['id'], 'result': result})
        observer = getattr(runtime, '_observe_tool_outcome', None)
        if callable(observer):
            observer(params.get('turnId'), tool_name, params.get('arguments'), soft_output, False)
        return
    counted_lab_op = False
    if tool_name.startswith('plumb_lab_'):
        counted_lab_op = True
        runtime.lab_op_calls = int(getattr(runtime, 'lab_op_calls', 0)) + 1
        max_lab_ops = getattr(request, 'max_lab_ops', None)
        if isinstance(max_lab_ops, int) and not isinstance(max_lab_ops, bool) and max_lab_ops >= 0 and runtime.lab_op_calls > max_lab_ops:
            if runtime.lab_op_calls > max_lab_ops + 6:
                raise ExecutorError(
                    f'Session exceeded soft-steer lab_op budget ({max_lab_ops}) without finalizing JSON output.',
                    diagnostics={'error_kind': 'lab_op_budget_exceeded', 'tool': params.get('tool')},
                )
            soft_output = {
                'status': 'lab_op_budget_exhausted',
                'error': f'Work-order lab operation budget ({max_lab_ops}) for this execution slice is exhausted.',
                'instruction': (
                    'Stop calling plumb_lab_* tools immediately. Stage any already-written files under '
                    'PLUMB_SESSION_OUT via plumb_artifact_submit_batch or plumb_artifact_submit '
                    f'(up to {MAX_FINALIZATION_STAGING_CALLS} bounded staging calls remain available), '
                    'then emit your final structured Delivery JSON now. If all required deliverables '
                    'and L0 checks are satisfied with real evidence, set status="complete" and list '
                    'any unclosed scope in open_items; only use status="partial" or "blocked" when '
                    'required deliverables or core inputs are genuinely missing.'
                ),
            }
            result = _response(False, soft_output)
            try:
                _publish_result(state, params, soft_output, False, soft_output)
            finally:
                runtime.last_turn_activity = time.monotonic()
                runtime.transport.write({'id': message['id'], 'result': result})
            observer = getattr(runtime, '_observe_tool_outcome', None)
            if callable(observer):
                observer(params.get('turnId'), tool_name, params.get('arguments'), soft_output, False)
            return
    maybe_extend_session_lease(runtime, trigger='proactive_check')
    runtime.in_host_tool_call = True
    budget_stack = _push_active_runtime(runtime)
    try:
        output, success = _call_tool(request, params)
    finally:
        _pop_active_runtime(budget_stack)
        runtime.in_host_tool_call = False
        runtime.last_turn_activity = time.monotonic()
    record_lease_progress(runtime, tool_name, params.get('arguments'), output, success=success)
    view = model_result(params.get('tool'), output, request.tool_result_projection)
    view = _attach_soft_budget_notice(
        runtime,
        request,
        view,
        counted_tool_call=counted_tool_call,
        counted_lab_op=counted_lab_op,
    )
    result = _response(success, view)
    try:
        _publish_result(state, params, output, success, view)
    finally:
        # A publication failure must not strand a completed tool request. It still
        # propagates into the runtime's cleanup instead of being called a tool failure.
        runtime.transport.write({'id': message['id'], 'result': result})

    observer = getattr(runtime, '_observe_tool_outcome', None)
    if callable(observer):
        observer(params.get('turnId'), tool_name, params.get('arguments'), output, success)

    turn_state = (state.turns.get(params.get('turnId'), state)
                  if isinstance(getattr(state, 'turns', None), dict) else state)
    _check_repeated_failure(turn_state, params, output, success)


def _attach_soft_budget_notice(runtime, request, view, *, counted_tool_call: bool, counted_lab_op: bool):
    """Attach concise 75%/90% budget convergence notices to expert tool responses before hard exhaustion."""
    if (request.role != 'expert'
            or not isinstance(view, dict)
            or getattr(runtime, 'finalizing', False)
            or getattr(request, 'finalization_only', False)):
        return view
    checks = []
    if counted_tool_call:
        used_calls = int(getattr(runtime, 'tool_calls_count', 0))
        max_calls = effective_max_tool_calls(runtime, request)
        if isinstance(max_calls, int) and not isinstance(max_calls, bool) and max_calls >= 4:
            if (used_calls / max_calls) >= 0.75 or (max_calls - used_calls) <= 3:
                if maybe_extend_session_lease(runtime, trigger='tool_notice'):
                    max_calls = effective_max_tool_calls(runtime, request)
            checks.append(('tool_calls', used_calls, max_calls))
    if counted_lab_op:
        max_lab_ops = getattr(request, 'max_lab_ops', None)
        if isinstance(max_lab_ops, int) and not isinstance(max_lab_ops, bool) and max_lab_ops >= 4:
            checks.append(('lab_ops', int(getattr(runtime, 'lab_op_calls', 0)), max_lab_ops))
    soft_timeout_s = getattr(runtime, 'soft_timeout_s', None)
    started_at = getattr(runtime, 'started_at', None)
    if (isinstance(soft_timeout_s, (int, float)) and not isinstance(soft_timeout_s, bool)
            and soft_timeout_s >= 30.0
            and isinstance(started_at, (int, float)) and not isinstance(started_at, bool)):
        elapsed_wall_s = max(0.0, time.monotonic() - float(started_at))
        checks.append(('wall_clock_s', int(elapsed_wall_s), int(soft_timeout_s)))
    if not checks:
        return view
    warn_stages = getattr(runtime, '_budget_warn_stages', None)
    if not isinstance(warn_stages, dict):
        warn_stages = {}
        runtime._budget_warn_stages = warn_stages
    notices = []
    for kind, used, limit in checks:
        remaining = max(0, limit - used)
        ratio = used / limit
        prev_tier = int(warn_stages.get(kind, 0))
        near_end = (remaining <= 3) if kind != 'wall_clock_s' else (remaining <= 60)
        if ratio >= 0.90 or near_end:
            if prev_tier < 90 or near_end:
                notices.append(
                    f'URGENT budget notice ({kind}: {used}/{limit}, {remaining} left): '
                    'stop broad exploration now; run packaging/preflight (e.g. emit_dynamic_result.py / '
                    'shard_and_verify_interfaces.py / package_static_audit.py / emit_chain_delivery.py) '
                    'while plumb_lab_run is still available and stage outputs via '
                    'plumb_artifact_submit_batch (staging does not consume research budget), then '
                    'emit complete Delivery JSON with open_items for any unclosed scope.'
                )
            warn_stages[kind] = max(prev_tier, 90)
        elif ratio >= 0.75 and prev_tier < 75:
            notices.append(
                f'Budget notice ({kind}: {used}/{limit}, {remaining} left): start converging; '
                'finish active checks, run packaging/preflight while plumb_lab_run is still available, '
                'and stage via plumb_artifact_submit_batch '
                '(local reads and staging do not consume research budget).'
            )
            warn_stages[kind] = 75
    if not notices:
        return view
    return {**view, '_budget_notice': ' '.join(notices)}


def _call_tool(request, params):
    try:
        output = request.call_tool(params['tool'], params['arguments'], params['callId'])
        success = output.get('status') not in ('failed', 'blocked', 'cancelled')
    except ToolArgumentError as error:
        output = error.result()
        success = False
    except (ValueError, KeyError, TypeError) as error:
        output = {'error': str(error)}
        success = False
    if not success and isinstance(output, dict):
        output = _enrich_argument_error(request, params, output)
    return output, success


def _tool_schema(request, tool_name):
    for spec in getattr(request, 'dynamic_tools', ()) or ():
        if isinstance(spec, dict) and spec.get('name') == tool_name:
            schema = spec.get('inputSchema')
            if isinstance(schema, dict):
                return schema
    return None


def _enrich_argument_error(request, params, output):
    if output.get('code') != 'invalid_tool_arguments':
        return output
    tool_name = params.get('tool')
    schema = _tool_schema(request, tool_name)
    properties = schema.get('properties') if isinstance(schema, dict) and isinstance(schema.get('properties'), dict) else {}
    required_fields = (sorted(schema.get('required') or ())
                       if isinstance(schema, dict) and isinstance(schema.get('required'), (list, tuple)) else [])
    allowed_fields = sorted(properties)
    validation = dict(output.get('validation') or {})
    missing = list(validation.get('missing') or ())
    extra = list(validation.get('extra') or ())
    arguments = params.get('arguments')
    if isinstance(arguments, dict) and properties:
        if not missing and required_fields:
            missing = [key for key in required_fields if key not in arguments]
        if not extra:
            extra = [key for key in sorted(arguments) if key not in properties]
    if missing or 'missing' in validation:
        validation['missing'] = missing
    if extra or 'extra' in validation:
        validation['extra'] = extra
    if allowed_fields:
        validation['allowed_fields'] = allowed_fields
    if required_fields:
        validation['required_fields'] = required_fields
    parts = []
    if missing:
        parts.append(f'missing={missing!r}')
    if extra:
        parts.append(f'extra={extra!r}')
    if allowed_fields:
        parts.append(f'allowed_fields={allowed_fields!r}')
    if required_fields:
        parts.append(f'required_fields={required_fields!r}')
    if validation.get('field') and validation.get('expected') is not None:
        detail = f"field={validation['field']!r} expected={validation['expected']!r}"
        if validation.get('actual') is not None:
            detail += f" actual={validation['actual']!r}"
        parts.append(detail)
    diff_hint = (f'Self-correction schema diff for {tool_name}: ' + '; '.join(parts) + '.'
                 if parts else '')
    existing_guidance = str(output.get('guidance') or '').strip()
    if diff_hint and diff_hint not in existing_guidance:
        guidance = (existing_guidance + ' ' + diff_hint).strip() if existing_guidance else diff_hint
    else:
        guidance = existing_guidance
    enriched = {**output, 'validation': validation}
    if guidance:
        enriched['guidance'] = guidance
    return enriched


def _check_repeated_failure(state, params, output, success, *,
                            failure_limit=None, max_protocol_failures=None):
    tool = params['tool']
    call_id = params['callId']
    if success:
        _clear_failures_on_progress(state, tool, call_id, output)
        return
    kind = _correctable_failure(tool, output)
    if not kind:
        return
    identity = (tool, call_id)
    if identity in state.invalid_tool_call_ids:
        return
    state.invalid_tool_call_ids.add(identity)
    # Compare argument values, not call IDs or prose errors. A replay of the same RPC is harmless;
    # a new call with unchanged rejected values cannot make progress in this attempt.
    key = (tool, json.dumps(params['arguments'], sort_keys=True, ensure_ascii=False))
    previous = state.invalid_tool_calls.setdefault(key, call_id)
    count = state.invalid_tool_call_counts.get(key, 0) + 1
    state.invalid_tool_call_counts[key] = count
    total = sum(value for key, value in state.invalid_tool_call_counts.items() if key[0] == tool)
    # Protocol self-correction floor is >= 10 attempts so models can repair argument schema
    # drift in-session without killing the turn and discarding completed research work.
    if failure_limit is None:
        failure_limit = (EMPTY_ARTIFACT_FAILURE_LIMIT
                         if tool == 'plumb_artifact_submit' and params['arguments'] == {}
                         else SAME_ARGUMENT_FAILURE_LIMIT)
    protocol_limit = MAX_PROTOCOL_FAILURES if max_protocol_failures is None else max_protocol_failures
    if count < failure_limit and total < protocol_limit:
        return
    if count < failure_limit:
        previous = next(value for key, value in state.invalid_tool_calls.items() if key[0] == tool)
    prefix = 'Repeated invalid arguments for ' if kind == 'repeated_invalid_tool_arguments' else (
        'Repeated artifact validation failures for ' if kind == 'repeated_artifact_validation_failure' else
        'Repeated completed-tool calls for ')
    raise ExecutorError(prefix + tool + ': ' + (output.get('error') or output['reason']),
        diagnostics={'error_kind': kind, 'code': output['code'], 'tool': tool,
                     'first_call_id': previous, 'call_id': call_id,
                     'validation': output.get('validation'), 'invalid_call_count': total,
                     'same_arguments_count': count, 'guidance': output.get('guidance'),
                     'existing_decision_id': output.get('existing_decision_id'),
                     'next_action': output.get('next_action'), 'retryable_startup': False})


def _correctable_failure(tool, output):
    if output.get('deterministic') is not True:
        return None
    if output.get('code') == 'invalid_tool_arguments':
        return 'repeated_invalid_tool_arguments'
    if output.get('code') == 'artifact_validation_failed':
        return 'repeated_artifact_validation_failure'
    if tool == 'plumb_plan_impact' and output.get('code') == 'impact_already_committed':
        return 'repeated_tool_protocol_failure'
    if (tool == 'plumb_lab_material'
            and output.get('code') in ('member_not_found', 'member_ambiguous')):
        return 'repeated_tool_protocol_failure'
    return None


def _clear_failures_on_progress(state, tool, call_id, output):
    # Recovery may return an old effect's receipt under a new call ID. That preserves
    # evidence without executing twice, but does not demonstrate new protocol progress.
    if (call_id in state.successful_tool_call_ids or output.get('replayed')
            or output.get('reused_from')):
        return
    state.successful_tool_call_ids.add(call_id)
    state.invalid_tool_calls = {
        key: value for key, value in state.invalid_tool_calls.items() if key[0] != tool}
    state.invalid_tool_call_counts = {
        key: value for key, value in state.invalid_tool_call_counts.items() if key[0] != tool}
    state.successful_tool_calls[tool] = call_id


def _publish_result(state, params, output, success, view):
    name, call_id = params.get('tool', ''), params['callId']
    status = output.get('status') or ('completed' if success else 'failed')
    item = {'type': 'dynamicToolCall', 'id': call_id, 'callId': call_id, 'tool': name,
            'arguments': params.get('arguments'), 'result': output, 'origin': 'host',
            'status': status, 'success': success,
            'model_result_accounting': tool_result_accounting(output, view)}
    # The callback owns the complete result, including cached and staged-artifact
    # receipts. A provider lifecycle echo may omit that content entirely.
    state.publisher.emit('command', name, event='completed', command=name, item=item,
                         item_id=call_id, status=status, thread_id=state.thread_id,
                         turn_id=state.turn_id)


def _response(success, body):
    return {'success': success,
            'contentItems': [{'type': 'inputText', 'text': json.dumps(body, ensure_ascii=False)}]}
