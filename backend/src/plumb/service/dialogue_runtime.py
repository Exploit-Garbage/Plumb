"""Run one conversation-owned Lead turn without entering the research lifecycle."""

import gzip
import json
from dataclasses import replace
from pathlib import Path

from plumb.contracts.dialogue import dialogue_schema, dialogue_tool, validate_dialogue_output
from plumb.contracts.executor import SessionRequest, SessionResult, UsageRecord
from plumb.contracts.provider_error import (
    ERROR_KIND_CONTEXT_WINDOW_EXCEEDED,
    QUOTA_MIN_PROBE_WINDOW_S,
    _flatten_error_text,
    is_context_window_exceeded,
    is_quota_exhausted,
    parse_quota_reset_timestamp,
    quota_exhausted_failure,
    rate_limit_failure,
)
from plumb.contracts.ui_stream import (
    NATIVE_TEXT_FORMATS,
    RESPONSE_FORMAT_LEGACY_JSON,
    RESPONSE_FORMAT_NATIVE_V3,
)
from plumb.executor.base import ExecutorError
from plumb.kernel.provider_cooldown import record_cooldown, record_quota_exhaustion
from plumb.kernel.session_workspace import prepare_session_workspace
from plumb.kernel.taskpack_builder import find_expert_entry, read_must_read
from plumb.persistence.dialogue_runtime import (
    DialogueRuntime, bind_thread, cancelled, claim_runtime, retire_thread, settle_runtime, stream_frames,
)
from plumb.service.dialogue_context import dialogue_context, dialogue_prompt
from plumb.service.dialogue_assessment import assessment_callback, assessed_inputs


def run_dialogue(service, turn, context):
    runtime, prior = claim_runtime(service, turn)
    if prior is not None:
        return prior
    receipts = DialogueRuntime(service._evidence, runtime, service._store)
    started, cleanup, result = service._kernel._clock.now(), True, None
    raw_stdout, provider_error = None, None
    try:
        with receipts.lock() as descriptor:
            request = _prepare_request(service, turn, runtime, context, receipts, descriptor)
            if request.is_cancelled():
                result = SessionResult(turn['task_id'], None, UsageRecord(), stop_reason='cancelled')
            else:
                cleanup = False
                result = service._kernel._executor.run(request)
                cleanup = True
            outcome = _outcome(service, turn, runtime, result, receipts)
    except ExecutorError as error:
        result = error.partial_result or SessionResult(turn['task_id'], None, UsageRecord(),
                                                       stop_reason='executor_error')
        outcome = {'status': 'failed', 'reason': str(error),
                   'cleanup_confirmed': error.cleanup_confirmed, 'diagnostics': error.diagnostics}
        raw_stdout, provider_error = error.raw_stdout, error
    except Exception as error:
        # The coordinator boundary preserves known preparation/cleanup ownership on every fault.
        # After executor entry, only its own cleanup receipt can release the model slot.
        result = result or SessionResult(turn['task_id'], None, UsageRecord(), stop_reason='executor_error')
        outcome = {'status': 'failed', 'reason': str(error), 'cleanup_confirmed': cleanup}
    try:
        _archive(service, runtime, receipts, result, raw_stdout=raw_stdout, provider_error=provider_error)
    except Exception as error:
        outcome = _persistence_failure(outcome, '归档', error)
    if provider_error is not None:
        try:
            _provider_fault(service, runtime, provider_error)
        except Exception as error:
            outcome = _persistence_failure(outcome, '服务商失败回执', error)
    outcome = _with_reply_text(runtime, receipts, result, outcome)
    return _finish(service, runtime, receipts, result, outcome, started)


def _prepare_request(service, turn, runtime, context, receipts, descriptor):
    supplied = dialogue_context(service, turn, context)
    report = service._kernel.mount_report(turn['task_id'])
    entry = find_expert_entry(report, 'conductor')
    directory = prepare_session_workspace(entry, root=service._store.sessions_root / 'dialogues',
        product_id=turn['product_id'], task_id=turn['conversation_id'], session_id=turn['turn_id'])
    Path(runtime['agent_dir']).mkdir(parents=True, exist_ok=True)
    path = directory / 'dialogue.json'
    path.write_text(json.dumps(supplied, ensure_ascii=False), encoding='utf-8')
    _put(service, runtime, 'context', path.read_bytes(), 'dialogue_context')
    request = _request(service, turn, runtime, directory, path, supplied, read_must_read(entry),
                       receipts, descriptor)
    receipts.publish({'phase': 'registered', 'protocol': getattr(service._kernel._executor,
        'runtime_protocol', 'executor/v1'), 'created_at': service._kernel._clock.now()})
    return request


def _request(service, turn, runtime, directory, path, supplied, must_read, receipts, descriptor):
    agent = runtime['agent']
    grant = service._store._repo.load('task_capabilities', turn['task_id']) if turn['task_id'] else None
    request = SessionRequest(task_id=turn['task_id'], conversation_id=turn['conversation_id'],
        session_dir=str(directory), taskpack_path=str(path),
        prompt=dialogue_prompt(directory, must_read, supplied),
        output_schema=dialogue_schema(turn['message_ids']), role='lead', tool_profile='lead',
        scope='Discuss supplied local conversation evidence; no research execution authority.',
        allowed_read_roots=(str(directory),), resource_lock_fd=descriptor,
        is_cancelled=lambda: cancelled(service._store, turn['turn_id']),
        agent_id=runtime['agent_id'], agent_dir=runtime['agent_dir'], thread_id=agent.get('thread_id'),
        prior_tool_contract=agent.get('tool_contract'),
        tool_contract_version=agent.get('tool_contract_version', 1),
        tool_result_projection=(agent.get('tool_contract') or {}).get('tool_result_projection', 'full'),
        # New conversations use the configured Lead capability identity. No tools are granted.
        network_access=True if turn['task_id'] is None else bool(grant and grant[0].get('network_access')),
        publish_runtime=receipts.publish)
    request = service._host_tools.attach(request) if service._host_tools is not None else request
    return _select_request(service, turn, runtime, request, directory, must_read, supplied, receipts)


def _select_request(service, turn, runtime, request, directory, must_read, context, receipts):
    prepare = getattr(service._kernel._executor, 'prepare_dialogue', None)
    selected = None
    if prepare is not None:
        candidate = replace(request, output_schema=None, output_format='text', tool_profile='dialogue',
            prompt=dialogue_prompt(directory, must_read, context, native=True),
            dynamic_tools=(dialogue_tool(),), call_tool=assessment_callback(service, turn, runtime))
        selected = prepare(candidate)
    receipts.set_response_format(RESPONSE_FORMAT_NATIVE_V3 if selected is not None else RESPONSE_FORMAT_LEGACY_JSON)
    return selected if selected is not None else request


def _outcome(service, turn, runtime, result, receipts):
    if cancelled(service._store, turn['turn_id']) or result.stop_reason:
        return {'status': 'failed', 'reason': result.stop_reason or 'cancelled',
                'cleanup_confirmed': True}
    if result.output_error:
        return {'status': 'failed', 'reason': result.output_error, 'cleanup_confirmed': True}
    try:
        output = result.output
        if runtime.get('response_format') in NATIVE_TEXT_FORMATS:
            output = {'reply': receipts.answer_text(result.final_text),
                      'inputs': assessed_inputs(service, turn)}
        output = validate_dialogue_output(output, turn['message_ids'])
    except ValueError as error:
        return {'status': 'failed', 'reason': str(error), 'cleanup_confirmed': True}
    return {'status': 'completed', 'output': output, 'cleanup_confirmed': True}


def _with_reply_text(runtime, receipts, result, outcome):
    response_format = runtime.get('response_format', RESPONSE_FORMAT_LEGACY_JSON)
    if response_format not in NATIVE_TEXT_FORMATS:
        return outcome
    # Settlement can still observe a late cancellation after a clean model completion.
    text = receipts.reply_text() or result.final_text or ''
    return {**outcome, 'response_format': response_format, 'reply_text': text}


def _archive(service, runtime, receipts, result, *, raw_stdout=None, provider_error=None):
    raw = '\n'.join(result.raw_events) if raw_stdout is None else raw_stdout
    _put(service, runtime, 'events', gzip.compress(raw.encode('utf-8'), mtime=0), 'dialogue_events_gzip')
    final = {'output': result.output, 'final_text': result.final_text,
             'output_error': result.output_error, 'stop_reason': result.stop_reason}
    _put(service, runtime, 'final', json.dumps(final, ensure_ascii=False).encode(), 'dialogue_final')
    if provider_error is not None and is_context_window_exceeded(
        str(provider_error), getattr(provider_error, 'diagnostics', None),
    ):
        retire_thread(
            service._store,
            runtime,
            reason=ERROR_KIND_CONTEXT_WINDOW_EXCEEDED,
            retired_thread_id=result.thread_id,
        )
        return
    bind_thread(service._store, runtime, {'thread_id': result.thread_id})


def _finish(service, runtime, receipts, result, outcome, started):
    interrupted = result.stop_reason or cancelled(service._store, runtime['turn_id'])
    usage = replace(result.usage, complete=False) if interrupted else result.usage
    output = {**outcome, 'usage': usage.as_dict(), 'thread_id': result.thread_id,
              'native_turn_id': result.turn_id,
              'session_id': runtime['turn_id'], 'elapsed_s': service._kernel._clock.now() - started,
              **({'usage_diagnostics': result.usage_diagnostics}
                 if result.usage_diagnostics is not None else {})}
    try:
        receipts.publish({'phase': 'result', **output, 'stop_reason': result.stop_reason})
    except Exception as error:
        output = _persistence_failure(output, '结果回执', error)
    return settle_runtime(service, runtime, output)


def _persistence_failure(outcome, stage, error):
    reason = f'对话{stage}保存失败：{error}'
    if outcome.get('reason'):
        reason = outcome['reason'] + '；' + reason
    return {**{key: value for key, value in outcome.items() if key != 'output'},
            'status': 'failed', 'reason': reason,
            'diagnostics': {**outcome.get('diagnostics', {}), 'persistence_error': str(error)}}


def _put(service, runtime, suffix, content, kind):
    return service._evidence.put_conversation(runtime['conversation_id'],
        f'{runtime["turn_id"]}-{suffix}', content, kind=kind)


def _provider_fault(service, runtime, error):
    diagnostic = {'reason': str(error), **(error.diagnostics or {})}
    if quota_exhausted_failure(diagnostic) or is_quota_exhausted(str(error), diagnostic):
        now = service._kernel._clock.now()
        reset_text = '\n'.join(
            part for part in (str(error or ''), _flatten_error_text(diagnostic.get('provider_error')))
            if part
        )
        parsed_until = parse_quota_reset_timestamp(reset_text, now)
        until = parsed_until if parsed_until is not None else float(now) + QUOTA_MIN_PROBE_WINDOW_S
        with service._store.transaction() as store:
            record_quota_exhaustion(
                store,
                runtime['provider_id'],
                now=now,
                until=until,
                reason=str(error),
                source_task_id=runtime.get('task_id'),
                source_session_id=runtime.get('turn_id'),
            )
        return
    if rate_limit_failure(diagnostic):
        with service._store.transaction() as store:
            record_cooldown(store, runtime['provider_id'], service._kernel._clock.now(), 30,
                            runtime['turn_id'])


def stream_dialogue(service, conversation_id, cursors=None):
    service._conversation(conversation_id)
    return stream_frames(service._evidence, conversation_id, cursors)
