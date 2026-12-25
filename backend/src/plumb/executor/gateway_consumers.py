"""Fail-closed Chat Completions, Anthropic Messages, and Responses upstream consumers.

Guarantees that truncated streams, empty streams, missing protocol terminators (``[DONE]`` +
``finish_reason`` for Chat; ``message_start`` + closed blocks + ``stop_reason`` + ``message_stop``
for Anthropic), malformed SSE JSON frames, invalid UTF-8 bytes, unsupported Content-Type headers,
corrupt array entries (e.g. ``choices: [null]``, ``content: [null]``), contradictory Responses
terminal frames, and irreversible truncation reasons never emit ``response.completed``.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import io
import json

from plumb.executor.gateway_anthropic import consume_anthropic_stream
from plumb.executor.gateway_sse_assembler import (
    ResponsesSSEAssembler,
    UpstreamStreamError,
    iter_sse_frames,
)

MAX_NONSTREAM_UPSTREAM_BYTES = 8 * 1024 * 1024
_LEGACY_FUNCTION_CALL_SLOT = -1

_CHAT_COMPLETED_REASONS = {'stop': False, 'tool_calls': True, 'function_call': True}
_CHAT_INCOMPLETE_REASONS = {
    'length': 'max_output_tokens',
    'max_tokens': 'max_output_tokens',
    'content_filter': 'content_filter',
    'model_context_window_exceeded': 'model_context_window_exceeded',
    'context_length_exceeded': 'model_context_window_exceeded',
}

_ANTHROPIC_COMPLETED_REASONS = {'end_turn': False, 'stop_sequence': False, 'tool_use': True}
_ANTHROPIC_INCOMPLETE_REASONS = {
    'max_tokens': 'max_output_tokens',
    'model_context_window_exceeded': 'model_context_window_exceeded',
    'context_length_exceeded': 'model_context_window_exceeded',
    'pause_turn': 'pause_turn',
    'refusal': 'content_filter',
    'content_filter': 'content_filter',
}


@dataclass(frozen=True, slots=True)
class TerminalResolution:
    severity: int  # 1=completed, 2=incomplete, 3=failed
    status: str
    detail: str = ''
    message: str = ''
    requires_tools: bool = False


def classify_upstream_content_type(content_type: str) -> str | None:
    """Classify explicit HTTP Content-Type media type into ``'sse'``, ``'json'``, or ``None``."""
    media_type = (content_type or '').partition(';')[0].strip().lower()
    if media_type == 'text/event-stream':
        return 'sse'
    if media_type == 'application/json' or media_type.endswith('+json'):
        return 'json'
    return None


def is_sse_payload(content_type: str, raw_body: bytes = b'') -> bool:
    """Return True iff explicit Content-Type declares W3C ``text/event-stream``."""
    _ = raw_body
    return classify_upstream_content_type(content_type) == 'sse'


def classify_terminal_reason(protocol: str, raw_reason: str | None) -> TerminalResolution:
    """Fail-closed whitelist mapping from upstream stop/finish reason to Responses terminal state."""
    if not isinstance(raw_reason, str) or not raw_reason.strip():
        return TerminalResolution(
            3,
            'failed',
            detail='upstream_stream_incomplete',
            message=f'{protocol} response ended without a terminal stop/finish reason.',
        )
    reason = raw_reason.strip()
    completed_map = _ANTHROPIC_COMPLETED_REASONS if protocol == 'anthropic_messages' else _CHAT_COMPLETED_REASONS
    incomplete_map = _ANTHROPIC_INCOMPLETE_REASONS if protocol == 'anthropic_messages' else _CHAT_INCOMPLETE_REASONS
    if reason in completed_map:
        return TerminalResolution(1, 'completed', requires_tools=completed_map[reason])
    if reason in incomplete_map:
        return TerminalResolution(2, 'incomplete', detail=incomplete_map[reason])
    code = (
        'unsupported_upstream_stop_reason'
        if protocol == 'anthropic_messages'
        else 'unsupported_upstream_finish_reason'
    )
    return TerminalResolution(
        3,
        'failed',
        detail=code,
        message=f'Unsupported {protocol} terminal reason: {reason!r}.',
    )


def latch_terminal_resolution(
    current: TerminalResolution | None,
    candidate: TerminalResolution,
) -> TerminalResolution:
    """Monotonic severity ratchet: a later ``stop`` can never overwrite an earlier truncation/failure."""
    if current is None:
        return candidate
    req_tools = current.requires_tools or candidate.requires_tools
    if candidate.severity > current.severity:
        return replace(candidate, requires_tools=req_tools)
    return replace(current, requires_tools=req_tools)


def _finalize_with_resolution(assembler: ResponsesSSEAssembler, resolution: TerminalResolution) -> bytes:
    if resolution.status == 'failed':
        return assembler.emit_failed(resolution.detail or 'upstream_stream_incomplete', resolution.message)
    if resolution.status == 'incomplete':
        return assembler.emit_incomplete(resolution.detail or 'max_output_tokens')
    if resolution.requires_tools and not assembler.has_tool_calls():
        return assembler.emit_failed(
            'malformed_tool_call',
            'Upstream declared a tool-call finish reason without emitting any tool call.',
        )
    return assembler.finish()


def extract_stream_error(ev: dict, *, event_name: str = '') -> tuple[str, str] | None:
    norm_event = (event_name or '').strip().lower()
    ev_type = str(ev.get('type') or '').strip().lower()
    err = ev.get('error')
    has_err_field = 'error' in ev and err is not None and err is not False
    if (
        isinstance(err, str)
        and not err.strip()
        and norm_event not in ('error', 'response.failed')
        and ev_type not in ('error', 'response.failed')
    ):
        has_err_field = False
    if norm_event in ('error', 'response.failed') or ev_type in ('error', 'response.failed') or has_err_field:
        if isinstance(err, dict):
            code = str(err.get('code') or err.get('type') or ev.get('code') or 'upstream_stream_error')
            msg = str(err.get('message') or ev.get('message') or json.dumps(err, ensure_ascii=False))
            return code, msg
        if isinstance(err, str) and err.strip():
            return str(ev.get('code') or 'upstream_stream_error'), err.strip()
        code = str(ev.get('code') or (ev_type if ev_type and ev_type != 'error' else 'upstream_stream_error'))
        msg = str(ev.get('message') or ev.get('detail') or json.dumps(ev, ensure_ascii=False))
        return code, msg
    return None


def _normalize_tool_args_delta(raw_args: object) -> str:
    if raw_args is None:
        return ''
    if isinstance(raw_args, str):
        return raw_args
    if isinstance(raw_args, dict):
        return json.dumps(raw_args, ensure_ascii=False) if raw_args else ''
    raise UpstreamStreamError(
        'malformed_tool_arguments',
        f'Tool arguments must be a JSON string or object, got {type(raw_args).__name__}.',
    )


def read_upstream_json_object(
    resp,
    *,
    max_bytes: int = MAX_NONSTREAM_UPSTREAM_BYTES,
) -> tuple[dict | None, tuple[str, str] | None]:
    """Read and parse a bounded non-streaming UTF-8 JSON object without crashing the HTTP handler."""
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return None, ('upstream_payload_too_large', 'Upstream JSON response exceeded 8 MiB limit.')
    if not raw or not raw.strip():
        return None, ('invalid_upstream_json', 'Upstream returned an empty non-streaming body.')
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        return None, ('invalid_upstream_utf8', f'Upstream JSON contained invalid UTF-8 bytes: {exc.reason}')
    try:
        body = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, ('invalid_upstream_json', f'Upstream returned malformed JSON: {exc}')
    if not isinstance(body, dict):
        return None, ('invalid_upstream_json', 'Upstream returned non-object JSON.')
    return body, None


def _record_chat_usage(assembler: ResponsesSSEAssembler, chunk: dict) -> None:
    usage = chunk.get('usage')
    if not isinstance(usage, dict):
        return
    p_det = usage.get('prompt_tokens_details') or {}
    c_det = usage.get('completion_tokens_details') or {}
    cached = usage.get('prompt_cache_hit_tokens')
    if not isinstance(cached, int) and isinstance(p_det, dict):
        cached = p_det.get('cached_tokens')
    assembler.record_usage(
        input_tokens=usage.get('prompt_tokens'),
        output_tokens=usage.get('completion_tokens'),
        cached_tokens=cached if isinstance(cached, int) else None,
        reasoning_tokens=c_det.get('reasoning_tokens') if isinstance(c_det, dict) else None,
    )


def _extract_chat_delta_text(delta: dict) -> str:
    content = delta.get('content')
    if content is None:
        return ''
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        pieces: list[str] = []
        for part in content:
            if not isinstance(part, dict) or not isinstance(part.get('type'), str) or not part['type'].strip():
                raise UpstreamStreamError(
                    'malformed_upstream_content',
                    'Chat Completions content array contained an invalid item.',
                )
            ptype = part['type']
            if ptype in ('text', 'output_text'):
                txt = part.get('text')
                if not isinstance(txt, str):
                    raise UpstreamStreamError(
                        'malformed_upstream_content',
                        'Chat Completions text content part is missing string text.',
                    )
                if txt:
                    pieces.append(txt)
            elif ptype == 'refusal' and not isinstance(part.get('refusal'), str):
                raise UpstreamStreamError(
                    'malformed_upstream_content',
                    'Chat Completions refusal content part is missing string refusal.',
                )
        return ''.join(pieces)
    raise UpstreamStreamError(
        'malformed_upstream_content',
        f'Chat Completions content must be string, list, or null, got {type(content).__name__}.',
    )


def _ingest_chat_tool_deltas(assembler: ResponsesSSEAssembler, delta: dict) -> bytes:
    out = bytearray()
    raw_tcs = delta.get('tool_calls')
    if raw_tcs is not None:
        if not isinstance(raw_tcs, list):
            raise UpstreamStreamError('malformed_tool_call', 'Chat Completions tool_calls must be a list.')
        for idx, tc in enumerate(raw_tcs):
            if not isinstance(tc, dict):
                raise UpstreamStreamError('malformed_tool_call', 'Chat Completions tool_call entry must be an object.')
            fn = tc.get('function')
            if fn is not None and not isinstance(fn, dict):
                raise UpstreamStreamError('malformed_tool_call', 'Chat Completions function field must be an object.')
            fn_obj = fn or {}
            slot = tc.get('index') if type(tc.get('index')) is int else idx
            out.extend(assembler.emit_tool_delta(
                slot,
                call_id=tc.get('id') if isinstance(tc.get('id'), str) else None,
                name=fn_obj.get('name') if isinstance(fn_obj.get('name'), str) else None,
                args_delta=_normalize_tool_args_delta(fn_obj.get('arguments')),
            ))
    legacy_fc = delta.get('function_call')
    if legacy_fc is not None:
        if not isinstance(legacy_fc, dict):
            raise UpstreamStreamError('malformed_tool_call', 'Chat Completions function_call must be an object.')
        out.extend(assembler.emit_tool_delta(
            _LEGACY_FUNCTION_CALL_SLOT,
            call_id=legacy_fc.get('id') if isinstance(legacy_fc.get('id'), str) else None,
            name=legacy_fc.get('name') if isinstance(legacy_fc.get('name'), str) else None,
            args_delta=_normalize_tool_args_delta(legacy_fc.get('arguments')),
        ))
    return bytes(out)


def ingest_chat_chunk(assembler: ResponsesSSEAssembler, chunk: dict) -> tuple[bytes, str | None]:
    _record_chat_usage(assembler, chunk)
    if 'choices' not in chunk or chunk['choices'] is None:
        if isinstance(chunk.get('usage'), dict) or 'prompt_filter_results' in chunk:
            return b'', None
        raise UpstreamStreamError('malformed_upstream_sse', 'Chat Completions chunk is missing choices list.')
    choices = chunk['choices']
    if not isinstance(choices, list):
        raise UpstreamStreamError('malformed_upstream_content', 'Chat Completions choices must be a list.')
    if not choices:
        return b'', None
    if any(not isinstance(item, dict) for item in choices):
        raise UpstreamStreamError('malformed_upstream_content', 'Chat Completions choices contained non-object entry.')
    first = choices[0]
    raw_fr = first.get('finish_reason')
    if raw_fr is not None and not isinstance(raw_fr, str):
        raise UpstreamStreamError('malformed_upstream_content', 'Chat Completions finish_reason must be string or null.')
    fr = raw_fr.strip() if isinstance(raw_fr, str) and raw_fr.strip() else None
    delta = first.get('delta')
    if delta is None:
        if fr is None and not isinstance(first.get('content_filter_results'), dict):
            raise UpstreamStreamError('malformed_upstream_content', 'Chat Completions choice missing delta object.')
        return b'', fr
    if not isinstance(delta, dict):
        raise UpstreamStreamError('malformed_upstream_content', 'Chat Completions delta must be an object.')
    out = bytearray()
    for r_key in ('reasoning_content', 'reasoning'):
        r_val = delta.get(r_key)
        if r_val is not None and not isinstance(r_val, str):
            raise UpstreamStreamError('malformed_upstream_content', f'Chat Completions {r_key} must be string or null.')
    r_text = delta.get('reasoning_content') or delta.get('reasoning')
    if isinstance(r_text, str) and r_text:
        out.extend(assembler.emit_reasoning_delta(r_text))
    if c_text := _extract_chat_delta_text(delta):
        out.extend(assembler.emit_text_delta(c_text))
    out.extend(_ingest_chat_tool_deltas(assembler, delta))
    return bytes(out), fr


def _consume_chat_json(
    resp,
    assembler: ResponsesSSEAssembler,
    handler,
    *,
    want_json: bool,
) -> bytes:
    body, read_err = read_upstream_json_object(resp)
    if read_err is not None:
        return assembler.emit_failed(*read_err)
    assert body is not None
    if err := extract_stream_error(body):
        return assembler.emit_failed(*err)
    raw_choices = body.get('choices')
    if not isinstance(raw_choices, list) or not raw_choices:
        return assembler.emit_failed('invalid_upstream_json', 'Non-streaming Chat Completions response is missing choices.')
    if any(not isinstance(c, dict) or not isinstance(c.get('message'), dict) for c in raw_choices):
        return assembler.emit_failed(
            'malformed_upstream_content',
            'Non-streaming Chat Completions choices contained an invalid choice or message entry.',
        )
    first_choice = raw_choices[0]
    finish_reason = first_choice.get('finish_reason')
    if finish_reason is not None and not isinstance(finish_reason, str):
        return assembler.emit_failed('malformed_upstream_content', 'Chat Completions finish_reason must be string.')
    resolution = classify_terminal_reason('chat_completions', finish_reason)
    if resolution.status == 'failed':
        return assembler.emit_failed(resolution.detail, resolution.message)
    synthetic = {'usage': body.get('usage'), 'choices': [{'delta': first_choice['message'], 'finish_reason': finish_reason}]}
    try:
        out_b, _ = ingest_chat_chunk(assembler, synthetic)
    except UpstreamStreamError as exc:
        return assembler.emit_failed(exc.code, exc.message)
    if out_b and not want_json and handler is not None:
        handler.wfile.write(out_b)
        handler.wfile.flush()
    return _finalize_with_resolution(assembler, resolution)


def _consume_chat_sse(
    resp,
    assembler: ResponsesSSEAssembler,
    handler,
    *,
    want_json: bool,
) -> bytes:
    saw_chunk = False
    saw_done = False
    terminal_resolution: TerminalResolution | None = None
    try:
        for frame in iter_sse_frames(resp):
            if frame.is_done:
                saw_done = True
                break
            chunk = frame.data
            if chunk is None:
                continue
            saw_chunk = True
            if err := extract_stream_error(chunk, event_name=frame.event):
                return assembler.emit_failed(*err)
            out_b, fr = ingest_chat_chunk(assembler, chunk)
            if fr is not None:
                terminal_resolution = latch_terminal_resolution(
                    terminal_resolution,
                    classify_terminal_reason('chat_completions', fr),
                )
            if out_b and not want_json and handler is not None:
                handler.wfile.write(out_b)
                handler.wfile.flush()
    except UpstreamStreamError as exc:
        return assembler.emit_failed(exc.code, exc.message)
    if not saw_chunk and not saw_done:
        return assembler.emit_failed('empty_upstream_stream', 'Upstream returned an empty SSE stream.')
    if not saw_done:
        return assembler.emit_failed('upstream_stream_truncated', 'Chat Completions SSE stream ended before [DONE] sentinel.')
    if terminal_resolution is None:
        return assembler.emit_failed('upstream_stream_incomplete', 'Chat Completions SSE stream ended without a terminal finish_reason.')
    return _finalize_with_resolution(assembler, terminal_resolution)


def consume_chat_response(
    resp,
    ctype: str,
    assembler: ResponsesSSEAssembler,
    handler,
    *,
    want_json: bool,
) -> bytes:
    wire_fmt = classify_upstream_content_type(ctype)
    if wire_fmt is None:
        return assembler.emit_failed(
            'unsupported_upstream_content_type',
            f'Unsupported upstream Content-Type for Chat Completions: {ctype or "missing"}.',
        )
    if wire_fmt == 'json':
        return _consume_chat_json(resp, assembler, handler, want_json=want_json)
    return _consume_chat_sse(resp, assembler, handler, want_json=want_json)


def consume_anthropic_response(
    resp,
    ctype: str,
    assembler: ResponsesSSEAssembler,
    handler,
    *,
    want_json: bool,
) -> bytes:
    io_helpers = (
        classify_upstream_content_type,
        read_upstream_json_object,
        extract_stream_error,
        classify_terminal_reason,
        latch_terminal_resolution,
        _normalize_tool_args_delta,
        _finalize_with_resolution,
    )
    return consume_anthropic_stream(
        resp,
        ctype,
        assembler,
        handler,
        want_json=want_json,
        io_helpers=io_helpers,
    )


def _validate_responses_part(part: object) -> tuple[str, str] | None:
    if not isinstance(part, dict) or not isinstance(part.get('type'), str) or not part['type'].strip():
        return 'malformed_upstream_content', 'Responses content contained an invalid part.'
    if part['type'] in ('output_text', 'text') and not isinstance(part.get('text'), str):
        return 'malformed_upstream_content', 'Responses text content part missing string text.'
    if part['type'] == 'refusal' and not isinstance(part.get('refusal'), str):
        return 'malformed_upstream_content', 'Responses refusal content part missing string refusal.'
    return None


def _validate_responses_output_items(
    out_list: object,
    *,
    require_completed: bool,
) -> tuple[bool, str, str]:
    if not isinstance(out_list, list):
        return False, 'invalid_upstream_json', 'Responses payload is missing output array.'
    allowed_st = ('completed',) if require_completed else ('completed', 'incomplete', 'in_progress', 'queued')
    for item in out_list:
        if not isinstance(item, dict) or not isinstance(item.get('type'), str) or not item['type'].strip():
            return False, 'malformed_upstream_content', 'Responses output array contained an invalid item.'
        if 'status' in item and item['status'] is not None and item['status'] not in allowed_st:
            return False, 'invalid_upstream_json', f'Responses output item had invalid status={item.get("status")!r}.'
        itype = item['type']
        if itype == 'message' or item.get('content') is not None:
            parts = item.get('content')
            if not isinstance(parts, list):
                return False, 'malformed_upstream_content', 'Responses message item content must be a list.'
            for part in parts:
                if part_err := _validate_responses_part(part):
                    return False, part_err[0], part_err[1]
        if 'summary' in item and item['summary'] is not None:
            summ = item['summary']
            if not isinstance(summ, list) or any(not isinstance(s, dict) for s in summ):
                return False, 'malformed_upstream_content', 'Responses reasoning summary contained invalid entry.'
        if itype == 'function_call':
            if not isinstance(item.get('name'), str) or not item['name'].strip() or not isinstance(item.get('arguments'), str):
                return False, 'malformed_tool_call', 'Responses function_call item missing valid name or arguments.'
    return True, '', ''


def _validate_responses_terminal_object(
    resp_obj: dict,
    *,
    expected_status: str | None,
    allow_max_tokens_incomplete: bool,
) -> tuple[bool, str, str]:
    if err := extract_stream_error(resp_obj):
        return False, err[0], err[1]
    st = resp_obj.get('status')
    if st in ('failed', 'cancelled'):
        return False, 'upstream_stream_error', f'Upstream response status={st}.'
    if expected_status is not None and st != expected_status:
        return (
            False,
            'invalid_upstream_json',
            f'Responses terminal frame status={st!r} contradicted event {expected_status!r}.',
        )
    if st == 'completed':
        return _validate_responses_output_items(resp_obj.get('output'), require_completed=True)
    if st == 'incomplete':
        ok_out, c_out, m_out = _validate_responses_output_items(resp_obj.get('output'), require_completed=False)
        if not ok_out:
            return False, c_out, m_out
        inc_details = resp_obj.get('incomplete_details')
        inc_reason = inc_details.get('reason') if isinstance(inc_details, dict) else None
        if not isinstance(inc_reason, str) or not inc_reason.strip():
            return False, 'incomplete_without_reason', 'Responses incomplete payload missing incomplete_details.reason.'
        reason = inc_reason.strip()
        if allow_max_tokens_incomplete and reason == 'max_output_tokens':
            return True, '', ''
        return False, reason, f'Responses payload incomplete: {reason}.'
    return False, 'invalid_upstream_json', f'JSON response is not a valid completed Responses API payload (status={st!r}).'


def _validate_responses_sse_intermediate(et: str, ev: dict) -> tuple[str, str] | None:
    if et in ('response.created', 'response.in_progress', 'response.queued'):
        if not isinstance(ev.get('response'), dict):
            return 'invalid_upstream_json', f'Responses {et} frame missing response object.'
    elif et in ('response.output_item.added', 'response.output_item.done'):
        item = ev.get('item')
        if not isinstance(item, dict):
            return 'malformed_upstream_content', f'Responses {et} frame missing item object.'
        # A short probe can exhaust its output allowance while closing an item.
        # Only the terminal response can establish why the item is incomplete.
        require_completed = et == 'response.output_item.done' and item.get('status') != 'incomplete'
        ok_item, c_item, m_item = _validate_responses_output_items([item], require_completed=require_completed)
        if not ok_item:
            return c_item, m_item
    elif et in (
        'response.content_part.added',
        'response.content_part.done',
        'response.reasoning_summary_part.added',
        'response.reasoning_summary_part.done',
    ):
        if part_err := _validate_responses_part(ev.get('part')):
            return part_err
    elif et.endswith('.delta') and 'delta' in ev and not isinstance(ev.get('delta'), str):
        return 'malformed_upstream_content', f'Responses {et} frame delta must be string.'
    return None


def _resolve_responses_sse_type(frame_event: str, ev: dict) -> tuple[str | None, tuple[str, str] | None]:
    raw_type = ev.get('type')
    if raw_type is not None and not isinstance(raw_type, str):
        return None, ('malformed_upstream_sse', 'Responses SSE payload type must be string.')
    fe = (frame_event or '').strip()
    dt = (raw_type or '').strip()
    if fe and dt and fe != dt:
        return None, ('malformed_upstream_sse', f'Responses SSE event {fe!r} contradicted payload type {dt!r}.')
    return (dt or fe), None


def _validate_responses_sse(
    raw_body: bytes,
    *,
    allow_max_tokens_incomplete: bool,
) -> tuple[bool, str, str]:
    saw_event = False
    partial_done = False
    terminal_result: tuple[bool, str, str] | None = None
    try:
        for frame in iter_sse_frames(io.BytesIO(raw_body)):
            # The probe body is already buffered. A sentinel after the terminal
            # event must not hide a later failure in the same HTTP response.
            if frame.is_done and terminal_result is None:
                break
            if frame.data is None:
                continue
            saw_event = True
            if err := extract_stream_error(frame.data, event_name=frame.event):
                return False, err[0], err[1]
            if terminal_result is not None:
                return False, 'malformed_upstream_sse', 'Unexpected trailing event after Responses terminal frame.'
            et, type_err = _resolve_responses_sse_type(frame.event, frame.data)
            if type_err is not None:
                return False, type_err[0], type_err[1]
            assert et is not None
            if et == 'response.cancelled':
                return False, 'response_cancelled', 'Upstream Responses stream was cancelled.'
            if mid_err := _validate_responses_sse_intermediate(et, frame.data):
                return False, mid_err[0], mid_err[1]
            if et == 'response.output_item.done' and frame.data['item'].get('status') == 'incomplete':
                partial_done = True
            if partial_done and et == 'response.completed':
                return False, 'invalid_upstream_json', 'Responses completed after an incomplete output item.'
            if et in ('response.completed', 'response.incomplete'):
                resp_obj = frame.data.get('response')
                if not isinstance(resp_obj, dict):
                    return False, 'invalid_upstream_json', 'Responses terminal frame missing response object.'
                terminal_result = _validate_responses_terminal_object(
                    resp_obj,
                    expected_status=('completed' if et == 'response.completed' else 'incomplete'),
                    allow_max_tokens_incomplete=allow_max_tokens_incomplete,
                )
                if not terminal_result[0]:
                    return terminal_result
    except UpstreamStreamError as exc:
        return False, exc.code, exc.message
    if not saw_event:
        return False, 'empty_upstream_stream', 'Endpoint returned an empty SSE stream.'
    return terminal_result or (False, 'upstream_stream_incomplete', 'Missing Responses terminal event.')


def validate_upstream_inference_payload(
    protocol: str,
    content_type: str,
    raw_body: bytes,
    *,
    model: str = 'probe',
    allow_max_tokens_incomplete: bool = False,
) -> tuple[bool, str, str]:
    """Validate an upstream HTTP 2xx inference body via the exact runtime fail-closed consumers."""
    wire_fmt = classify_upstream_content_type(content_type)
    if wire_fmt is None:
        return (
            False,
            'unsupported_upstream_content_type',
            f'Unsupported upstream Content-Type ({content_type or "missing"}); expected text/event-stream or application/json.',
        )
    if protocol in ('chat_completions', 'anthropic_messages'):
        assembler = ResponsesSSEAssembler(model=model, want_json=True)
        consumer = consume_chat_response if protocol == 'chat_completions' else consume_anthropic_response
        consumer(io.BytesIO(raw_body), content_type, assembler, None, want_json=True)
        if assembler.terminal_status == 'completed':
            return True, '', ''
        if (
            allow_max_tokens_incomplete
            and assembler.terminal_status == 'incomplete'
            and assembler.incomplete_reason == 'max_output_tokens'
        ):
            return True, '', ''
        if assembler.failed_error:
            return (
                False,
                str(assembler.failed_error.get('code') or 'upstream_error'),
                str(assembler.failed_error.get('message') or 'Upstream stream failed.'),
            )
        reason = assembler.incomplete_reason or assembler.terminal_status or 'unknown'
        return False, str(reason), f'Upstream ended in non-passing state: {reason}.'
    if wire_fmt == 'sse':
        return _validate_responses_sse(raw_body, allow_max_tokens_incomplete=allow_max_tokens_incomplete)
    body, read_err = read_upstream_json_object(io.BytesIO(raw_body))
    if read_err is not None:
        return False, read_err[0], read_err[1]
    assert body is not None
    return _validate_responses_terminal_object(
        body,
        expected_status=None,
        allow_max_tokens_incomplete=allow_max_tokens_incomplete,
    )
