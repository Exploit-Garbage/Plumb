"""Fail-closed Anthropic Messages streaming & non-streaming upstream consumer.

Extracted from ``gateway_consumers.py`` to keep both modules well below 800 lines and every
function strictly under 50 lines.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from plumb.executor.gateway_sse_assembler import (
    ResponsesSSEAssembler,
    SSEFrame,
    UpstreamStreamError,
    iter_sse_frames,
)

_VALID_ANTHROPIC_BLOCK_TYPES = frozenset({
    'text',
    'tool_use',
    'thinking',
    'redacted_thinking',
    'server_tool_use',
    'web_search_tool_result',
})
_VALID_ANTHROPIC_DELTA_TYPES = frozenset({
    'text_delta',
    'thinking_delta',
    'input_json_delta',
    'signature_delta',
    'citations_delta',
})


@dataclass(slots=True)
class _AnthropicStreamState:
    prefilled: dict[int, str] = field(default_factory=dict)
    saw_delta: set[int] = field(default_factory=set)
    block_types: dict[int, str] = field(default_factory=dict)
    open_blocks: set[int] = field(default_factory=set)
    token_counts: dict[str, int] = field(default_factory=dict)
    saw_message_start: bool = False
    saw_message_stop: bool = False
    terminal_resolution: object = None


def _validate_anthropic_content_block(cb: object, *, require_complete: bool) -> str:
    if not isinstance(cb, dict):
        raise UpstreamStreamError('malformed_upstream_content', 'Anthropic content block must be an object.')
    cb_type = cb.get('type')
    if not isinstance(cb_type, str) or cb_type not in _VALID_ANTHROPIC_BLOCK_TYPES:
        raise UpstreamStreamError('malformed_upstream_content', f'Unsupported or missing Anthropic block type: {cb_type!r}.')
    if cb_type == 'text':
        txt = cb.get('text')
        if (require_complete or txt is not None) and not isinstance(txt, str):
            raise UpstreamStreamError('malformed_upstream_content', 'Anthropic text block requires string text.')
    elif cb_type == 'thinking':
        th = cb.get('thinking')
        if (require_complete or th is not None) and not isinstance(th, str):
            raise UpstreamStreamError('malformed_upstream_content', 'Anthropic thinking block requires string thinking.')
    elif cb_type == 'tool_use':
        name = cb.get('name')
        if not isinstance(name, str) or not name.strip():
            raise UpstreamStreamError('malformed_tool_call', 'Anthropic tool_use block requires a non-empty string name.')
        inp = cb.get('input')
        if inp is not None and not isinstance(inp, (dict, str)):
            raise UpstreamStreamError(
                'malformed_tool_arguments',
                f'Anthropic tool_use input must be an object or JSON string, got {type(inp).__name__}.',
            )
    return cb_type


def _anthropic_json_to_sse_frames(body: dict) -> list[SSEFrame]:
    content = body.get('content')
    stop_reason = body.get('stop_reason')
    if not isinstance(content, list) or not isinstance(stop_reason, str) or not stop_reason.strip():
        raise UpstreamStreamError(
            'invalid_upstream_json',
            'Non-streaming Anthropic response is missing content list or stop_reason.',
        )
    # Preserve malformed values for the same check used by streaming messages.
    usage = body.get('usage')
    frames: list[SSEFrame] = [
        SSEFrame(
            event='message_start',
            data={'type': 'message_start', 'message': {'usage': usage, 'stop_reason': stop_reason}},
        ),
    ]
    for i, blk in enumerate(content):
        cb_type = _validate_anthropic_content_block(blk, require_complete=True)
        assert isinstance(blk, dict)
        frames.append(SSEFrame(
            event='content_block_start',
            data={'type': 'content_block_start', 'index': i, 'content_block': blk},
        ))
        if cb_type == 'thinking' and blk.get('thinking'):
            frames.append(SSEFrame(
                event='content_block_delta',
                data={'type': 'content_block_delta', 'index': i, 'delta': {'type': 'thinking_delta', 'thinking': blk['thinking']}},
            ))
        frames.append(SSEFrame(event='content_block_stop', data={'type': 'content_block_stop', 'index': i}))
    frames.append(SSEFrame(
        event='message_delta',
        data={'type': 'message_delta', 'delta': {'stop_reason': stop_reason}},
    ))
    frames.append(SSEFrame(event='message_stop', data={'type': 'message_stop'}))
    return frames


def _require_anthropic_index(ev: dict) -> int:
    idx = ev.get('index')
    if type(idx) is not int or idx < 0:
        raise UpstreamStreamError('malformed_upstream_sse', f'Anthropic content block event has invalid index: {idx!r}.')
    return idx


def _record_anthropic_usage(state: _AnthropicStreamState, usage: object, assembler: ResponsesSSEAssembler) -> None:
    if usage is None:
        return
    if not isinstance(usage, dict):
        raise UpstreamStreamError('malformed_upstream_content', 'Anthropic usage field must be an object.')
    # Deltas contain cumulative counts. A later reading replaces its own field
    # without erasing other counts already observed at message_start.
    counts = state.token_counts
    for name in ('input_tokens', 'output_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens'):
        value = usage.get(name)
        if value is None:
            continue
        if type(value) is not int or value < 0:
            raise UpstreamStreamError(
                'malformed_upstream_content',
                f'Anthropic usage.{name} must be a non-negative integer, got {value!r}.',
            )
        counts[name] = value
    cached = counts.get('cache_read_input_tokens', 0)
    inputs = counts.get('input_tokens')
    if inputs is not None:
        inputs += cached + counts.get('cache_creation_input_tokens', 0)
    assembler.record_usage(input_tokens=inputs, output_tokens=counts.get('output_tokens'), cached_tokens=cached)


def _resolve_anthropic_event_type(frame_event: str, ev: dict) -> str:
    raw_type = ev.get('type')
    if raw_type is not None and not isinstance(raw_type, str):
        raise UpstreamStreamError('malformed_upstream_sse', 'Anthropic SSE payload type must be string.')
    fe = (frame_event or '').strip()
    dt = (raw_type or '').strip()
    if fe and dt and fe != dt:
        raise UpstreamStreamError('malformed_upstream_sse', f'Anthropic SSE event {fe!r} contradicted payload type {dt!r}.')
    return dt or fe


def _apply_anthropic_message_start(
    state: _AnthropicStreamState,
    ev: dict,
    assembler: ResponsesSSEAssembler,
    classify_fn,
    latch_fn,
) -> None:
    if state.saw_message_start:
        raise UpstreamStreamError('malformed_upstream_sse', 'Duplicate Anthropic message_start frame.')
    msg = ev.get('message')
    if not isinstance(msg, dict):
        raise UpstreamStreamError('malformed_upstream_sse', 'Anthropic message_start frame missing message object.')
    state.saw_message_start = True
    sr = msg.get('stop_reason')
    if sr is not None:
        if not isinstance(sr, str):
            raise UpstreamStreamError('malformed_upstream_sse', 'Anthropic stop_reason must be string or null.')
        if sr.strip():
            state.terminal_resolution = latch_fn(
                state.terminal_resolution,
                classify_fn('anthropic_messages', sr),
            )
    _record_anthropic_usage(state, msg.get('usage'), assembler)


def _apply_anthropic_block_start(
    state: _AnthropicStreamState,
    ev: dict,
    assembler: ResponsesSSEAssembler,
    norm_args_fn,
) -> bytes:
    if not state.saw_message_start:
        raise UpstreamStreamError('malformed_upstream_sse', 'Anthropic content_block_start arrived before message_start.')
    bidx = _require_anthropic_index(ev)
    if bidx in state.open_blocks:
        raise UpstreamStreamError('malformed_upstream_sse', f'Duplicate Anthropic content_block_start for index {bidx}.')
    cb = ev.get('content_block')
    cb_type = _validate_anthropic_content_block(cb, require_complete=False)
    assert isinstance(cb, dict)
    state.open_blocks.add(bidx)
    state.block_types[bidx] = cb_type
    out = bytearray()
    if cb_type == 'tool_use':
        out.extend(assembler.emit_tool_delta(
            bidx,
            call_id=cb.get('id') if isinstance(cb.get('id'), str) else None,
            name=cb['name'],
        ))
        norm_inp = norm_args_fn(cb.get('input'))
        if norm_inp.strip():
            state.prefilled[bidx] = norm_inp
    elif cb_type == 'text' and isinstance(cb.get('text'), str) and cb['text']:
        out.extend(assembler.emit_text_delta(cb['text']))
    return bytes(out)


def _apply_anthropic_block_delta_or_stop(
    state: _AnthropicStreamState,
    et: str,
    ev: dict,
    assembler: ResponsesSSEAssembler,
    norm_args_fn,
) -> bytes:
    bidx = _require_anthropic_index(ev)
    if bidx not in state.open_blocks:
        raise UpstreamStreamError('malformed_upstream_sse', f'Anthropic {et} for unopened index {bidx}.')
    out = bytearray()
    if et == 'content_block_delta':
        d = ev.get('delta')
        if not isinstance(d, dict) or d.get('type') not in _VALID_ANTHROPIC_DELTA_TYPES:
            raise UpstreamStreamError('malformed_upstream_content', 'Anthropic content_block_delta has invalid delta.')
        dt = d['type']
        if dt == 'thinking_delta':
            if not isinstance(d.get('thinking'), str):
                raise UpstreamStreamError('malformed_upstream_content', 'Anthropic thinking_delta requires string thinking.')
            out.extend(assembler.emit_reasoning_delta(d['thinking']))
        elif dt == 'text_delta':
            if not isinstance(d.get('text'), str):
                raise UpstreamStreamError('malformed_upstream_content', 'Anthropic text_delta requires string text.')
            out.extend(assembler.emit_text_delta(d['text']))
        elif dt == 'input_json_delta':
            norm_pj = norm_args_fn(d.get('partial_json'))
            if norm_pj:
                state.saw_delta.add(bidx)
                out.extend(assembler.emit_tool_delta(bidx, args_delta=norm_pj))
        return bytes(out)
    if bidx in state.prefilled and bidx not in state.saw_delta:
        out.extend(assembler.emit_tool_delta(bidx, args_delta=state.prefilled.pop(bidx)))
    else:
        state.prefilled.pop(bidx, None)
    if state.block_types.get(bidx) == 'tool_use':
        out.extend(assembler.close_tool_slot(bidx))
    state.open_blocks.remove(bidx)
    return bytes(out)


def _apply_anthropic_message_tail(
    state: _AnthropicStreamState,
    et: str,
    ev: dict,
    assembler: ResponsesSSEAssembler,
    classify_fn,
    latch_fn,
) -> None:
    if not state.saw_message_start:
        raise UpstreamStreamError('malformed_upstream_sse', f'Anthropic {et} arrived before message_start.')
    if et == 'message_stop':
        state.saw_message_stop = True
        return
    delta = ev.get('delta')
    if not isinstance(delta, dict):
        raise UpstreamStreamError('malformed_upstream_sse', 'Anthropic message_delta missing delta object.')
    sr = delta.get('stop_reason')
    if sr is not None:
        if not isinstance(sr, str):
            raise UpstreamStreamError('malformed_upstream_sse', 'Anthropic message_delta stop_reason must be string.')
        if sr.strip():
            state.terminal_resolution = latch_fn(
                state.terminal_resolution,
                classify_fn('anthropic_messages', sr),
            )
    _record_anthropic_usage(state, ev.get('usage'), assembler)


def _step_anthropic_event(
    state: _AnthropicStreamState,
    et: str,
    ev: dict,
    assembler: ResponsesSSEAssembler,
    helpers: tuple,
) -> bytes:
    classify_fn, latch_fn, norm_args_fn = helpers
    if et == 'message_start':
        _apply_anthropic_message_start(state, ev, assembler, classify_fn, latch_fn)
        return b''
    if et == 'content_block_start':
        return _apply_anthropic_block_start(state, ev, assembler, norm_args_fn)
    if et in ('content_block_delta', 'content_block_stop'):
        return _apply_anthropic_block_delta_or_stop(state, et, ev, assembler, norm_args_fn)
    if et in ('message_delta', 'message_stop'):
        _apply_anthropic_message_tail(state, et, ev, assembler, classify_fn, latch_fn)
    return b''


def _finalize_anthropic_state(state: _AnthropicStreamState, assembler: ResponsesSSEAssembler, finalize_fn) -> bytes:
    if not state.saw_message_start:
        return assembler.emit_failed('empty_upstream_stream', 'Anthropic SSE stream ended without message_start.')
    if state.open_blocks:
        return assembler.emit_failed(
            'upstream_stream_truncated',
            f'Anthropic SSE stream ended with unclosed content blocks: {sorted(state.open_blocks)}.',
        )
    if not state.saw_message_stop:
        return assembler.emit_failed('upstream_stream_truncated', 'Anthropic SSE stream ended before message_stop.')
    if state.terminal_resolution is None:
        return assembler.emit_failed('upstream_stream_incomplete', 'Anthropic SSE stream ended without a terminal stop_reason.')
    return finalize_fn(assembler, state.terminal_resolution)


def consume_anthropic_stream(
    resp,
    ctype: str,
    assembler: ResponsesSSEAssembler,
    handler,
    *,
    want_json: bool,
    io_helpers: tuple,
) -> bytes:
    classify_ct, read_json_fn, extract_err_fn, classify_fn, latch_fn, norm_args_fn, finalize_fn = io_helpers
    # Both counts must arrive before we can report a measured total.
    assembler.input_tokens = assembler.output_tokens = None
    wire_fmt = classify_ct(ctype)
    if wire_fmt is None:
        return assembler.emit_failed(
            'unsupported_upstream_content_type',
            f'Unsupported upstream Content-Type for Anthropic Messages: {ctype or "missing"}.',
        )
    state = _AnthropicStreamState()
    try:
        if wire_fmt == 'json':
            body, read_err = read_json_fn(resp)
            if read_err is not None:
                return assembler.emit_failed(*read_err)
            if err := extract_err_fn(body):
                return assembler.emit_failed(*err)
            frame_iter = iter(_anthropic_json_to_sse_frames(body))
        else:
            frame_iter = iter_sse_frames(resp)
        step_helpers = (classify_fn, latch_fn, norm_args_fn)
        for frame in frame_iter:
            if frame.is_done:
                break
            if frame.data is None:
                continue
            if err := extract_err_fn(frame.data, event_name=frame.event):
                return assembler.emit_failed(*err)
            et = _resolve_anthropic_event_type(frame.event, frame.data)
            if et == 'ping':
                continue
            out = _step_anthropic_event(state, et, frame.data, assembler, step_helpers)
            if state.saw_message_stop:
                break
            if out and not want_json and handler is not None:
                handler.wfile.write(out)
                handler.wfile.flush()
    except UpstreamStreamError as exc:
        return assembler.emit_failed(exc.code, exc.message)
    return _finalize_anthropic_state(state, assembler, finalize_fn)
