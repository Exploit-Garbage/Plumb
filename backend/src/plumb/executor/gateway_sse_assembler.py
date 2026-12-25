"""Strict W3C SSE frame parser and Responses API SSE assembler.

Enforces:
- Fail-closed SSE parsing (never silently drops malformed JSON frames or truncated EOF lines);
- Three-state terminal output item closing (``completed`` validates JSON tool arguments, while
  ``incomplete`` / ``failed`` keep open items ``incomplete`` without emitting ``.done`` frames);
- Immutable ``(item_id, call_id, name)`` once ``response.output_item.added`` is emitted, while
  capturing late-arriving upstream ``call_id`` aliases for multi-turn KV-cache continuity.
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass
import json
import time
import uuid

MAX_SSE_LINE_BUFFER_BYTES = 8 * 1024 * 1024


class UpstreamStreamError(Exception):
    """Fail-closed error raised when an upstream SSE stream is truncated or malformed."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class SSEFrame:
    event: str
    data: dict | None
    is_done: bool = False


def _parse_sse_block(event_name: str, data_lines: list[str]) -> SSEFrame | None:
    if not data_lines:
        return None
    raw = '\n'.join(data_lines).strip()
    if not raw:
        return None
    if raw == '[DONE]':
        return SSEFrame(event=event_name, data=None, is_done=True)
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        if event_name.strip().lower() == 'error':
            return SSEFrame(
                event='error',
                data={'type': 'error', 'error': {'code': 'upstream_stream_error', 'message': raw[:1000]}},
                is_done=False,
            )
        raise UpstreamStreamError(
            'malformed_upstream_sse',
            f'Upstream SSE frame contained malformed JSON: {exc.msg}',
        ) from None
    if not isinstance(obj, dict):
        if event_name.strip().lower() == 'error':
            return SSEFrame(
                event='error',
                data={'type': 'error', 'error': {'code': 'upstream_stream_error', 'message': str(obj)[:1000]}},
                is_done=False,
            )
        raise UpstreamStreamError(
            'malformed_upstream_sse',
            'Upstream SSE frame payload was not a JSON object.',
        )
    return SSEFrame(event=event_name, data=obj, is_done=False)


def _decode_sse_line(line: bytearray) -> str:
    try:
        return line.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise UpstreamStreamError(
            'invalid_upstream_utf8',
            f'Upstream SSE stream contained invalid UTF-8 bytes: {exc.reason}',
        ) from None


def _consume_sse_line(
    raw_line: str,
    event_name: str,
    data_lines: list[str],
) -> tuple[str, list[str], SSEFrame | None]:
    line = raw_line.removesuffix('\r')
    if not line:
        frame = _parse_sse_block(event_name, data_lines)
        return '', [], frame
    if line.startswith(':'):
        return event_name, data_lines, None
    field, sep, value = line.partition(':')
    if not sep:
        return event_name, data_lines, None
    if value.startswith(' '):
        value = value[1:]
    if field == 'event':
        return value.strip(), data_lines, None
    if field == 'data':
        data_lines.append(value)
    return event_name, data_lines, None


def _iter_sse_lines(http_resp):
    # LF cannot occur inside a UTF-8 character. Keeping the unfinished line as
    # bytes makes both the limit and decoding independent of socket boundaries.
    pending = bytearray()
    strip_bom = True
    while True:
        chunk = http_resp.read1(16384) if hasattr(http_resp, 'read1') else http_resp.read(4096)
        if not chunk:
            if _decode_sse_line(pending).strip():
                raise UpstreamStreamError(
                    'upstream_stream_truncated',
                    'Upstream SSE stream ended mid-line without a terminating newline.',
                )
            return
        for index, fragment in enumerate(chunk.split(b'\n')):
            if index:
                yield _decode_sse_line(pending)
                pending.clear()
                strip_bom = False
            pending.extend(fragment)
            if strip_bom and pending.startswith(codecs.BOM_UTF8):
                del pending[:len(codecs.BOM_UTF8)]
                strip_bom = False
            line_bytes = len(pending) - int(pending.endswith(b'\r'))
            if line_bytes > MAX_SSE_LINE_BUFFER_BYTES:
                raise UpstreamStreamError('upstream_payload_too_large', 'Upstream SSE line exceeded 8 MiB limit.')


def iter_sse_frames(http_resp):
    """Yield strictly validated ``SSEFrame`` records from an HTTP response stream."""
    event_name = ''
    data_lines: list[str] = []
    for raw_line in _iter_sse_lines(http_resp):
        event_name, data_lines, frame = _consume_sse_line(raw_line, event_name, data_lines)
        if frame is not None:
            yield frame
    if data_lines and (frame := _parse_sse_block(event_name, data_lines)) is not None:
        yield frame


def _iter_sse_events(http_resp):
    """Backwards-compatible dict iterator over ``iter_sse_frames`` (stops at ``[DONE]``)."""
    for frame in iter_sse_frames(http_resp):
        if frame.is_done:
            break
        if frame.data is not None:
            yield frame.data


def _is_valid_tool_args_json(raw: str) -> bool:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return False
    return isinstance(parsed, dict)


class ResponsesSSEAssembler:
    """Stateful streaming builder producing authentic OpenAI Responses API SSE frames."""

    def __init__(self, *, model: str, want_json: bool = False):
        self.model, self.want_json = model, want_json
        self.response_id, self.created_at, self.seq = f'resp_{uuid.uuid4().hex[:24]}', int(time.time()), 0
        self.output_items: list[dict] = []
        self._started = False
        self._reasoning_idx: int | None = None
        self._reasoning_id: str | None = None
        self._reasoning_chunks: list[str] = []
        self._msg_idx: int | None = None
        self._msg_id: str | None = None
        self._msg_chunks: list[str] = []
        self._tools: dict[int, dict] = {}
        self.input_tokens: int | None = 0
        self.output_tokens: int | None = 0
        self.cached_tokens = self.reasoning_tokens = 0
        self.terminal_status: str | None = None
        self.incomplete_reason: str | None = None
        self.failed_error: dict | None = None
        self._terminal_emitted: bool = False
        self.late_call_id_aliases: dict[str, str] = {}

    def has_tool_calls(self) -> bool:
        return bool(self._tools)

    def _frame(self, event_type: str, data: dict) -> bytes:
        self.seq += 1
        if self.want_json:
            return b''
        body = {'type': event_type, 'sequence_number': self.seq, **data}
        return f'event: {event_type}\ndata: {json.dumps(body, ensure_ascii=False)}\n\n'.encode('utf-8')

    def ensure_started(self) -> bytes:
        if self._started:
            return b''
        self._started = True
        base = {
            'id': self.response_id,
            'object': 'response',
            'created_at': self.created_at,
            'status': 'in_progress',
            'model': self.model,
            'output': [],
        }
        return (
            self._frame('response.created', {'response': base})
            + self._frame('response.in_progress', {'response': base})
        )

    def _emit_part_delta(self, kind: str, delta: str) -> bytes:
        if not delta:
            return b''
        is_rs = kind == 'reasoning'
        out = bytearray(
            self.ensure_started()
            + (self._close_message_if_open() if is_rs else self._close_reasoning_if_open())
        )
        idx_attr, id_attr, chunks = (
            ('_reasoning_idx', '_reasoning_id', self._reasoning_chunks)
            if is_rs
            else ('_msg_idx', '_msg_id', self._msg_chunks)
        )
        if getattr(self, idx_attr) is None:
            idx, item_id = len(self.output_items), f'{"rs" if is_rs else "msg"}_{uuid.uuid4().hex[:16]}'
            setattr(self, idx_attr, idx)
            setattr(self, id_attr, item_id)
            item = (
                {'id': item_id, 'type': 'reasoning', 'summary': []}
                if is_rs
                else {'id': item_id, 'type': 'message', 'status': 'in_progress', 'role': 'assistant', 'content': []}
            )
            self.output_items.append(item)
            out.extend(self._frame('response.output_item.added', {'output_index': idx, 'item': item}))
            if is_rs:
                out.extend(self._frame(
                    'response.reasoning_summary_part.added',
                    {'item_id': item_id, 'output_index': idx, 'summary_index': 0, 'part': {'type': 'summary_text', 'text': ''}},
                ))
            else:
                out.extend(self._frame(
                    'response.content_part.added',
                    {'item_id': item_id, 'output_index': idx, 'content_index': 0, 'part': {'type': 'output_text', 'text': '', 'annotations': []}},
                ))
        chunks.append(delta)
        idx_key = 'summary_index' if is_rs else 'content_index'
        ev_name = 'response.reasoning_summary_text.delta' if is_rs else 'response.output_text.delta'
        out.extend(self._frame(
            ev_name,
            {'item_id': getattr(self, id_attr), 'output_index': getattr(self, idx_attr), idx_key: 0, 'delta': delta},
        ))
        return bytes(out)

    def _close_part_if_open(self, kind: str, *, completed: bool = True) -> bytes:
        is_rs = kind == 'reasoning'
        idx_attr, id_attr, chunks = (
            ('_reasoning_idx', '_reasoning_id', self._reasoning_chunks)
            if is_rs
            else ('_msg_idx', '_msg_id', self._msg_chunks)
        )
        idx, item_id = getattr(self, idx_attr), getattr(self, id_attr)
        if idx is None:
            return b''
        full = ''.join(chunks)
        chunks.clear()
        setattr(self, idx_attr, None)
        setattr(self, id_attr, None)
        if is_rs:
            part = {'type': 'summary_text', 'text': full}
            item = {'id': item_id, 'type': 'reasoning', 'summary': [part]}
            if not completed:
                item['status'] = 'incomplete'
                self.output_items[idx] = item
                return b''
            self.output_items[idx] = item
            return (
                self._frame('response.reasoning_summary_text.done', {'item_id': item_id, 'output_index': idx, 'summary_index': 0, 'text': full})
                + self._frame('response.reasoning_summary_part.done', {'item_id': item_id, 'output_index': idx, 'summary_index': 0, 'part': part})
                + self._frame('response.output_item.done', {'output_index': idx, 'item': item})
            )
        part = {'type': 'output_text', 'text': full, 'annotations': []}
        item = {
            'id': item_id,
            'type': 'message',
            'status': 'completed' if completed else 'incomplete',
            'role': 'assistant',
            'content': [part],
        }
        self.output_items[idx] = item
        if not completed:
            return b''
        return (
            self._frame('response.output_text.done', {'item_id': item_id, 'output_index': idx, 'content_index': 0, 'text': full})
            + self._frame('response.content_part.done', {'item_id': item_id, 'output_index': idx, 'content_index': 0, 'part': part})
            + self._frame('response.output_item.done', {'output_index': idx, 'item': item})
        )

    def emit_reasoning_delta(self, delta: str) -> bytes:
        return self._emit_part_delta('reasoning', delta)

    def _close_reasoning_if_open(self, *, completed: bool = True) -> bytes:
        return self._close_part_if_open('reasoning', completed=completed)

    def emit_text_delta(self, delta: str) -> bytes:
        return self._emit_part_delta('message', delta)

    def _close_message_if_open(self, *, completed: bool = True) -> bytes:
        return self._close_part_if_open('message', completed=completed)

    def _open_tool_item(self, entry: dict) -> bytes:
        entry['added_emitted'] = True
        idx = entry['output_index']
        item = {
            'id': entry['item_id'],
            'type': 'function_call',
            'status': 'in_progress',
            'call_id': entry['call_id'],
            'name': entry['name'],
            'arguments': '',
        }
        self.output_items[idx] = item
        out = bytearray(self._frame('response.output_item.added', {'output_index': idx, 'item': item}))
        if entry['pending_args']:
            flushed = ''.join(entry['pending_args'])
            entry['pending_args'].clear()
            out.extend(self._frame(
                'response.function_call_arguments.delta',
                {'item_id': entry['item_id'], 'output_index': idx, 'delta': flushed},
            ))
        return bytes(out)

    def _ensure_tool_slot_entry(self, slot: int, call_id: str | None, name: str | None) -> dict:
        entry = self._tools.get(slot)
        if entry is None:
            idx, iid = len(self.output_items), f'fc_{uuid.uuid4().hex[:16]}'
            cid = call_id or f'call_{uuid.uuid4().hex[:16]}'
            self.output_items.append({
                'id': iid, 'type': 'function_call', 'status': 'in_progress',
                'call_id': cid, 'name': name or '', 'arguments': '',
            })
            entry = {
                'output_index': idx, 'item_id': iid, 'call_id': cid,
                'has_explicit_call_id': bool(call_id), 'name': name or '',
                'args_chunks': [], 'pending_args': [], 'added_emitted': False, 'closed': False,
            }
            self._tools[slot] = entry
            return entry
        if call_id and not entry['has_explicit_call_id']:
            if not entry['added_emitted']:
                entry['call_id'] = call_id
            elif call_id != entry['call_id']:
                self.late_call_id_aliases[entry['call_id']] = call_id
            entry['has_explicit_call_id'] = True
        if name and not entry['name'] and not entry['added_emitted']:
            entry['name'] = name
        return entry

    def emit_tool_delta(
        self,
        slot: int,
        *,
        call_id: str | None = None,
        name: str | None = None,
        args_delta: str = '',
    ) -> bytes:
        out = bytearray(self.ensure_started() + self._close_reasoning_if_open() + self._close_message_if_open())
        entry = self._ensure_tool_slot_entry(slot, call_id, name)
        if entry['name'] and not entry['added_emitted']:
            out.extend(self._open_tool_item(entry))
        if args_delta:
            entry['args_chunks'].append(args_delta)
            if entry['added_emitted']:
                out.extend(self._frame(
                    'response.function_call_arguments.delta',
                    {'item_id': entry['item_id'], 'output_index': entry['output_index'], 'delta': args_delta},
                ))
            else:
                entry['pending_args'].append(args_delta)
        return bytes(out)

    def close_tool_slot(self, slot: int) -> bytes:
        """Close one completed tool slot early (e.g. on Anthropic ``content_block_stop``)."""
        entry = self._tools.get(slot)
        if entry is None or entry['closed']:
            return b''
        raw_args = ''.join(entry['args_chunks'])
        full_args = raw_args if raw_args.strip() else '{}'
        if not entry['name'] or not _is_valid_tool_args_json(full_args):
            return b''
        out = bytearray()
        if not entry['added_emitted']:
            out.extend(self._open_tool_item(entry))
        entry['closed'] = True
        idx = entry['output_index']
        item = {
            'id': entry['item_id'],
            'type': 'function_call',
            'status': 'completed',
            'call_id': entry['call_id'],
            'name': entry['name'],
            'arguments': full_args,
        }
        self.output_items[idx] = item
        out.extend(self._frame(
            'response.function_call_arguments.done',
            {'item_id': entry['item_id'], 'output_index': idx, 'arguments': full_args},
        ))
        out.extend(self._frame('response.output_item.done', {'output_index': idx, 'item': item}))
        return bytes(out)

    def _validate_open_tools_for_completion(self) -> tuple[str, str] | None:
        for slot in sorted(self._tools):
            entry = self._tools[slot]
            if entry['closed']:
                continue
            if not entry['name']:
                return ('malformed_tool_call', 'Upstream tool call ended without a function name.')
            raw_args = ''.join(entry['args_chunks'])
            full_args = raw_args if raw_args.strip() else '{}'
            if not _is_valid_tool_args_json(full_args):
                return (
                    'malformed_tool_arguments',
                    f'Upstream tool call {entry["name"]!r} ended with incomplete or non-object JSON arguments.',
                )
        return None

    def _close_tools(self, *, completed: bool = True) -> bytes:
        out = bytearray()
        remove_indices: list[int] = []
        for slot in sorted(self._tools):
            entry = self._tools[slot]
            if entry['closed']:
                continue
            entry['closed'] = True
            idx = entry['output_index']
            raw_args = ''.join(entry['args_chunks'])
            if completed:
                if not entry['added_emitted']:
                    out.extend(self._open_tool_item(entry))
                full_args = raw_args if raw_args.strip() else '{}'
                item = {
                    'id': entry['item_id'],
                    'type': 'function_call',
                    'status': 'completed',
                    'call_id': entry['call_id'],
                    'name': entry['name'],
                    'arguments': full_args,
                }
                self.output_items[idx] = item
                out.extend(self._frame(
                    'response.function_call_arguments.done',
                    {'item_id': entry['item_id'], 'output_index': idx, 'arguments': full_args},
                ))
                out.extend(self._frame('response.output_item.done', {'output_index': idx, 'item': item}))
            else:
                if not entry['added_emitted']:
                    remove_indices.append(idx)
                else:
                    # Keep partial arguments verbatim and never emit .done for non-completed terminals.
                    self.output_items[idx] = {
                        'id': entry['item_id'],
                        'type': 'function_call',
                        'status': 'incomplete',
                        'call_id': entry['call_id'],
                        'name': entry['name'],
                        'arguments': raw_args,
                    }
        for idx in sorted(remove_indices, reverse=True):
            if 0 <= idx < len(self.output_items):
                self.output_items.pop(idx)
        return bytes(out)

    def record_usage(
        self,
        *,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cached_tokens: int | None = None,
        reasoning_tokens: int | None = None,
    ) -> None:
        if isinstance(input_tokens, int) and input_tokens >= 0:
            self.input_tokens = input_tokens
        if isinstance(output_tokens, int) and output_tokens >= 0:
            self.output_tokens = output_tokens
        if isinstance(cached_tokens, int) and cached_tokens >= 0:
            self.cached_tokens = cached_tokens
        if isinstance(reasoning_tokens, int) and reasoning_tokens >= 0:
            self.reasoning_tokens = reasoning_tokens

    def final_response_object(
        self,
        *,
        status: str = 'completed',
        incomplete_reason: str | None = None,
        error: dict | None = None,
    ) -> dict:
        resp: dict = {
            'id': self.response_id,
            'object': 'response',
            'created_at': self.created_at,
            'status': status,
            'model': self.model,
            'output': list(self.output_items),
            'usage': None if self.input_tokens is None or self.output_tokens is None else {
                'input_tokens': self.input_tokens,
                'input_tokens_details': {'cached_tokens': self.cached_tokens},
                'output_tokens': self.output_tokens,
                'output_tokens_details': {'reasoning_tokens': self.reasoning_tokens},
                'total_tokens': self.input_tokens + self.output_tokens,
            },
        }
        if incomplete_reason:
            resp['incomplete_details'] = {'reason': incomplete_reason}
        if error is not None:
            resp['error'] = error
        return resp

    def _emit_terminal(
        self,
        event_type: str,
        status: str,
        *,
        incomplete_reason: str | None = None,
        error: dict | None = None,
    ) -> bytes:
        if self._terminal_emitted:
            if self.want_json:
                final_obj = self.final_response_object(
                    status=self.terminal_status or status,
                    incomplete_reason=self.incomplete_reason,
                    error=self.failed_error,
                )
                body = (
                    {'error': {**self.failed_error, 'type': self.failed_error['code']}}
                    if self.failed_error
                    else final_obj
                )
                return json.dumps(body, ensure_ascii=False).encode('utf-8')
            return b''
        self._terminal_emitted = True
        completed = status == 'completed'
        self.terminal_status = status
        self.incomplete_reason = incomplete_reason
        self.failed_error = dict(error) if error is not None else None
        out = bytearray(
            self.ensure_started()
            + self._close_reasoning_if_open(completed=completed)
            + self._close_message_if_open(completed=completed)
            + self._close_tools(completed=completed)
        )
        final_obj = self.final_response_object(status=status, incomplete_reason=incomplete_reason, error=error)
        if self.want_json:
            body = {'error': {**error, 'type': error['code']}} if error else final_obj
            return json.dumps(body, ensure_ascii=False).encode('utf-8')
        out.extend(self._frame(event_type, {'response': final_obj}))
        return bytes(out)

    def finish(self) -> bytes:
        invalid = self._validate_open_tools_for_completion()
        if invalid is not None:
            return self.emit_failed(*invalid)
        return self._emit_terminal('response.completed', 'completed')

    def emit_incomplete(self, reason: str = 'max_output_tokens') -> bytes:
        return self._emit_terminal('response.incomplete', 'incomplete', incomplete_reason=reason)

    def emit_failed(self, code: str = 'upstream_error', message: str = 'Upstream model stream failed.') -> bytes:
        return self._emit_terminal(
            'response.failed',
            'failed',
            error={
                'code': str(code or 'upstream_error'),
                'message': str(message or 'Upstream model stream failed.'),
            },
        )
