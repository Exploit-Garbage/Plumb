"""Request translation between OpenAI Responses API and Chat Completions / Anthropic Messages.

Handles:
- Unified protocol inference (``infer_default_protocol``);
- Multi-turn event canonicalization (``_canonicalize_turn_events``) preserving strict tool-call /
  tool-result adjacency for OpenAI Chat and leading ``tool_result`` blocks for Anthropic;
- Full ``tool_choice`` normalization (including Anthropic ``{"type": "none"}`` and ``allowed_tools``);
- JSON Schema retention across fallback Chat Completions and Anthropic even when ``tools`` are present.
"""

from __future__ import annotations

from ipaddress import ip_address
import hashlib
import json
import os
import re
from urllib.parse import urlsplit, urlunsplit
import uuid
from typing import Mapping

SUPPORTED_PROTOCOLS = frozenset({'responses', 'chat_completions', 'anthropic_messages'})
LOOPBACK_PLACEHOLDER_TOKEN = 'plumb-local-no-key'
LEGACY_KEYLESS_PLACEHOLDERS = frozenset({'ollama-local', LOOPBACK_PLACEHOLDER_TOKEN})
_ANTHROPIC_TOOL_ID_RE = re.compile(r'^[a-zA-Z0-9_-]{1,64}$')


def normalize_responses_wire_base_url(base_url: str) -> str:
    """Strip accidental trailing ``/responses`` so Codex ``wire_api='responses'`` never hits ``/responses/responses``."""
    raw = (base_url or '').strip()
    if not raw:
        return raw
    parsed = urlsplit(raw)
    clean_path = parsed.path.rstrip('/')
    if clean_path.endswith('/responses'):
        clean_path = clean_path[:-len('/responses')]
        return urlunsplit((parsed.scheme, parsed.netloc, clean_path, parsed.query, parsed.fragment))
    return raw


def resolve_upstream_target_path(base_url_or_path: str, protocol: str, *, query: str = '') -> str:
    """Single source of truth for upstream HTTP target paths across gateway, CodexProvider, and onboarding."""
    if '://' in (base_url_or_path or ''):
        parsed = urlsplit(base_url_or_path)
        raw_path = parsed.path
        effective_query = query or parsed.query
    else:
        raw_path = base_url_or_path or ''
        effective_query = query

    clean = raw_path.rstrip('/')
    if protocol == 'anthropic_messages':
        full = clean if clean.endswith('/messages') else f"{clean or '/v1'}/messages"
    elif protocol == 'chat_completions':
        full = clean if clean.endswith('/chat/completions') else f"{clean or '/v1'}/chat/completions"
    elif protocol == 'responses':
        full = clean if clean.endswith('/responses') else f'{clean}/responses'
    else:
        raise ValueError(f'Unsupported model protocol: {protocol!r}')
    if not full.startswith('/'):
        full = f'/{full}'
    return f'{full}?{effective_query}' if effective_query else full


def build_upstream_headers(protocol: str, api_key: str, *, accept: str = 'text/event-stream') -> dict[str, str]:
    """Single source of truth for upstream HTTP auth/protocol headers."""
    headers = {'Content-Type': 'application/json', 'Accept': accept}
    key = (api_key or '').strip()
    has_key = bool(key and key not in LEGACY_KEYLESS_PLACEHOLDERS)
    if protocol == 'anthropic_messages':
        headers['anthropic-version'] = '2023-06-01'
        if has_key:
            headers['x-api-key'] = key
    elif has_key:
        headers['Authorization'] = f'Bearer {key}'
    return headers


def _is_loopback_or_lan_url(base_url: str) -> bool:
    try:
        parsed = urlsplit(base_url)
    except ValueError:
        return False
    if parsed.scheme != 'http' or not parsed.hostname:
        return False
    host = parsed.hostname.strip().lower()
    if host in ('localhost', 'host.docker.internal', 'gateway.docker.internal') or host.endswith('.local'):
        return True
    try:
        addr = ip_address(host)
        return bool(addr.is_loopback or addr.is_private or addr.is_link_local)
    except ValueError:
        return False


def infer_default_protocol(base_url: str, model_name: str = '') -> str:
    """Infer wire protocol from an upstream model endpoint URL (and optional model name)."""
    low_url = (base_url or '').strip().lower()
    low_model = (model_name or '').strip().lower()
    if 'anthropic' in low_url or (low_model.startswith('claude') and 'openai' not in low_url):
        return 'anthropic_messages'
    if (
        any(
            marker in low_url
            for marker in ('deepseek', 'ollama', 'vllm', 'lmstudio', 'sglang', ':11434', ':8000', ':1234')
        )
        or (':' in low_model and not low_model.startswith(('gpt-', 'o1', 'o3', 'o4', 'codex')))
        or any(tok in low_model for tok in ('ollama', 'deepseek', 'qwen', 'llama', 'mistral', 'glm'))
        or _is_loopback_or_lan_url(base_url)
    ):
        return 'chat_completions'
    return 'responses'


def _sanitize_anthropic_tool_id(raw_id: str) -> str:
    text = str(raw_id or '').strip()
    if text and _ANTHROPIC_TOOL_ID_RE.fullmatch(text):
        return text
    prefix = re.sub(r'[^a-zA-Z0-9_-]', '_', text).strip('_')[:40] or 'toolu'
    return f'{prefix}_{hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]}'[:64]


def _extract_text_parts(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return ''.join(
            part if isinstance(part, str) else part['text']
            for part in content
            if isinstance(part, str)
            or (
                isinstance(part, dict)
                and isinstance(part.get('text'), str)
                and (
                    part.get('type') in ('input_text', 'output_text', 'text', 'summary_text')
                    or 'text' in part
                )
            )
        )
    if isinstance(content, dict) and isinstance(content.get('text'), str):
        return content['text']
    return '' if content is None else str(content)


def _stringify_tool_output(output) -> str:
    if isinstance(output, str):
        return output
    if isinstance(output, list):
        return '\n'.join(
            x if isinstance(x, str)
            else x['text'] if (isinstance(x, dict) and isinstance(x.get('text'), str))
            else json.dumps(x, ensure_ascii=False)
            for x in output
        )
    if output is None:
        return ''
    if isinstance(output, dict):
        return (
            output['text']
            if (isinstance(output.get('text'), str) and len(output) <= 2)
            else json.dumps(output, ensure_ascii=False)
        )
    return str(output)


def _extract_json_schema_spec(payload: dict) -> tuple[str | None, dict | None, bool]:
    text_cfg = payload.get('text')
    fmt = text_cfg.get('format') if isinstance(text_cfg, dict) else None
    if not isinstance(fmt, dict):
        fmt = payload.get('response_format') if isinstance(payload.get('response_format'), dict) else None
    if not isinstance(fmt, dict):
        return None, None, False
    if fmt.get('type') == 'json_object':
        return 'json_object', None, False
    if fmt.get('type') == 'json_schema':
        nested = fmt.get('json_schema') if isinstance(fmt.get('json_schema'), dict) else fmt
        schema = nested.get('schema') if isinstance(nested.get('schema'), dict) else None
        return 'json_schema', schema, bool(nested.get('strict', True))
    return None, None, False


def _normalize_function_tools_for_chat(tools) -> list[dict]:
    if not isinstance(tools, list):
        return []
    out: list[dict] = []
    for raw in tools:
        if not isinstance(raw, dict) or raw.get('type') != 'function':
            continue
        if isinstance(raw.get('function'), dict):
            fn = dict(raw['function'])
        else:
            fn = {
                'name': raw.get('name', ''),
                'description': raw.get('description', ''),
                'parameters': raw.get('parameters') or {'type': 'object', 'properties': {}},
            }
            if isinstance(raw.get('strict'), bool):
                fn['strict'] = raw['strict']
        if fn.get('name'):
            out.append({'type': 'function', 'function': fn})
    return out


def _normalize_function_tools_for_anthropic(tools) -> list[dict]:
    out: list[dict] = []
    for item in _normalize_function_tools_for_chat(tools):
        fn = item['function']
        schema = fn.get('parameters')
        if not isinstance(schema, dict) or schema.get('type') != 'object':
            schema = {'type': 'object', 'properties': {}}
        out.append({'name': fn['name'], 'description': fn.get('description') or '', 'input_schema': schema})
    return out


def _normalize_tool_choice(raw_tc, tools: list[dict], *, target: str) -> tuple[list[dict], object | None, str]:
    """Filter ``tools`` (for ``allowed_tools``) and project ``tool_choice`` for Chat or Anthropic.

    Returns ``(filtered_tools, mapped_choice_or_None, normalized_mode)`` where ``normalized_mode``
    is one of ``'auto'``, ``'none'``, ``'required'``, ``'function'``, or ``'unset'``.
    """
    filtered = list(tools)
    mode = 'unset'
    chosen_name: str | None = None

    def _tool_name(entry: dict) -> str:
        return str(entry['function']['name']) if target == 'chat' else str(entry['name'])

    if isinstance(raw_tc, str):
        if raw_tc in ('auto', 'none', 'required'):
            mode = raw_tc
        elif raw_tc == 'any':
            mode = 'required'
    elif isinstance(raw_tc, dict):
        tc_type = raw_tc.get('type')
        if tc_type in ('auto', 'none', 'required'):
            mode = str(tc_type)
        elif tc_type == 'any':
            mode = 'required'
        elif tc_type in ('function', 'tool'):
            nested_fn = raw_tc.get('function') if isinstance(raw_tc.get('function'), dict) else {}
            name = raw_tc.get('name') or nested_fn.get('name')
            if isinstance(name, str) and name.strip():
                mode = 'function'
                chosen_name = name.strip()
        elif tc_type == 'allowed_tools':
            allowed_names: set[str] = set()
            for item in (raw_tc.get('tools') or ()):
                if isinstance(item, dict):
                    n = item.get('name') or (
                        item.get('function', {}).get('name')
                        if isinstance(item.get('function'), dict)
                        else None
                    )
                    if isinstance(n, str) and n.strip():
                        allowed_names.add(n.strip())
                elif isinstance(item, str) and item.strip():
                    allowed_names.add(item.strip())
            if allowed_names:
                filtered = [t for t in filtered if _tool_name(t) in allowed_names]
            sub_mode = str(raw_tc.get('mode') or 'auto').strip().lower()
            if sub_mode in ('auto', 'none', 'required'):
                mode = sub_mode
            elif sub_mode == 'any':
                mode = 'required'
            else:
                mode = 'auto'

    if not filtered:
        return [], None, 'none'

    if mode == 'unset':
        return filtered, None, 'unset'
    if target == 'chat':
        if mode in ('auto', 'none', 'required'):
            return filtered, mode, mode
        if mode == 'function' and chosen_name:
            return filtered, {'type': 'function', 'function': {'name': chosen_name}}, 'function'
        return filtered, None, 'unset'
    # Anthropic Messages 2023-06-01
    if mode == 'none':
        return filtered, {'type': 'none'}, 'none'
    if mode == 'auto':
        return filtered, {'type': 'auto'}, 'auto'
    if mode == 'required':
        return filtered, {'type': 'any'}, 'required'
    if mode == 'function' and chosen_name:
        return filtered, {'type': 'tool', 'name': chosen_name}, 'function'
    return filtered, None, 'unset'


def _normalize_call_arguments_for_input(raw_args: object, *, is_custom: bool = False) -> tuple[str, dict]:
    if isinstance(raw_args, dict):
        return json.dumps(raw_args, ensure_ascii=False), raw_args
    if raw_args is None:
        return '{}', {}
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return '{}', {}
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return raw_args, parsed
            wrapped = {'input' if is_custom else '_raw': parsed}
            return (json.dumps(wrapped, ensure_ascii=False) if is_custom else raw_args), wrapped
        except json.JSONDecodeError:
            wrapped = {'input' if is_custom else '_raw': raw_args}
            return (json.dumps(wrapped, ensure_ascii=False) if is_custom else raw_args), wrapped
    wrapped = {'input' if is_custom else '_raw': raw_args}
    return json.dumps(wrapped, ensure_ascii=False), wrapped


def _bind_tool_outputs(events: list[dict]) -> tuple[dict[int, list[str]], set[int]]:
    """Bind each ``tool_output`` to its exact causal ``tool_call`` index without cross-turn leakage."""
    by_cid: dict[str, list[tuple[int, str]]] = {}
    for idx, ev in enumerate(events):
        if ev['kind'] in ('tool_call', 'tool_output'):
            by_cid.setdefault(ev.get('call_id') or '', []).append((idx, ev['kind']))

    bound_outputs: dict[int, list[str]] = {}
    consumed_outputs: set[int] = set()

    for cid, positions in by_cid.items():
        if not cid:
            continue
        open_calls: list[int] = []
        pos_idx = 0
        n = len(positions)
        while pos_idx < n:
            ev_idx, kind = positions[pos_idx]
            if kind == 'tool_call':
                open_calls.append(ev_idx)
                pos_idx += 1
                continue
            out_run: list[int] = []
            while pos_idx < n and positions[pos_idx][1] == 'tool_output':
                out_run.append(positions[pos_idx][0])
                pos_idx += 1
            if not open_calls:
                continue
            if len(open_calls) == 1:
                target_call = open_calls.pop(0)
                for o_idx in out_run:
                    bound_outputs.setdefault(target_call, []).append(events[o_idx]['output'])
                    consumed_outputs.add(o_idx)
            elif len(out_run) >= len(open_calls):
                for k, c_idx in enumerate(open_calls):
                    bound_outputs.setdefault(c_idx, []).append(events[out_run[k]]['output'])
                    consumed_outputs.add(out_run[k])
                for extra_idx in out_run[len(open_calls):]:
                    bound_outputs[open_calls[-1]].append(events[extra_idx]['output'])
                    consumed_outputs.add(extra_idx)
                open_calls.clear()
            else:
                matched_calls = open_calls[-len(out_run):]
                for c_idx, o_idx in zip(matched_calls, out_run):
                    bound_outputs.setdefault(c_idx, []).append(events[o_idx]['output'])
                    consumed_outputs.add(o_idx)
                open_calls.clear()
    return bound_outputs, consumed_outputs


def _canonicalize_turn_events(events: list[dict]) -> list[dict]:
    """Reorder interleaved messages via two-pass causal pairing so every assistant tool-call batch
    is immediately followed by its true matching tool outputs without fabricating interruptions.
    """
    bound_outputs, consumed_outputs = _bind_tool_outputs(events)
    out: list[dict] = []
    idx = 0
    total = len(events)

    while idx < total:
        if idx in consumed_outputs:
            idx += 1
            continue
        ev = events[idx]
        if ev['kind'] == 'tool_output':
            # True orphaned tool output (e.g. after history compaction dropped its function_call).
            out.append({
                'kind': 'message',
                'role': 'user',
                'text': f'[Historical Tool Output ({ev.get("call_id") or "unknown"})]\n{ev.get("output") or ""}',
            })
            idx += 1
            continue

        if ev['kind'] == 'message' and ev['role'] == 'user':
            out.append(ev)
            idx += 1
            continue

        # Collect one contiguous assistant turn (assistant text + tool_call items);
        # stop at any user/developer message OR any tool_output turn boundary.
        assistant_texts: list[dict] = []
        call_batch: list[tuple[int, dict]] = []
        while idx < total:
            cur = events[idx]
            if cur['kind'] == 'tool_call':
                call_batch.append((idx, cur))
                idx += 1
            elif cur['kind'] == 'message' and cur['role'] == 'assistant':
                assistant_texts.append(cur)
                idx += 1
            else:
                break

        out.extend(assistant_texts)
        if not call_batch:
            continue

        for _, call_ev in call_batch:
            out.append(call_ev)
        for c_idx, call_ev in call_batch:
            if c_idx in bound_outputs:
                combined = '\n'.join(bound_outputs[c_idx])
                out.append({'kind': 'tool_output', 'call_id': call_ev['call_id'], 'output': combined})
            else:
                out.append({
                    'kind': 'tool_output',
                    'call_id': call_ev['call_id'],
                    'output': '[Tool execution interrupted before output was recorded.]',
                })

    return out


def _normalize_responses_input(
    payload: dict,
    *,
    call_id_aliases: Mapping[str, str] | None = None,
) -> tuple[list[str], list[dict]]:
    """Shared intermediate representation for Chat Completions and Anthropic translation."""
    aliases = call_id_aliases or {}
    sys_parts = (
        [payload['instructions']]
        if isinstance(payload.get('instructions'), str) and payload['instructions'].strip()
        else []
    )
    events: list[dict] = []
    started = False
    raw_in = payload.get('input')
    items = [raw_in] if isinstance(raw_in, str) else (raw_in if isinstance(raw_in, list) else [])

    for item in items:
        if isinstance(item, str):
            started = True
            events.append({'kind': 'message', 'role': 'user', 'text': item})
            continue
        if not isinstance(item, dict) or item.get('type') == 'reasoning':
            continue
        itype = item.get('type')
        if itype in ('function_call', 'custom_tool_call'):
            started = True
            is_custom = itype == 'custom_tool_call'
            raw_cid = str(item.get('call_id') or item.get('id') or f'call_{uuid.uuid4().hex[:12]}')
            cid = aliases.get(raw_cid, raw_cid)
            raw_args = item.get('input') if (is_custom and 'arguments' not in item) else item.get('arguments')
            args_str, args_obj = _normalize_call_arguments_for_input(raw_args, is_custom=is_custom)
            events.append({
                'kind': 'tool_call',
                'call_id': cid,
                'name': str(item.get('name') or ''),
                'arguments_str': args_str,
                'arguments_obj': args_obj,
            })
        elif itype in ('function_call_output', 'custom_tool_call_output'):
            started = True
            raw_cid = str(item.get('call_id') or item.get('id') or '')
            cid = aliases.get(raw_cid, raw_cid)
            events.append({
                'kind': 'tool_output',
                'call_id': cid,
                'output': _stringify_tool_output(item.get('output')),
            })
        else:
            if itype not in (None, 'message') and 'role' not in item and 'content' not in item:
                continue
            role = str(item.get('role') or 'user')
            text = _extract_text_parts(item.get('content'))
            if role in ('system', 'developer'):
                if text.strip():
                    if not started:
                        sys_parts.append(text)
                    else:
                        events.append({'kind': 'message', 'role': 'user', 'text': f'[System Instruction]\n{text}'})
            else:
                started = True
                events.append({'kind': 'message', 'role': 'assistant' if role == 'assistant' else 'user', 'text': text})
    return sys_parts, _canonicalize_turn_events(events)


def _schema_already_present(schema: dict, sys_parts: list[str], events: list[dict]) -> bool:
    haystack = '\n'.join([*sys_parts, *(e.get('text', '') for e in events if e.get('kind') == 'message')])
    return bool(haystack) and (
        json.dumps(schema, ensure_ascii=False) in haystack
        or json.dumps(schema, ensure_ascii=False, separators=(',', ':')) in haystack
    )


def _inject_schema_instruction(
    sys_parts: list[str],
    events: list[dict],
    *,
    fmt_type: str | None,
    schema: dict | None,
    effective_tools_enabled: bool,
    anthropic: bool = False,
) -> None:
    if fmt_type == 'json_schema' and schema is not None:
        if _schema_already_present(schema, sys_parts, events):
            return
        if effective_tools_enabled:
            sys_parts.append(
                'Structured final-answer contract (invoke tools normally when needed; when emitting your final '
                'assistant answer, output a valid JSON object without markdown code fences conforming strictly '
                'to this JSON Schema):\n' + json.dumps(schema, ensure_ascii=False)
            )
        elif anthropic:
            sys_parts.append(
                'Structured output contract: return ONLY a valid JSON object matching this JSON Schema '
                '(no markdown code fences or prose around it):\n' + json.dumps(schema, ensure_ascii=False)
            )
        else:
            sys_parts.append(
                'Respond ONLY with a single valid JSON object conforming strictly to this JSON Schema:\n'
                + json.dumps(schema, ensure_ascii=False)
            )
    elif fmt_type == 'json_object':
        if effective_tools_enabled:
            if 'json' not in '\n'.join([*sys_parts, *(e.get('text', '') for e in events)]).lower():
                sys_parts.append(
                    'When emitting your final assistant answer after any needed tool calls, '
                    'return a valid JSON object without markdown fences.'
                )
        elif anthropic:
            sys_parts.append('Return ONLY a valid JSON object without markdown fences.')
        elif 'json' not in '\n'.join([*sys_parts, *(e.get('text', '') for e in events)]).lower():
            sys_parts.append('Respond ONLY with a single valid JSON object.')


def translate_responses_to_chat_completions(
    payload: dict,
    *,
    upstream_host: str = '',
    output_schema_mode: str = 'strict',
    force_json_object: bool = False,
    call_id_aliases: Mapping[str, str] | None = None,
) -> dict:
    sys_parts, events = _normalize_responses_input(payload, call_id_aliases=call_id_aliases)
    raw_chat_tools = _normalize_function_tools_for_chat(payload.get('tools'))
    chat_tools, mapped_tc, tc_mode = _normalize_tool_choice(
        payload.get('tool_choice'), raw_chat_tools, target='chat'
    )
    has_tools = bool(chat_tools)
    effective_tools_enabled = has_tools and tc_mode != 'none'
    fmt_type, schema, strict_schema = _extract_json_schema_spec(payload)
    is_deepseek = 'deepseek' in (upstream_host or '').lower() or 'deepseek' in str(payload.get('model') or '').lower()
    use_fallback = force_json_object or (fmt_type == 'json_schema' and (is_deepseek or output_schema_mode != 'strict'))

    if use_fallback or fmt_type == 'json_object':
        _inject_schema_instruction(
            sys_parts,
            events,
            fmt_type=fmt_type,
            schema=schema,
            effective_tools_enabled=effective_tools_enabled,
            anthropic=False,
        )

    messages: list[dict] = [{'role': 'system', 'content': '\n\n'.join(sys_parts)}] if sys_parts else []
    pending_calls: list[dict] = []
    pending_text: list[str] = []

    def _flush() -> None:
        if pending_calls or pending_text:
            msg: dict = {'role': 'assistant', 'content': '\n'.join(pending_text) if pending_text else None}
            if pending_calls:
                msg['tool_calls'] = list(pending_calls)
            messages.append(msg)
            pending_calls.clear()
            pending_text.clear()

    for ev in events:
        if ev['kind'] == 'tool_call':
            pending_calls.append({
                'id': ev['call_id'],
                'type': 'function',
                'function': {'name': ev['name'], 'arguments': ev['arguments_str']},
            })
        elif ev['kind'] == 'tool_output':
            _flush()
            messages.append({'role': 'tool', 'tool_call_id': ev['call_id'], 'content': ev['output']})
        elif ev['role'] == 'assistant':
            if ev['text']:
                pending_text.append(ev['text'])
            elif not pending_calls:
                pending_text.append('')
        else:
            _flush()
            messages.append({'role': 'user', 'content': ev['text']})
    _flush()

    body: dict = {
        'model': payload.get('model') or '',
        'messages': messages or [{'role': 'user', 'content': ''}],
        'stream': True,
        'stream_options': {'include_usage': True},
    }
    if isinstance(payload.get('max_output_tokens'), int) and payload['max_output_tokens'] > 0:
        body['max_tokens'] = payload['max_output_tokens']
    if isinstance(payload.get('temperature'), (int, float)):
        body['temperature'] = payload['temperature']

    strict_rf = (
        {
            'type': 'json_schema',
            'json_schema': {
                'name': 'plumb_structured_output',
                'schema': schema,
                'strict': strict_schema,
            },
        }
        if fmt_type == 'json_schema' and schema is not None
        else None
    )
    if has_tools:
        body['tools'] = chat_tools
        if mapped_tc is not None:
            body['tool_choice'] = mapped_tc
        if not use_fallback and strict_rf is not None:
            body['response_format'] = strict_rf
        elif not effective_tools_enabled and (fmt_type == 'json_object' or use_fallback):
            body['response_format'] = {'type': 'json_object'}
    elif fmt_type == 'json_object' or use_fallback:
        body['response_format'] = {'type': 'json_object'}
    elif strict_rf is not None:
        body['response_format'] = strict_rf
    return body


def translate_responses_to_anthropic(
    payload: dict,
    *,
    call_id_aliases: Mapping[str, str] | None = None,
) -> dict:
    sys_parts, events = _normalize_responses_input(payload, call_id_aliases=call_id_aliases)
    raw_anth_tools = _normalize_function_tools_for_anthropic(payload.get('tools'))
    anth_tools, mapped_tc, tc_mode = _normalize_tool_choice(
        payload.get('tool_choice'), raw_anth_tools, target='anthropic'
    )
    has_tools = bool(anth_tools)
    effective_tools_enabled = has_tools and tc_mode != 'none'
    fmt_type, schema, _ = _extract_json_schema_spec(payload)

    if fmt_type in ('json_schema', 'json_object'):
        _inject_schema_instruction(
            sys_parts,
            events,
            fmt_type=fmt_type,
            schema=schema,
            effective_tools_enabled=effective_tools_enabled,
            anthropic=True,
        )

    messages: list[dict] = []

    def _add(role: str, block: dict) -> None:
        if messages and messages[-1]['role'] == role:
            messages[-1]['content'].append(block)
        else:
            messages.append({'role': role, 'content': [block]})

    for ev in events:
        if ev['kind'] == 'tool_call':
            _add(
                'assistant',
                {
                    'type': 'tool_use',
                    'id': _sanitize_anthropic_tool_id(ev['call_id']),
                    'name': ev['name'],
                    'input': ev['arguments_obj'],
                },
            )
        elif ev['kind'] == 'tool_output':
            _add(
                'user',
                {
                    'type': 'tool_result',
                    'tool_use_id': _sanitize_anthropic_tool_id(ev['call_id']),
                    'content': ev['output'],
                },
            )
        elif ev['text'] or ev['role'] == 'user':
            _add(ev['role'], {'type': 'text', 'text': ev['text'] or ' '})

    if not messages or messages[0]['role'] != 'user':
        messages.insert(0, {'role': 'user', 'content': [{'type': 'text', 'text': 'Continue.'}]})

    max_tokens = payload.get('max_output_tokens')
    if not isinstance(max_tokens, int) or max_tokens < 1:
        try:
            max_tokens = max(1, int(os.environ.get('PLUMB_ANTHROPIC_MAX_TOKENS', '16384')))
        except ValueError:
            max_tokens = 16384

    body: dict = {'model': payload.get('model') or '', 'max_tokens': max_tokens, 'messages': messages, 'stream': True}
    if sys_parts:
        body['system'] = '\n\n'.join(sys_parts)
    if has_tools:
        body['tools'] = anth_tools
        if mapped_tc is not None:
            body['tool_choice'] = mapped_tc
    return body
