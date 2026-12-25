"""Classify provider faults without confusing failed research with unavailable service."""

from datetime import datetime, timedelta, timezone
import json
import re

ERROR_KIND_RATE_LIMIT = 'provider_rate_limit'
ERROR_KIND_QUOTA_EXHAUSTED = 'provider_quota_exhausted'
ERROR_KIND_CONTEXT_WINDOW_EXCEEDED = 'context_window_exceeded'
QUOTA_MIN_PROBE_WINDOW_S = 1800.0

_CONTEXT_WINDOW_EXCEEDED_MARKERS = (
    'model_context_window_exceeded',
    'context_length_exceeded',
    'contextwindowexceeded',
    'context_window_exceeded',
    'maximum context length',
    'prompt is too long',
    'out of room in the model\'s context window',
    'input exceeds the context window',
    'exceeds the context window',
    'exceeded the context window',
    'context window exceeded',
    'context length exceeded',
)

TRANSIENT_PROVIDER_TRANSPORT_STATUSES = frozenset({408, 500, 502, 503, 504})

_STRICT_PROVIDER_QUOTA_MARKERS = (
    '已超过模型使用上限',
    'quota_exceeded',
    'exceeded your current quota',
    'insufficient_quota',
    'billing_hard_limit_reached',
    'billing_not_active',
    '可等待20',
)

_CONTEXTUAL_QUOTA_MARKERS = (
    'quota exceeded',
    'billing hard limit',
    'billing limit',
    'credit balance',
    'insufficient credit',
    'out of credits',
    'daily limit',
    'monthly limit',
)

_QUOTA_EXHAUSTED_MARKERS = (*_STRICT_PROVIDER_QUOTA_MARKERS, *_CONTEXTUAL_QUOTA_MARKERS)

_PROVIDER_QUOTA_CONTEXT_RE = re.compile(
    r'(?:\bhttp\s*(?:status\s*)?(?:402|429)\b'
    r'|\bstatus(?:\s*code)?\s*[:=]\s*(?:402|429)\b'
    r'|\berror\s+code\s*[:=]\s*(?:402|429)\b'
    r'|\b429\s+too\s+many\s+requests\b'
    r'|\brate_limit_error\b'
    r'|\bcodexerrorinfo\b'
    r'|\bretry[-_\s]after\s*[:=]'
    r'|\breset[s]?\s+(?:at|on|in)\s+\d'
    r'|\btry\s+again\s+in\s+\d)',
    re.IGNORECASE,
)

_OUTPUT_DECODE_ERROR_PREFIXES = (
    'expecting value:',
    'jsondecodeerror',
    'invalid json',
    'parse error:',
    'unterminated string',
    'extra data:',
    'output_error',
    'author correction belongs to',
    'invalid author correction',
)

_NON_PROVIDER_ERROR_KINDS = frozenset({
    'repeated_invalid_tool_arguments',
    'tool_budget_exceeded',
    'lab_op_budget_exceeded',
    'lab_cleanup_dependency',
    'repository_busy',
    'protocol_timeout',
    'command_timeout',
    'output_format_error',
    'delivery_rejected',
    'lab_command_failed',
    'host_tool_error',
    'target_http_error',
})

_RESET_CONTEXT_DATE_RE = re.compile(
    r'(?:可等待|reset[s]?\s*(?:at|on)?\s*|until\s*|after\s*)'
    r'(\d{4})[-/](\d{1,2})[-/](\d{1,2})'
    r'(?:[T\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?',
    re.IGNORECASE,
)
_RESET_SUFFIX_DATE_RE = re.compile(
    r'(\d{4})[-/](\d{1,2})[-/](\d{1,2})'
    r'(?:[T\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?'
    r'\s*重置',
    re.IGNORECASE,
)
_RETRY_AFTER_RE = re.compile(
    r'retry[-_\s]after\s*[:=]\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|second|seconds)?(?![a-z])',
    re.IGNORECASE,
)
_RELATIVE_RESET_RE = re.compile(
    r'(?:reset[s]?\s+in|try\s+again\s+in|retry\s+in|可等待)\s*'
    r'(?:(\d+(?:\.\d+)?)\s*(?:(?:h|hr|hrs|hour|hours)(?![a-z])|小时))?\s*'
    r'(?:(\d+(?:\.\d+)?)\s*(?:(?:m(?!s)|min|mins|minute|minutes)(?![a-z])|分钟|分))?\s*'
    r'(?:(\d+(?:\.\d+)?)\s*(?:(?:s|sec|secs|second|seconds)(?![a-z])|秒))?\s*'
    r'(?:(\d+(?:\.\d+)?)\s*(?:(?:ms|msec|msecs|millisecond|milliseconds)(?![a-z])|毫秒))?',
    re.IGNORECASE,
)


def _flatten_error_text(value) -> str:
    if value is None:
        return ''
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        parts = []
        for key in (
            'reason',
            'message',
            'stderr',
            'error',
            'provider_error',
            'prior_error',
            'detail',
            'code',
            'type',
            'codexErrorInfo',
            'incomplete_reason',
            'incompleteReason',
            'incomplete_details',
            'incompleteDetails',
            'turn',
        ):
            if key in value and value[key] is not None:
                parts.append(_flatten_error_text(value[key]))
        if not parts:
            try:
                return json.dumps(value, ensure_ascii=False)
            except (TypeError, ValueError):
                return str(value)
        return '\n'.join(part for part in parts if part)
    return str(value)


def _has_provider_fault_context(text_low: str, diagnostics) -> bool:
    if isinstance(diagnostics, dict):
        if diagnostics.get('provider_error') or diagnostics.get('codexErrorInfo'):
            return True
        if diagnostics.get('error_kind') in (ERROR_KIND_QUOTA_EXHAUSTED, ERROR_KIND_RATE_LIMIT, 'provider_transport_failure'):
            return True
        for key in ('http_status', 'status_code', 'httpStatusCode'):
            if diagnostics.get(key) in (402, 429):
                return True
        if provider_transport_status(diagnostics) in (402, 429):
            return True
    return bool(_PROVIDER_QUOTA_CONTEXT_RE.search(text_low))


def _is_output_decode_prose(message: str, diagnostics) -> bool:
    if isinstance(diagnostics, dict):
        if diagnostics.get('error_kind') in ('output_format_error', 'json_syntax'):
            return True
        if ('output_error' in diagnostics or diagnostics.get('has_output_error')) and not (
            diagnostics.get('provider_error') or diagnostics.get('codexErrorInfo')
        ):
            return True
    stripped = str(message or '').strip().lower()
    return any(stripped.startswith(prefix) for prefix in _OUTPUT_DECODE_ERROR_PREFIXES)


def is_quota_exhausted(message: str, diagnostics=None) -> bool:
    """Detect hard daily/account quota exhaustion distinct from transient RPM/TPM 429."""
    if isinstance(diagnostics, dict):
        error_kind = diagnostics.get('error_kind')
        if error_kind == ERROR_KIND_QUOTA_EXHAUSTED:
            return True
        is_tool_or_non_provider = (
            error_kind in _NON_PROVIDER_ERROR_KINDS
            or any(k in diagnostics for k in ('tool_name', 'tool', 'tool_error', 'operation_id', 'target_url'))
        )
        if is_tool_or_non_provider and not diagnostics.get('codexErrorInfo'):
            provider_error = diagnostics.get('provider_error')
            if not provider_error:
                return False
            if isinstance(provider_error, dict) and provider_error.get('error_kind') == ERROR_KIND_QUOTA_EXHAUSTED:
                return True
            provider_text = _flatten_error_text(provider_error).lower()
            if not provider_text:
                return False
            if any(marker in provider_text for marker in _STRICT_PROVIDER_QUOTA_MARKERS):
                return True
            return _has_provider_fault_context(provider_text, provider_error) and any(
                marker in provider_text for marker in _CONTEXTUAL_QUOTA_MARKERS
            )
    if _is_output_decode_prose(message, diagnostics):
        return False
    combined_parts = []
    if message:
        combined_parts.append(str(message))
    if diagnostics is not None:
        combined_parts.append(_flatten_error_text(diagnostics))
    combined = '\n'.join(part for part in combined_parts if part).lower()
    if not combined:
        return False
    if any(marker in combined for marker in _STRICT_PROVIDER_QUOTA_MARKERS):
        return True
    if not _has_provider_fault_context(combined, diagnostics):
        return False
    return any(marker in combined for marker in _CONTEXTUAL_QUOTA_MARKERS)


def quota_exhausted_failure(failure) -> bool:
    """Whether a persisted failure/diagnostic dict indicates hard provider quota exhaustion."""
    if not isinstance(failure, dict):
        return False
    if failure.get('error_kind') == ERROR_KIND_QUOTA_EXHAUSTED:
        return True
    reason = failure.get('reason', failure.get('message', ''))
    return is_quota_exhausted(reason if isinstance(reason, str) else str(reason or ''), failure)


def parse_quota_reset_timestamp(message: str, now: float) -> float | None:
    """Parse an explicit quota reset date (e.g. ``可等待2026-12-09重置``) into an epoch timestamp.

    Date-only resets default to local midnight + 5 minutes (00:05:00). If the parsed timestamp
    is already in the past relative to ``now``, clamp to ``now + 1800s`` minimum probe window.
    Returns ``None`` when no explicit reset timestamp can be parsed.
    """
    text = str(message or '')
    if not text:
        return None
    now_f = float(now)
    match = _RESET_CONTEXT_DATE_RE.search(text) or _RESET_SUFFIX_DATE_RE.search(text)
    if match is not None:
        try:
            year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
            if match.group(4) is not None:
                hour = int(match.group(4))
                minute = int(match.group(5))
                second = int(match.group(6) or 0)
            else:
                hour, minute, second = 0, 5, 0
            tz_raw = match.group(7)
            if tz_raw:
                if tz_raw.upper() == 'Z':
                    tz_info = timezone.utc
                else:
                    clean_tz = tz_raw.replace(':', '')
                    sign = -1 if clean_tz.startswith('-') else 1
                    tz_h, tz_m = int(clean_tz[1:3]), int(clean_tz[3:5])
                    tz_info = timezone(timedelta(minutes=sign * (tz_h * 60 + tz_m)))
                ts = datetime(year, month, day, hour, minute, second, tzinfo=tz_info).timestamp()
            else:
                ts = datetime(year, month, day, hour, minute, second).timestamp()
            return now_f + QUOTA_MIN_PROBE_WINDOW_S if ts <= now_f else ts
        except (TypeError, ValueError, OverflowError, OSError):
            return None

    ra = _RETRY_AFTER_RE.search(text)
    if ra is not None:
        try:
            secs = float(ra.group(1))
            if (ra.group(2) or '').lower() == 'ms':
                secs *= 0.001
            if secs > 0:
                return now_f + secs
        except ValueError:
            pass

    rel = _RELATIVE_RESET_RE.search(text)
    if rel is not None and any(rel.groups()):
        hours = float(rel.group(1) or 0.0)
        mins = float(rel.group(2) or 0.0)
        secs_f = float(rel.group(3) or 0.0)
        msecs_f = float(rel.group(4) or 0.0)
        delta_s = hours * 3600.0 + mins * 60.0 + secs_f + msecs_f * 0.001
        if delta_s > 0:
            return now_f + delta_s
    return None


def rate_limit_error(error):
    return (
        isinstance(error, dict)
        and error.get('codexErrorInfo') == 'rateLimitExceeded'
        and not is_quota_exhausted('', error)
    )


def provider_transport_status(error):
    """Decode a provider-owned transport HTTP status, or ``None`` for other faults."""
    if not isinstance(error, dict):
        return None
    details = error.get('codexErrorInfo')
    if not isinstance(details, dict):
        return None
    connection = details.get('httpConnectionFailed')
    if not isinstance(connection, dict):
        return None
    status = connection.get('httpStatusCode')
    return status if isinstance(status, int) else None


def provider_transport_failure(failure):
    """Whether an execution failure belongs to the model provider's transport plane.

    Target-product HTTP failures are not accepted here: ``provider_error`` originates from the
    model executor receipt, not from an expert's product investigation.
    """
    # Do not trust a caller-supplied error_kind. Automatic reviewer recovery is admitted
    # only when the model-executor receipt carries a structured provider transport status;
    # an unrelated target-product HTTP 502 or a DNS string cannot claim that transport class.
    return provider_transport_status(failure.get('provider_error')) in TRANSIENT_PROVIDER_TRANSPORT_STATUSES


def rate_limit_failure(failure):
    if not isinstance(failure, dict) or quota_exhausted_failure(failure):
        return False
    if failure.get('error_kind') == ERROR_KIND_RATE_LIMIT or rate_limit_error(failure.get('provider_error')):
        return True
    # Older app-server receipts flattened the structured provider error into this message.
    reason = failure.get('reason', failure.get('message', ''))
    if not isinstance(reason, str):
        reason = str(reason or '')
    return ("'codexErrorInfo': 'rateLimitExceeded'" in reason
            or '"codexErrorInfo": "rateLimitExceeded"' in reason or '[RPM LIMIT]' in reason)


def _has_structured_context_window_code(obj) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get('error_kind') == ERROR_KIND_CONTEXT_WINDOW_EXCEEDED:
        return True
    if obj.get('code') in ('model_context_window_exceeded', 'context_length_exceeded'):
        return True
    if obj.get('codexErrorInfo') in ('contextWindowExceeded', 'model_context_window_exceeded'):
        return True
    if obj.get('incomplete_reason') == 'model_context_window_exceeded':
        return True
    if obj.get('incompleteReason') == 'model_context_window_exceeded':
        return True
    for key in ('incomplete_details', 'incompleteDetails'):
        inc = obj.get(key)
        if isinstance(inc, dict) and inc.get('reason') == 'model_context_window_exceeded':
            return True
    for nested_key in ('error', 'provider_error', 'turn'):
        nested = obj.get(nested_key)
        if isinstance(nested, dict) and _has_structured_context_window_code(nested):
            return True
    return False


def is_context_window_exceeded(message: str, diagnostics=None) -> bool:
    """Detect input context-window exhaustion (never single-turn ``max_output_tokens``)."""
    if isinstance(diagnostics, dict):
        error_kind = diagnostics.get('error_kind')
        if _has_structured_context_window_code(diagnostics):
            return True
        is_tool_or_non_provider = (
            error_kind in _NON_PROVIDER_ERROR_KINDS
            or any(k in diagnostics for k in ('tool_name', 'tool', 'tool_error', 'operation_id', 'target_url'))
        )
        if is_tool_or_non_provider and not diagnostics.get('codexErrorInfo'):
            provider_error = diagnostics.get('provider_error')
            if not provider_error:
                return False
            if isinstance(provider_error, dict) and _has_structured_context_window_code(provider_error):
                return True
            provider_text = _flatten_error_text(provider_error).lower()
            return any(marker in provider_text for marker in _CONTEXT_WINDOW_EXCEEDED_MARKERS)
    if _is_output_decode_prose(message, diagnostics):
        return False
    combined_parts = []
    if message:
        combined_parts.append(str(message))
    if diagnostics is not None:
        combined_parts.append(_flatten_error_text(diagnostics))
    combined = '\n'.join(part for part in combined_parts if part).lower()
    if not combined:
        return False
    return any(marker in combined for marker in _CONTEXT_WINDOW_EXCEEDED_MARKERS)


def context_window_exceeded_failure(failure) -> bool:
    """Whether a persisted failure/diagnostic dict indicates input context-window exhaustion."""
    if not isinstance(failure, dict):
        return False
    if failure.get('error_kind') == ERROR_KIND_CONTEXT_WINDOW_EXCEEDED:
        return True
    reason = failure.get('reason', failure.get('message', ''))
    return is_context_window_exceeded(reason if isinstance(reason, str) else str(reason or ''), failure)
