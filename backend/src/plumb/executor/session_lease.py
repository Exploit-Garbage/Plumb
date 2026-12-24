"""Progress-driven session lease auto-extension for long-running expert sessions.

Replaces guesswork static timeouts with an objective lease renewal mechanism:
- An expert starts with a compact base lease (e.g., 30m soft / 40m hard / 240 tool calls).
- Whenever the session nears or hits its soft deadline, hard deadline, or tool-call cap,
  the host checks whether genuinely NEW successful tool progress has occurred since the
  previous lease grant and stagnation is zero.
- If yes (and elapsed wall time is within ``max_total_timeout_s``, default 24h), the host
  automatically extends the lease by one step (``lease_extension_s`` and/or
  ``lease_extension_tool_calls``) and emits a structured ``session_lease_extended`` event.
- If no new progress occurred (stagnant / repeated failures) or the 24h ceiling is reached,
  renewal is refused so normal graceful finalization / timeout terminates promptly.
"""

from __future__ import annotations

import hashlib
import json
import math
import time

DEFAULT_LEASE_EXTENSION_S = 900.0
DEFAULT_LEASE_EXTENSION_TOOL_CALLS = 120
DEFAULT_MAX_TOTAL_TIMEOUT_S = 86400.0  # 24 hours hard safety ceiling
MIN_SOFT_TO_HARD_MARGIN_S = 300.0
NON_PROGRESS_LEASE_TOOLS = frozenset({'plumb_docs_read', 'plumb_observations'})


def _ensure_lease_state(runtime, now: float) -> None:
    if not hasattr(runtime, '_lease_started_at') or runtime._lease_started_at is None:
        started = getattr(runtime, 'started_at', None)
        runtime._lease_started_at = float(started) if isinstance(started, (int, float)) else now
    if not hasattr(runtime, '_lease_progress_count'):
        runtime._lease_progress_count = 0
    if not hasattr(runtime, '_lease_last_extended_progress'):
        runtime._lease_last_extended_progress = 0
    if not hasattr(runtime, '_lease_seen_signatures'):
        runtime._lease_seen_signatures = set()
    if not hasattr(runtime, 'lease_extensions_count'):
        runtime.lease_extensions_count = 0


def effective_max_tool_calls(runtime, request=None):
    req = request if request is not None else getattr(runtime, 'request', None)
    override = getattr(runtime, 'effective_max_tool_calls', None)
    if isinstance(override, int) and not isinstance(override, bool) and override > 0:
        return override
    return getattr(req, 'max_tool_calls', None)


def record_lease_progress(runtime, tool_name: str, arguments, output, *, success: bool) -> bool:
    """Record genuinely new successful progress for objective lease renewal eligibility."""
    if not success or not tool_name or tool_name in NON_PROGRESS_LEASE_TOOLS:
        return False
    if isinstance(output, dict):
        if output.get('replayed'):
            return False
        status = str(output.get('status') or '').strip().lower()
        if status in ('failed', 'blocked', 'error', 'timeout', 'refused', 'cancelled', 'tool_budget_exhausted', 'lab_op_budget_exhausted'):
            return False
        exit_code = output.get('exit_code')
        if isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0:
            return False
    now = time.monotonic()
    _ensure_lease_state(runtime, now)
    try:
        serialized = json.dumps({'t': tool_name, 'a': arguments}, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        serialized = f'{tool_name}:{arguments!r}'
    sig = hashlib.sha256(serialized.encode('utf-8', errors='replace')).hexdigest()[:16]
    if sig in runtime._lease_seen_signatures:
        return False
    if len(runtime._lease_seen_signatures) < 4096:
        runtime._lease_seen_signatures.add(sig)
    runtime._lease_progress_count = int(getattr(runtime, '_lease_progress_count', 0)) + 1
    return True


def maybe_extend_session_lease(runtime, *, trigger: str, now: float | None = None) -> bool:
    """Extend time and/or tool-call lease if objective new progress is observed within ceiling."""
    request = getattr(runtime, 'request', None)
    if request is None:
        return False
    if getattr(request, 'role', 'expert') != 'expert':
        return False
    if not getattr(request, 'auto_extend_lease', False):
        return False
    if getattr(runtime, 'finalizing', False) or getattr(request, 'finalization_only', False):
        return False
    cancelled = getattr(runtime, '_cancelled', None)
    if callable(cancelled) and cancelled():
        return False
    if int(getattr(runtime, 'stagnation_turns', 0) or 0) > 0:
        return False

    cur_now = time.monotonic() if now is None else float(now)
    _ensure_lease_state(runtime, cur_now)

    progress_now = int(getattr(runtime, '_lease_progress_count', 0))
    last_progress = int(getattr(runtime, '_lease_last_extended_progress', 0))
    if progress_now <= last_progress:
        return False

    raw_ceiling = getattr(request, 'max_total_timeout_s', DEFAULT_MAX_TOTAL_TIMEOUT_S)
    ceiling_s = (
        float(raw_ceiling)
        if isinstance(raw_ceiling, (int, float)) and math.isfinite(raw_ceiling) and raw_ceiling > 0
        else DEFAULT_MAX_TOTAL_TIMEOUT_S
    )
    max_deadline = runtime._lease_started_at + ceiling_s
    if cur_now >= max_deadline:
        return False

    raw_step_s = getattr(request, 'lease_extension_s', DEFAULT_LEASE_EXTENSION_S)
    step_s = (
        float(raw_step_s)
        if isinstance(raw_step_s, (int, float)) and math.isfinite(raw_step_s) and raw_step_s > 0
        else DEFAULT_LEASE_EXTENSION_S
    )
    raw_step_calls = getattr(request, 'lease_extension_tool_calls', DEFAULT_LEASE_EXTENSION_TOOL_CALLS)
    step_calls = (
        int(raw_step_calls)
        if isinstance(raw_step_calls, int) and not isinstance(raw_step_calls, bool) and raw_step_calls > 0
        else DEFAULT_LEASE_EXTENSION_TOOL_CALLS
    )

    extended = False

    # 1. Extend wall-clock soft/hard deadlines up to the 24h ceiling
    hard_dl = getattr(runtime, 'deadline', None)
    soft_dl = getattr(runtime, 'soft_deadline', None)
    if trigger in ('wall_timeout', 'soft_timeout') or (
        hard_dl is not None and hard_dl - cur_now < step_s * 0.5
    ) or (
        soft_dl is not None and soft_dl - cur_now < step_s * 0.5
    ):
        if hard_dl is not None and hard_dl < max_deadline:
            new_hard = min(max(hard_dl, cur_now) + step_s, max_deadline)
            if new_hard > hard_dl:
                runtime.deadline = new_hard
                extended = True
        if soft_dl is not None:
            soft_cap = max(cur_now, max_deadline - MIN_SOFT_TO_HARD_MARGIN_S)
            if soft_dl < soft_cap:
                new_soft = min(max(soft_dl, cur_now) + step_s, soft_cap)
                if new_soft > soft_dl:
                    runtime.soft_deadline = new_soft
                    if getattr(runtime, 'soft_timeout_s', None) is not None:
                        runtime.soft_timeout_s = max(float(runtime.soft_timeout_s), new_soft - runtime._lease_started_at)
                    extended = True

    # 2. Extend tool_calls budget when approaching or hitting max_tool_calls
    cur_max_calls = effective_max_tool_calls(runtime, request)
    used_calls = int(getattr(runtime, 'tool_calls_count', 0))
    if (
        isinstance(cur_max_calls, int)
        and cur_max_calls > 0
        and (trigger in ('tool_budget', 'tool_notice') or used_calls >= int(cur_max_calls * 0.70))
    ):
        runtime.effective_max_tool_calls = max(cur_max_calls, used_calls) + step_calls
        extended = True

    if not extended:
        return False

    runtime._lease_last_extended_progress = progress_now
    runtime.lease_extensions_count = int(getattr(runtime, 'lease_extensions_count', 0)) + 1
    if isinstance(getattr(runtime, '_budget_warn_stages', None), dict):
        runtime._budget_warn_stages.clear()

    transport = getattr(runtime, 'transport', None)
    if transport is not None and hasattr(transport, 'publish'):
        transport.publish({
            'phase': 'session_lease_extended',
            'trigger': trigger,
            'extension_count': runtime.lease_extensions_count,
            'progress_events': progress_now,
            'elapsed_s': round(max(0.0, cur_now - runtime._lease_started_at), 1),
            'max_total_timeout_s': ceiling_s,
            'effective_max_tool_calls': effective_max_tool_calls(runtime, request),
            'remaining_hard_s': (
                round(max(0.0, runtime.deadline - cur_now), 1)
                if getattr(runtime, 'deadline', None) is not None else None
            ),
            'remaining_soft_s': (
                round(max(0.0, runtime.soft_deadline - cur_now), 1)
                if getattr(runtime, 'soft_deadline', None) is not None else None
            ),
        })
    return True
