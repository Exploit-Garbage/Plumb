"""Shared provider backpressure persistence, independent of kernel/workflow layers."""

from datetime import datetime

COLLECTION = 'provider_cooldowns'
RECOVERY_SPACING_S = 5
RECOVERY_WINDOW_S = 60
DEFAULT_QUOTA_PROBE_WINDOW_S = 1800.0
_ACTIVE_DIALOGUE_STATUSES = frozenset({'running', 'cleanup_pending'})
_RUNNING_STATUS = 'running'


def record_cooldown(store, provider_id, now, delay, session_id):
    prior = store._repo.load(COLLECTION, provider_id)
    previous = prior[0] if prior else {}
    until = max(now + delay, previous.get('cooldown_until', 0))
    body = {**previous, 'provider_id': provider_id, 'cooldown_until': until,
            'pace_until': max(until + RECOVERY_WINDOW_S, previous.get('pace_until', 0)),
            'next_admission_at': max(until, previous.get('next_admission_at', 0)),
            'failure_session_id': session_id, 'updated_at': now}
    if delay:
        body['last_limit_at'] = now
        body['clean_success_streak'] = 0
        if 'adaptive_capacity' not in previous or now >= previous.get('cooldown_until', 0):
            body.update(_reduce_capacity(store, provider_id, previous, now))
    store._repo.save(COLLECTION, provider_id, body, prior[1] if prior else 0)
    return until


def record_quota_exhaustion(
    store,
    provider_id,
    *,
    now,
    until,
    reason,
    source_task_id=None,
    source_session_id=None,
):
    """Persist a provider-wide daily/account quota circuit-breaker."""
    prior = store._repo.load(COLLECTION, provider_id)
    previous = prior[0] if prior else {}
    target_until = (
        float(until) if until is not None else float(now) + DEFAULT_QUOTA_PROBE_WINDOW_S
    )
    prev_until = float(previous.get('quota_exhausted_until') or 0)
    effective_until = max(target_until, prev_until) if prev_until > float(now) else target_until
    body = {
        'cooldown_until': 0,
        'pace_until': 0,
        'next_admission_at': 0,
        **previous,
        'provider_id': provider_id,
        'quota_exhausted_until': effective_until,
        'quota_reason': str(reason or ''),
        'quota_recorded_at': float(now),
        'quota_source_task_id': str(source_task_id or ''),
        'quota_source_session_id': str(source_session_id or ''),
        'updated_at': float(now),
    }
    store._repo.save(COLLECTION, provider_id, body, prior[1] if prior else 0)
    return effective_until


def quota_circuit_status(store, provider_id, now) -> dict | None:
    """Return active quota circuit-breaker metadata when ``until > now``, else ``None``."""
    stored = store._repo.load(COLLECTION, provider_id)
    if stored is None:
        return None
    state = stored[0]
    until = state.get('quota_exhausted_until')
    if not isinstance(until, (int, float)) or until <= now:
        return None
    return {
        'provider_id': provider_id,
        'quota_exhausted_until': float(until),
        'quota_reason': str(state.get('quota_reason') or ''),
        'recorded_at': state.get('quota_recorded_at'),
        'source_task_id': str(state.get('quota_source_task_id') or ''),
        'source_session_id': str(state.get('quota_source_session_id') or ''),
        'remaining_s': max(0.0, float(until) - float(now)),
    }


def has_quota_circuit(store, provider_id) -> bool:
    """Cheap read-only check whether ``provider_id`` retains any persisted quota circuit fields."""
    if not hasattr(store, '_repo'):
        return False
    stored = store._repo.load(COLLECTION, provider_id)
    if stored is None:
        return False
    state = stored[0]
    return bool(
        state.get('quota_exhausted_until')
        or state.get('quota_reason')
        or state.get('quota_recorded_at')
        or state.get('quota_source_task_id')
        or state.get('quota_source_session_id')
    )


def clear_quota_circuit(store, provider_id) -> bool:
    """Clear any persisted quota circuit-breaker (on explicit operator action or live model success)."""
    if not hasattr(store, '_repo'):
        return False
    stored = store._repo.load(COLLECTION, provider_id)
    if stored is None:
        return False
    state, revision = stored
    if not (
        state.get('quota_exhausted_until')
        or state.get('quota_reason')
        or state.get('quota_recorded_at')
        or state.get('quota_source_task_id')
        or state.get('quota_source_session_id')
    ):
        return False
    store._repo.save(
        COLLECTION,
        provider_id,
        {
            **state,
            'quota_exhausted_until': 0,
            'quota_reason': '',
            'quota_recorded_at': 0,
            'quota_source_task_id': '',
            'quota_source_session_id': '',
        },
        revision,
    )
    return True


def _format_timestamp(ts) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).strftime('%Y-%m-%d %H:%M:%S')
    except (OverflowError, OSError, TypeError, ValueError):
        try:
            return f'{float(ts):.0f}'
        except (TypeError, ValueError):
            return str(ts)


def admission_reason(store, provider_id, now):
    if circuit := quota_circuit_status(store, provider_id, now):
        detail = f"（{circuit['quota_reason'][:160]}）" if circuit['quota_reason'] else ''
        reset_str = _format_timestamp(circuit['quota_exhausted_until'])
        return (
            f"模型服务商 {provider_id} 配额已耗尽，熔断至 {reset_str} 后继续{detail}。"
        )
    stored = store._repo.load(COLLECTION, provider_id)
    if stored is None:
        return None
    state = stored[0]
    if state.get('cooldown_until', 0) > now:
        cooldown_str = _format_timestamp(state['cooldown_until'])
        return f"模型服务商 {provider_id} 限流，冷却至 {cooldown_str} 后继续。"
    if state.get('pace_until', 0) > now and state.get('next_admission_at', 0) > now:
        return '模型服务商限流恢复中，等待错峰启动。' if not provider_id else f'模型服务商 {provider_id} 限流恢复中，等待错峰启动。'
    return None


def record_admission(store, provider_id, now, *, capacity=None):
    stored = store._repo.load(COLLECTION, provider_id)
    if stored is None and capacity is None:
        return
    state, revision = stored if stored else ({'provider_id': provider_id, 'cooldown_until': 0,
                                             'pace_until': 0, 'next_admission_at': 0}, 0)
    state = {**state, 'admitted_peak': max(state.get('admitted_peak', 0),
                                          _inflight_count(store, provider_id))}
    if capacity is not None:
        if state.get('configured_capacity') not in (None, capacity):
            # Configured capacity changed: reset stale adaptive throttling ceiling cleanly
            state.pop('adaptive_capacity', None)
            state.pop('clean_success_streak', None)
        state['configured_capacity'] = capacity
    if state.get('pace_until', 0) > now:
        state['next_admission_at'] = now + RECOVERY_SPACING_S
    store._repo.save(COLLECTION, provider_id, state, revision)


def capacity_limit(store, policy):
    ceiling = min(policy.max_inflight, policy.provider_max_inflight or policy.max_inflight)
    stored = store._repo.load(COLLECTION, policy.provider_id)
    return min(ceiling, stored[0].get('adaptive_capacity', ceiling)) if stored else ceiling


def _inflight_count(store, provider_id):
    active_dialogues = [
        body for _, body, _ in store._repo.list_collection('dialogue_runtimes')
        if body.get('status') in _ACTIVE_DIALOGUE_STATUSES
    ]
    return (sum(row.record.provider_id in (provider_id, 'default', 'unknown')
                for row in store.list_inflight_sessions())
            + sum(row.get('provider_id') in (provider_id, 'default', 'unknown') for row in active_dialogues))


def _reduce_capacity(store, provider_id, previous, now):
    reference = previous.get('adaptive_capacity') or previous.get('admitted_peak')
    reference = reference or previous.get('configured_capacity') or max(1, _inflight_count(store, provider_id))
    reference = min(reference, previous.get('configured_capacity', reference))
    return {'adaptive_capacity': max(1, reference // 2), 'wave_capacity': reference,
            'wave_started_at': now}


def record_success(store, session, now):
    """Called only after a valid accepted result, not just a normally terminated model turn."""
    if (session.status != _RUNNING_STATUS
            or store.load_task(session.task_id).record.status != _RUNNING_STATUS):
        return
    stored = store._repo.load(COLLECTION, session.provider_id)
    if not stored:
        return
    state, revision = stored
    updated = dict(state)
    changed = False
    if (
        updated.get('quota_exhausted_until')
        or updated.get('quota_reason')
        or updated.get('quota_recorded_at')
        or updated.get('quota_source_task_id')
        or updated.get('quota_source_session_id')
    ):
        updated['quota_exhausted_until'] = 0
        updated['quota_reason'] = ''
        updated['quota_recorded_at'] = 0
        updated['quota_source_task_id'] = ''
        updated['quota_source_session_id'] = ''
        changed = True
    if 'adaptive_capacity' in updated:
        streak = int(updated.get('clean_success_streak', 0) or 0) + 1
        updated['clean_success_streak'] = streak
        changed = True
        quiet_since = max(updated.get('last_limit_at', 0), updated.get('last_capacity_increase_at', 0))
        fast_window_s = RECOVERY_WINDOW_S / 3.0 if streak >= 3 else RECOVERY_WINDOW_S
        if now >= max(updated.get('cooldown_until', 0), quiet_since + fast_window_s):
            capacity = updated['adaptive_capacity']
            ceiling = updated.get('configured_capacity', capacity)
            if capacity < ceiling:
                step = 2 if (streak >= 4 and ceiling - capacity >= 4) else 1
                updated['adaptive_capacity'] = min(ceiling, capacity + step)
                updated['last_capacity_increase_at'] = now
                updated['clean_success_streak'] = 0
    if changed:
        store._repo.save(COLLECTION, session.provider_id, updated, revision)
