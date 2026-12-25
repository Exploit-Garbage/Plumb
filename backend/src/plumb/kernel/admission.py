"""Capacity and fair task admission, serialized with the work-order claim."""

from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.kernel import statuses
from plumb.kernel.agents import agent_lane, lane_busy
from plumb.kernel.target_lanes import target_lane_reason
from plumb.kernel.runtime_failures import retry_wait_reason, retry_state
from plumb.kernel import provider_cooldown
from plumb.kernel.dialogue_admission import active_dialogues, lead_wait_reason, reserved_capacity_reason

DEMANDS = 'scheduling_demands'
DEMAND_REFRESH_MIN_INTERVAL_S = 5.0


def demand_write_needed(store, task_id, provider_id, now, *, waiting=True, role='expert') -> bool:
    """Return False when an identical demand row was written within the dedup window."""
    row = store._repo.load(DEMANDS, task_id)
    if not row or not isinstance(row[0], dict):
        return True
    existing = row[0]
    lead_waiting = True if (role == 'lead' and waiting) else bool(existing.get('lead_waiting'))
    effective_waiting = bool(waiting or lead_waiting)
    if (
        existing.get('provider_id') != provider_id
        or existing.get('waiting') != effective_waiting
        or existing.get('role') != role
        or bool(existing.get('lead_waiting')) != lead_waiting
    ):
        return True
    prev = existing.get('updated_at')
    if not isinstance(prev, (int, float)) or isinstance(prev, bool):
        return True
    delta = float(now) - float(prev)
    return delta < 0.0 or delta >= DEMAND_REFRESH_MIN_INTERVAL_S


def record_demand(store, task_id, provider_id, now, *, waiting=True, role='expert'):
    row = store._repo.load(DEMANDS, task_id)
    existing = row[0] if (row and isinstance(row[0], dict)) else {}
    lead_waiting = True if (role == 'lead' and waiting) else bool(existing.get('lead_waiting'))
    effective_waiting = bool(waiting or lead_waiting)
    if existing:
        prev = existing.get('updated_at')
        if (
            existing.get('provider_id') == provider_id
            and existing.get('waiting') == effective_waiting
            and existing.get('role') == role
            and bool(existing.get('lead_waiting')) == lead_waiting
            and isinstance(prev, (int, float)) and not isinstance(prev, bool)
            and 0.0 <= (float(now) - float(prev)) < DEMAND_REFRESH_MIN_INTERVAL_S
        ):
            return
    body = {
        **existing,
        'task_id': task_id,
        'provider_id': provider_id,
        'updated_at': now,
        'waiting': effective_waiting,
        'role': role,
        'lead_waiting': lead_waiting,
    }
    store._repo.save(DEMANDS, task_id, body, row[1] if row else 0)


def clear_lead_demand(store, task_id):
    if store is None or not task_id or not hasattr(store, '_repo'):
        return
    row = store._repo.load(DEMANDS, task_id)
    if not row or not isinstance(row[0], dict):
        return
    existing, rev = row
    if not existing.get('lead_waiting') and existing.get('role') != 'lead':
        return
    updated = {**existing, 'lead_waiting': False}
    if updated.get('role') == 'lead':
        updated['role'] = 'expert'
    store._repo.save(DEMANDS, task_id, updated, rev)


def record_claim(store, task_id, provider_id, now, *, policy=None):
    ceiling = min(policy.max_inflight, policy.provider_max_inflight or policy.max_inflight) if policy else None
    provider_cooldown.record_admission(store, provider_id, now, capacity=ceiling)
    sequence = store._repo.load('scheduling_sequence', 'claims')
    number = sequence[0]['value'] + 1 if sequence else 1
    store._repo.save('scheduling_sequence', 'claims', {'value': number}, sequence[1] if sequence else 0)
    row = store._repo.load(DEMANDS, task_id)
    body = {**(row[0] if row else {}), 'task_id': task_id, 'provider_id': provider_id,
            'updated_at': now, 'last_claim': number, 'waiting': True}
    store._repo.save(DEMANDS, task_id, body, row[1] if row else 0)


def capacity_reason(store, task_id, policy, *, role='expert', work=None, now=None):
    if now is not None and (reason := provider_cooldown.admission_reason(store, policy.provider_id, now)):
        return reason
    sessions = [row.record for row in store.list_inflight_sessions()]
    dialogues = active_dialogues(store)
    owned = [row for row in sessions if row.task_id == task_id]
    if role == 'lead' and (reason := lead_wait_reason(store, task_id)):
        return reason
    if work is not None and lane_busy(store, task_id, agent_lane(work, store)):
        return 'Waiting for this Agent\'s active session.'
    if work is not None and _substantive_source_agent_busy(store, task_id, work):
        return 'Waiting for the original author Agent to finish its active session.'
    if role != 'lead' and work is not None:
        if reason := target_lane_reason(store, task_id, work, sessions, now=now):
            return reason
    if len(sessions) + len(dialogues) >= policy.max_inflight:
        return 'Waiting for global session capacity.'
    if len(owned) + sum(row['task_id'] == task_id for row in dialogues) >= policy.max_inflight_per_task:
        return 'Waiting for task session capacity.'
    # Legacy sessions did not record a provider. They still own real capacity until cleanup.
    provider = [row for row in sessions if row.provider_id in (policy.provider_id, 'default', 'unknown')]
    capacity = provider_cooldown.capacity_limit(store, policy)
    provider_count = len(provider) + sum(row['provider_id'] in (policy.provider_id, 'default', 'unknown')
                                         for row in dialogues)
    if provider_count >= capacity:
        return f'Waiting for provider session capacity ({provider_count}/{capacity}); existing sessions continue.'
    if role != 'lead' and (reason := reserved_capacity_reason(store, task_id, policy, sessions, dialogues, capacity)):
        return reason
    if now is not None and _another_task_turn(store, task_id, policy, sessions, now):
        return 'Waiting for another ready task\'s scheduling turn.'
    return None


def _substantive_source_agent_busy(store, task_id, work) -> bool:
    from plumb.kernel.capability_requests import pending_repair
    from plumb.kernel.format_recovery import SUBSTANTIVE_FINALIZATION

    repair = pending_repair(store, work)
    if not repair or repair.get('mode') != SUBSTANTIVE_FINALIZATION:
        return False
    source_agent_id = repair.get('source_agent_id')
    if not source_agent_id:
        return False
    loaded = store._repo.load('agents', source_agent_id)
    if not loaded or loaded[0].get('task_id') != task_id:
        return False
    agent = loaded[0]
    return agent.get('active_session_id') is not None or agent.get('active_dialogue_turn_id') is not None


def _another_task_turn(store, task_id, policy, sessions, now):
    counts = {}
    for session in sessions:
        counts[session.task_id] = counts.get(session.task_id, 0) + 1
    demands = store._repo.list_collection(DEMANDS)
    own = next((row for identifier, row, _ in demands if identifier == task_id), {})
    own_turn = (counts.get(task_id, 0), own.get('last_claim', 0), task_id)
    for _, demand, _ in demands:
        other = demand['task_id']
        other_turn = (counts.get(other, 0), demand.get('last_claim', 0), other)
        if (other == task_id or not demand['waiting'] or now - demand['updated_at'] > 30
                or demand['provider_id'] != policy.provider_id or other_turn >= own_turn):
            continue
        task = store.load_task(other).record
        if task.status != statuses.RUNNING:
            continue
        if (demand.get('role') == 'lead' or demand.get('lead_waiting')) and not any(
                row.task_id == other and row.role == 'lead' for row in sessions):
            lead = retry_state(store, other)
            if (not lead or lead.get('resolved')
                    or lead['retry_at'] is not None and lead['retry_at'] <= now):
                return True
        ready = store.list_pending_work_orders(other)
        if any(dispatch_ready(store, row.record)
               and not retry_wait_reason(store, other, row.record, now)
               and not lane_busy(store, other, agent_lane(row.record, store))
               and not target_lane_reason(store, other, row.record, sessions, now=now) for row in ready):
            return True
    return False
