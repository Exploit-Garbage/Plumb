"""Target-instance 3-state concurrency lock (``target_lane``) for live runtime protection.

Scopes expert concurrency per ``(task_id, target_instance_id)`` — and across tasks sharing
the same laboratory node ``(host, port, target_instance_id)`` — into four classes:
  1. ``NONE`` (pure static analysis / offline synthesis): unthrottled on ``target_lane``.
  2. ``SHARED_READ`` (``surface_mapper``): up to 2 concurrent sessions per target;
     mutually exclusive only with ``EXCLUSIVE_RESET``.
  3. ``MUTATING_PROBE`` (``dynamic_prober``, ``bypass_tester``, ``chain_analyst``,
     ``unauth_identity_harvester``, ``auth_rce_expert``, ``poc_author``): strictly 1 concurrent
     session per target (and mutually exclusive with ``EXCLUSIVE_RESET``) to prevent concurrent
     payloads from corrupting or crashing the container.
  4. ``EXCLUSIVE_RESET`` (``env_restorer``, ``review_attack_validator``, ``deployment_engineer``):
     strictly exclusive (concurrency = 1, waiting for all inflight ``SHARED_READ`` and
     ``MUTATING_PROBE`` sessions on that target to finish) so clean-room blind replay is never
     polluted by concurrent probe traffic.

Admission is strictly cooperative: waiting work queues until active sessions finish and
never preemptively terminates an inflight session.
"""

from __future__ import annotations

from plumb.contracts.host_tools import grant_for
from plumb.contracts.io_registry import PortType
from plumb.kernel.port_bus import list_packets

LANE_NONE = 'NONE'
LANE_SHARED_READ = 'SHARED_READ'
LANE_MUTATING_PROBE = 'MUTATING_PROBE'
LANE_EXCLUSIVE_RESET = 'EXCLUSIVE_RESET'

SHARED_READ_MAX_CONCURRENCY = 2

SHARED_READ_EXPERTS = frozenset({
    'surface_mapper',
})
MUTATING_PROBE_EXPERTS = frozenset({
    'dynamic_prober',
    'bypass_tester',
    'chain_analyst',
    'unauth_identity_harvester',
    'auth_rce_expert',
    'poc_author',
})
EXCLUSIVE_RESET_EXPERTS = frozenset({
    'env_restorer',
    'review_attack_validator',
    'deployment_engineer',
})


def expert_target_lane_mode(expert_id: str) -> str:
    """Return the target-lane concurrency mode for ``expert_id``."""
    eid = str(expert_id or '').strip()
    if eid in EXCLUSIVE_RESET_EXPERTS:
        return LANE_EXCLUSIVE_RESET
    if eid in MUTATING_PROBE_EXPERTS:
        return LANE_MUTATING_PROBE
    if eid in SHARED_READ_EXPERTS:
        return LANE_SHARED_READ
    return LANE_NONE


def resolve_target_instance_id(store, task_id: str, work=None) -> str:
    """Resolve the target instance identifier for ``(task_id, work)``, defaulting to ``'default_target'``."""
    bindings = getattr(work, 'port_bindings', None) if work is not None else None
    if isinstance(bindings, dict):
        explicit = str(bindings.get('target_instance_id', '') or '').strip()
        if explicit:
            return explicit

    if store is not None and hasattr(store, '_repo'):
        env_packets = list_packets(store, task_id, port_type=PortType.RUNTIME_ENV_STATE)
        if env_packets:
            meta = env_packets[-1].summary_meta or {}
            for key in ('instance_id', 'container', 'environment_instance_id', 'server_address', 'target_ref'):
                val = str(meta.get(key, '') or '').strip()
                if val:
                    return val

        env_row = store._repo.load('lab_environments', task_id)
        if env_row is not None and isinstance(env_row[0], dict):
            for key in ('instance_id', 'server_address', 'target_ref'):
                val = str(env_row[0].get(key, '') or '').strip()
                if val:
                    return val

    return 'default_target'


def resolve_shared_node_key(store, task_id: str) -> tuple[str, int] | None:
    """Resolve the shared laboratory node ``(host, port)`` for ``task_id``, or ``None``."""
    if store is None or not hasattr(store, '_repo') or not task_id:
        return None
    node = (grant_for(store, task_id) or {}).get('node')
    if not isinstance(node, dict) or not node.get('host') or node.get('port') is None:
        auth = store._repo.load('lab_authorizations', task_id)
        node = auth[0].get('node') if auth and isinstance(auth[0], dict) else None
    if isinstance(node, dict) and node.get('host') and node.get('port') is not None:
        try:
            return (str(node['host']).strip(), int(node['port']))
        except (TypeError, ValueError):
            return None
    return None


def target_lane_reason(store, task_id: str, work, inflight_sessions=None, *, now=None) -> str | None:
    """Return a non-empty admission wait reason when ``work`` is blocked by ``target_lane``."""
    if work is None:
        return None
    mode = expert_target_lane_mode(getattr(work, 'expert_id', ''))
    if mode == LANE_NONE:
        return None

    sessions = (
        [row.record for row in store.list_inflight_sessions()]
        if inflight_sessions is None
        else list(inflight_sessions)
    )
    cand_node = resolve_shared_node_key(store, task_id)
    cand_target = resolve_target_instance_id(store, task_id, work)
    cand_wo_id = getattr(work, 'work_order_id', '')
    node_cache: dict[str, tuple[str, int] | None] = {task_id: cand_node}

    active_shared: list[str] = []
    active_mutating: list[str] = []
    active_exclusive: list[str] = []

    for sess in sessions:
        other_task_id = getattr(sess, 'task_id', '')
        same_task = other_task_id == task_id
        if getattr(sess, 'role', '') == 'lead':
            continue
        other_wo_id = getattr(sess, 'work_order_id', '')
        if not other_wo_id or (same_task and other_wo_id == cand_wo_id):
            continue
        if not same_task:
            if cand_node is None:
                continue
            if other_task_id not in node_cache:
                node_cache[other_task_id] = resolve_shared_node_key(store, other_task_id)
            if node_cache[other_task_id] != cand_node:
                continue
        other_stored = store.load_work_order(other_wo_id)
        if other_stored is None:
            continue
        other_wo = other_stored.record
        other_mode = expert_target_lane_mode(other_wo.expert_id)
        if other_mode == LANE_NONE:
            continue
        if resolve_target_instance_id(store, other_task_id, other_wo) != cand_target:
            continue
        label = (
            f'{other_wo.expert_id}({other_wo.work_order_id})'
            if same_task
            else f'{other_task_id}:{other_wo.expert_id}({other_wo.work_order_id})'
        )
        if other_mode == LANE_EXCLUSIVE_RESET:
            active_exclusive.append(label)
        elif other_mode == LANE_MUTATING_PROBE:
            active_mutating.append(label)
        elif other_mode == LANE_SHARED_READ:
            active_shared.append(label)

    scope_desc = (
        f'{cand_target!r} on {cand_node[0]}:{cand_node[1]}'
        if cand_node is not None
        else repr(cand_target)
    )

    if active_exclusive:
        return (
            f'Waiting for exclusive target_lane lock on {scope_desc} '
            f'held by {active_exclusive[0]}.'
        )

    if mode == LANE_EXCLUSIVE_RESET:
        blockers = [*active_mutating, *active_shared]
        if blockers:
            return (
                f'Waiting for active target_lane session(s) {", ".join(blockers)} on {scope_desc} '
                f'to finish before exclusive {work.expert_id}.'
            )
        return None

    if mode == LANE_MUTATING_PROBE:
        if active_mutating:
            return (
                f'Waiting for mutating_probe target_lane slot on {scope_desc} '
                f'held by {active_mutating[0]}.'
            )
        return _closure_priority_yield_reason(
            store, task_id, work, mode, cand_target, scope_desc, now=now,
        )

    if mode == LANE_SHARED_READ:
        if len(active_shared) >= SHARED_READ_MAX_CONCURRENCY:
            return (
                f'Waiting for shared_read target_lane slot on {scope_desc} '
                f'({len(active_shared)}/{SHARED_READ_MAX_CONCURRENCY} active).'
            )
        return _closure_priority_yield_reason(
            store, task_id, work, mode, cand_target, scope_desc, now=now,
        )

    return None


def _closure_priority_yield_reason(
    store, task_id: str, work, mode: str, cand_target: str, scope_desc: str, *, now=None,
) -> str | None:
    """Prevent lower-tier live probes from starving a ready Tier-0 0day closure work order."""
    if store is None or not hasattr(store, '_repo'):
        return None
    from plumb.kernel import statuses
    from plumb.kernel.agents import agent_lane, lane_busy
    from plumb.kernel.clock import SystemClock
    from plumb.kernel.environment_dispatch import dispatch_ready
    from plumb.kernel.records import WorkOrder
    from plumb.kernel.research_contract import enabled as research_enabled
    from plumb.kernel.runtime_failures import retry_wait_reason
    from plumb.kernel.scheduling import TIER_0DAY_CLOSURE, dispatch_priority_tier

    if dispatch_priority_tier(work) <= TIER_0DAY_CLOSURE:
        return None
    cand_wo_id = getattr(work, 'work_order_id', '')
    pending_rows = store._repo.list_collection('work_orders', task_id=task_id, status=statuses.PENDING)
    if not pending_rows:
        return None
    check_now = SystemClock().now() if now is None else now
    reform = research_enabled(store, task_id)
    dispatch_guard_fn = None
    if reform:
        from plumb.kernel.orchestration_ports import get_orchestration_ports

        dispatch_guard_fn = get_orchestration_ports().dispatch_guard
    cand_is_kernel_auto = str(getattr(work, 'research_stage', '') or '').endswith(
        (':auto_verify', ':auto_extract')
    )
    for _wid, body, _rev in pending_rows:
        other = WorkOrder.from_dict(body)
        if other.work_order_id == cand_wo_id:
            continue
        if dispatch_priority_tier(other) > TIER_0DAY_CLOSURE:
            continue
        other_mode = expert_target_lane_mode(other.expert_id)
        if other_mode == LANE_NONE:
            continue
        if other_mode == LANE_MUTATING_PROBE and mode != LANE_MUTATING_PROBE:
            continue
        if resolve_target_instance_id(store, task_id, other) != cand_target:
            continue
        if not dispatch_ready(store, other):
            continue
        if retry_wait_reason(store, task_id, other, check_now):
            continue
        if lane_busy(store, task_id, agent_lane(other, store)):
            continue
        if dispatch_guard_fn is not None and not dispatch_guard_fn(store, other, now=check_now):
            if not cand_is_kernel_auto:
                continue
        return (
            f'Yielding target_lane on {scope_desc} to higher-priority 0day closure work '
            f'{other.expert_id}({other.work_order_id}).'
        )
    return None
