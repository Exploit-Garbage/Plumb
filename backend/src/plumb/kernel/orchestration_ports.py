"""Dependency Inversion ports allowing workflow/service orchestration to plug into Kernel K."""

from dataclasses import dataclass
from typing import Any, Callable

from plumb.kernel.impact_basis import hard_wait, hard_wait_strict, is_kernel_auto_work
from plumb.kernel.research_contract import enabled

HELD = 'environment_change_held'
RELEASED = 'environment_change_released'


def _default_active_holds(store) -> list[dict]:
    if store is None or not hasattr(store, '_repo'):
        return []
    events = store._repo.list_collection('events', kinds=(HELD, RELEASED))
    if not events:
        return []
    released = {row['hold_id'] for _, row, _ in events if row.get('kind') == RELEASED}
    return [row for _, row, _ in events if row.get('kind') == HELD and row.get('hold_id') not in released]


def _default_hold_activity(_store, _hold) -> dict:
    return {}


def _default_consumer_cleanup_reason(_store, _hold) -> str:
    return ''


def _default_noop_holds(_store, _ids, _task_id) -> None:
    return None


def _default_repair_session_held(_store, _task_id, _session_id, *, session=None) -> bool:
    _ = session
    return False


def _default_repair_hold_refusal(_store, _work, *, remote_action=False) -> dict | None:
    _ = remote_action
    return None


def _default_checkpoint_wait(_store, _work, _delivery_dict) -> str:
    return ''


def _default_ensure_preparation(_store, _ids, _task_id) -> None:
    return None


def _default_delivery_problem(_store, _work) -> str:
    return ''


def _default_dispatch_guard(store, work, *, now=None, contract=None) -> bool:
    _ = now, contract
    if not enabled(store, work.task_id):
        return True
    if is_kernel_auto_work(work):
        return not hard_wait_strict(store, work.task_id)
    return not hard_wait(store, work.task_id)


def _default_attach_lead_tools(request, _kernel, _session_id, *, attach_timing: bool = False):
    _ = attach_timing
    return request


@dataclass(frozen=True, slots=True)
class KernelOrchestrationPorts:
    active_holds: Callable[..., list[dict]] = _default_active_holds
    hold_activity: Callable[..., dict] = _default_hold_activity
    consumer_cleanup_reason: Callable[..., str] = _default_consumer_cleanup_reason
    release_finished_holds: Callable[..., None] = _default_noop_holds
    reconcile_holds: Callable[..., None] = _default_noop_holds
    repair_session_held: Callable[..., bool] = _default_repair_session_held
    repair_hold_refusal: Callable[..., dict | None] = _default_repair_hold_refusal
    checkpoint_wait: Callable[..., str] = _default_checkpoint_wait
    ensure_preparation: Callable[..., None] = _default_ensure_preparation
    delivery_problem: Callable[..., str] = _default_delivery_problem
    dispatch_guard: Callable[..., bool] = _default_dispatch_guard
    attach_lead_tools: Callable[..., Any] = _default_attach_lead_tools


_PORTS = KernelOrchestrationPorts()
_WIRED = False


def register_orchestration_ports(ports: KernelOrchestrationPorts) -> None:
    global _PORTS, _WIRED
    _PORTS = ports
    _WIRED = True


def is_orchestration_wired() -> bool:
    return _WIRED


def get_orchestration_ports() -> KernelOrchestrationPorts:
    return _PORTS
