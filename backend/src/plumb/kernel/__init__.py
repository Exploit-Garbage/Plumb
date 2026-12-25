"""Kernel K — the deterministic, model-free scheduling core (docs/01 §2, docs/02, docs/06 §4 P1).

Uses PEP 562 lazy exports so importing offline L0 validators (e.g. ``plumb.verifier`` /
``plumb.kernel.port_gate``) never triggers eager ``sqlite3`` imports via ``ids.py`` or ``store.py``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from plumb.kernel.clock import Clock, ManualClock, SystemClock
    from plumb.kernel.dispatcher import CodeFallbackDispatcher, NoEligibleExpert
    from plumb.kernel.gates import (
        ACCEPTED,
        BLOCKED,
        PARTIAL,
        AuthorizationError,
        GateOutcome,
        authorize_start,
        gate_delivery,
    )
    from plumb.kernel.ids import IdSequencer
    from plumb.kernel.ledger import BudgetLedger
    from plumb.kernel.lease import DEFAULT_TTL_S, LeaseManager
    from plumb.kernel.loop import (
        DEFAULT_MAX_ATTEMPTS,
        DEFAULT_MAX_INFLIGHT,
        KernelLoop,
        RoundResult,
    )
    from plumb.kernel.records import Session, Task, WorkOrder
    from plumb.kernel.store import KernelStore, Stored
    from plumb.kernel.taskpack_builder import build_taskpack

__all__ = [
    'ACCEPTED',
    'AuthorizationError',
    'BLOCKED',
    'BudgetLedger',
    'Clock',
    'CodeFallbackDispatcher',
    'DEFAULT_MAX_ATTEMPTS',
    'DEFAULT_MAX_INFLIGHT',
    'DEFAULT_TTL_S',
    'GateOutcome',
    'IdSequencer',
    'KernelLoop',
    'KernelStore',
    'LeaseManager',
    'ManualClock',
    'NoEligibleExpert',
    'PARTIAL',
    'RoundResult',
    'Session',
    'Stored',
    'SystemClock',
    'Task',
    'WorkOrder',
    'authorize_start',
    'build_taskpack',
    'gate_delivery',
]

_EXPORTS = {
    'Clock': ('plumb.kernel.clock', 'Clock'),
    'ManualClock': ('plumb.kernel.clock', 'ManualClock'),
    'SystemClock': ('plumb.kernel.clock', 'SystemClock'),
    'CodeFallbackDispatcher': ('plumb.kernel.dispatcher', 'CodeFallbackDispatcher'),
    'NoEligibleExpert': ('plumb.kernel.dispatcher', 'NoEligibleExpert'),
    'ACCEPTED': ('plumb.kernel.gates', 'ACCEPTED'),
    'BLOCKED': ('plumb.kernel.gates', 'BLOCKED'),
    'PARTIAL': ('plumb.kernel.gates', 'PARTIAL'),
    'AuthorizationError': ('plumb.kernel.gates', 'AuthorizationError'),
    'GateOutcome': ('plumb.kernel.gates', 'GateOutcome'),
    'authorize_start': ('plumb.kernel.gates', 'authorize_start'),
    'gate_delivery': ('plumb.kernel.gates', 'gate_delivery'),
    'IdSequencer': ('plumb.kernel.ids', 'IdSequencer'),
    'BudgetLedger': ('plumb.kernel.ledger', 'BudgetLedger'),
    'DEFAULT_TTL_S': ('plumb.kernel.lease', 'DEFAULT_TTL_S'),
    'LeaseManager': ('plumb.kernel.lease', 'LeaseManager'),
    'DEFAULT_MAX_ATTEMPTS': ('plumb.kernel.loop', 'DEFAULT_MAX_ATTEMPTS'),
    'DEFAULT_MAX_INFLIGHT': ('plumb.kernel.loop', 'DEFAULT_MAX_INFLIGHT'),
    'KernelLoop': ('plumb.kernel.loop', 'KernelLoop'),
    'RoundResult': ('plumb.kernel.loop', 'RoundResult'),
    'Session': ('plumb.kernel.records', 'Session'),
    'Task': ('plumb.kernel.records', 'Task'),
    'WorkOrder': ('plumb.kernel.records', 'WorkOrder'),
    'KernelStore': ('plumb.kernel.store', 'KernelStore'),
    'Stored': ('plumb.kernel.store', 'Stored'),
    'build_taskpack': ('plumb.kernel.taskpack_builder', 'build_taskpack'),
}


def __getattr__(name: str):
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
    module_name, attr_name = target
    from importlib import import_module

    value = getattr(import_module(module_name), attr_name)
    globals()[name] = value
    return value
