"""Shared provider backpressure after a rate-limit response, independent of research budgets."""

from plumb.persistence.provider_cooldown import (
    COLLECTION,
    RECOVERY_SPACING_S,
    RECOVERY_WINDOW_S,
    admission_reason,
    capacity_limit,
    clear_quota_circuit,
    has_quota_circuit,
    quota_circuit_status,
    record_admission,
    record_cooldown,
    record_quota_exhaustion,
    record_success,
)

__all__ = [
    'COLLECTION',
    'RECOVERY_SPACING_S',
    'RECOVERY_WINDOW_S',
    'admission_reason',
    'capacity_limit',
    'clear_quota_circuit',
    'has_quota_circuit',
    'quota_circuit_status',
    'record_admission',
    'record_cooldown',
    'record_quota_exhaustion',
    'record_success',
]
