"""Workflow-layer TaskPack and multi-model deterministic Delivery contract helpers."""

from __future__ import annotations

from plumb.kernel.loop import build_delivery_contract_reminder
from plumb.kernel.session_prompt import expert_prompt
from plumb.kernel.taskpack_builder import (
    ExpertNotInReport,
    build_taskpack,
    find_expert_entry,
    read_must_read,
    work_must_read,
    work_profile_entry,
)

__all__ = [
    'ExpertNotInReport',
    'build_delivery_contract_reminder',
    'build_expert_prompt',
    'build_taskpack',
    'find_expert_entry',
    'read_must_read',
    'work_must_read',
    'work_profile_entry',
]


def build_expert_prompt(taskpack_text: str, work, store, *, session=None, context: str = '') -> str:
    """Assemble the expert prompt including the 4-line multi-model JSON Delivery contract reminder."""
    reminder = build_delivery_contract_reminder(work, session)
    return expert_prompt(taskpack_text, work, store, context=context + reminder)
