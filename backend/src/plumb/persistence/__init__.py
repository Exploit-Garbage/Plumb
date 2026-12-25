"""Persistence plane (docs/01 §2): revision-CAS repository + append-only evidence store.

Uses PEP 562 lazy exports so importing lightweight persistence helpers or offline verifiers
never forces eager ``sqlite3`` import when the database layer is unused.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from plumb.persistence.evidence_store import EvidenceStore
    from plumb.persistence.repository import Repository, RevisionConflict

__all__ = ['EvidenceStore', 'Repository', 'RevisionConflict']

_EXPORTS = {
    'EvidenceStore': ('plumb.persistence.evidence_store', 'EvidenceStore'),
    'Repository': ('plumb.persistence.repository', 'Repository'),
    'RevisionConflict': ('plumb.persistence.repository', 'RevisionConflict'),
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
