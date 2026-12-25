"""Workflow plane — Dynamic DAG orchestration and the knowledge-fact promotion ledger."""

from plumb.wiring import ensure_default_wiring
from plumb.workflow.knowledge import (
    KnowledgeFact,
    KnowledgeNote,
    KnowledgeService,
    KnowledgeStore,
    PromotionError,
    PublishCheck,
)

ensure_default_wiring()

__all__ = [
    'KnowledgeFact',
    'KnowledgeNote',
    'KnowledgeService',
    'KnowledgeStore',
    'PromotionError',
    'PublishCheck',
]
