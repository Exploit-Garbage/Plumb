"""Zero-dependency pre-invocation signature inspection helpers.

Separates ``inspect.signature`` probing from actual callable invocation so business
``TypeError`` / ``ValueError`` exceptions raised *inside* a callback are never misclassified
as unsupported keyword arguments or re-invoked a second time without safety parameters.
"""

from __future__ import annotations

import inspect


def supports_kwarg(fn, name: str) -> bool:
    """Return True when ``fn`` accepts keyword argument ``name`` (explicitly or via ``**kwargs``)."""
    if not callable(fn):
        return False
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get(name)
    if param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    ):
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def supports_positional_arg(fn, index: int = 0) -> bool:
    """Return True when ``fn`` accepts at least ``index + 1`` positional arguments."""
    if not callable(fn):
        return False
    try:
        params = tuple(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return False
    if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
        return True
    positional = [
        p for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    return len(positional) > index
