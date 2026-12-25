"""Backward-compatible re-export of kernel research timing ledger."""

from plumb.kernel.research_timing import (
    begin_invocation,
    record_input_publication,
    record_tool_observation,
    timing_projection,
)

__all__ = [
    'begin_invocation',
    'record_input_publication',
    'record_tool_observation',
    'timing_projection',
]
