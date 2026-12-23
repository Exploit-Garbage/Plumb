"""Terminal-width clipping for compact labels, never for the underlying records."""

from plumb.cli.markdown_ft import clip_cells


def compact_line(value, width):
    return clip_cells(value, max(1, width))
