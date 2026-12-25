"""Markdown rows and stable message anchors for an independently scrolling reader."""

from bisect import bisect_right

from plumb.cli.markdown_ft import flatten_fragment_lines, render_markdown_lines


def markdown_ansi(text, width):
    """Direct AST-to-FormattedText entry (replaces legacy 8-color Rich->ANSI roundtrip)."""
    return flatten_fragment_lines(render_markdown_lines(text, max(1, width)))


class ReaderDocument:
    WINDOW_THRESHOLD = 400
    WINDOW_OVERSCAN = 80

    def __init__(self):
        self.blocks, self.lines, self.spans = [], [], []
        self._blocks_by_key, self._span_starts, self._spans_by_key = {}, [], {}
        self.cursor, self.following, self.new_content = 0, True, False
        self.signature, self.cache = None, {}
        self._scroll_top = 0

    def anchor(self, line):
        if not self.spans:
            return None
        idx = bisect_right(self._span_starts, line) - 1
        if 0 <= idx < len(self.spans):
            key, start, end = self.spans[idx]
            if start <= line < end:
                return key, line - start
        return None

    def line_at(self, anchor):
        if anchor is not None:
            span = self._spans_by_key.get(anchor[0])
            if span is not None:
                start, end = span
                return start + min(anchor[1], end - start - 1)
        return min(self.cursor, max(0, len(self.lines) - 1))

    def update(self, blocks, width, top=0, *, announce=True):
        signature = width, [(block['key'], block['markdown'], block.get('search_text')) for block in blocks]
        self.blocks = blocks
        self._blocks_by_key = {block['key']: block for block in blocks}
        self._scroll_top = top
        if signature == self.signature:
            return False, top
        cursor_anchor, top_anchor = self.anchor(self.cursor), self.anchor(top)
        changed = self.signature is not None and self.signature[1] != signature[1]
        self.new_content |= announce and changed and not self.following
        self.signature = signature
        self._render(blocks, width)
        self.cursor = len(self.lines) - 1 if self.following else self.line_at(cursor_anchor)
        new_top = self.cursor if self.following else self.line_at(top_anchor)
        self._scroll_top = new_top
        return True, new_top

    def _render(self, blocks, width):
        lines, spans, span_starts, spans_by_key, cache = [], [], [], {}, {}
        for block in blocks:
            key, markdown = block['key'], block['markdown']
            stored = self.cache.get(key)
            if stored is None or stored[:2] != (markdown, width):
                styled = render_markdown_lines(markdown, max(1, width - 3))
                stored = markdown, width, styled
            cache[key] = stored
            start = len(lines)
            lines.extend(stored[2])
            lines.append([])
            end = len(lines)
            spans.append((key, start, end))
            span_starts.append(start)
            spans_by_key[key] = (start, end)
        from plumb.cli.i18n import tr

        self.lines = lines or [[('', tr(
            '暂未收到公开过程。新的回复和工具结果会自动显示。',
            'No public progress recorded yet. New replies and tool results appear automatically.',
        ))]]
        self.spans, self._span_starts, self._spans_by_key, self.cache = (
            spans, span_starts, spans_by_key, cache,
        )

    def move(self, delta):
        self.following = False
        self.cursor = max(0, min(len(self.lines) - 1, self.cursor + delta))

    def latest(self):
        self.following, self.new_content = True, False
        self.cursor = max(0, len(self.lines) - 1)

    def find(self, query, *, backward=False):
        needle = query.casefold()
        matches = []
        for key, start, _end in self.spans:
            block = self._blocks_by_key.get(key)
            if block is not None and needle in block.get('search_text', block['markdown']).casefold():
                matches.append((key, start))
        if not matches:
            return None
        after = [row for row in matches if row[1] < self.cursor] if backward else [
            row for row in matches if row[1] > self.cursor]
        key, position = (after[-1] if after else matches[-1]) if backward else (after[0] if after else matches[0])
        self.following, self.cursor = False, position
        return key

    @property
    def current_block(self):
        anchor = self.anchor(self.cursor)
        return self._blocks_by_key.get(anchor[0]) if anchor else None

    def fragments(self, viewport_rows=None, *, scroll_top=None, overscan=WINDOW_OVERSCAN):
        total = len(self.lines)
        if total <= self.WINDOW_THRESHOLD:
            start, end = 0, total
        else:
            rows = max(20, viewport_rows) if viewport_rows is not None else 80
            pad = max(20, overscan)
            anchor_top = self._scroll_top if scroll_top is None else scroll_top
            top = max(0, min(total - 1, anchor_top))
            if self.cursor < top - pad or self.cursor > top + rows + pad:
                top = max(0, self.cursor - rows // 2)
            start = max(0, min(top, self.cursor) - pad)
            end = min(total, max(top + rows, self.cursor + 1) + pad)
        result = []
        if start > 0:
            result.append(('', '\n' * start))
        for index in range(start, end):
            result.append(('class:cursor', '› ' if index == self.cursor else '  '))
            result.extend(self.lines[index])
            if index < total - 1:
                result.append(('', '\n'))
        if end < total:
            trailing = total - end - 1
            if trailing > 0:
                result.append(('', '\n' * trailing))
        return result
