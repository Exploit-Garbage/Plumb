"""Direct Markdown AST -> prompt_toolkit FormattedText renderer with unified CJK cell width.

Design invariants:
1. Zero Rich -> ANSI -> prompt_toolkit double-parsing overhead.
2. Copy-Safe Scrollback: zero left-gutter border characters on body lines and zero right vertical
   borders on code blocks or history cards so multi-line mouse drag-selection stays 100% clean.
3. Single unified character-width engine across the entire CLI (wcwidth + exact Unicode fallback).
4. Pure-stdlib fallback when optional [cli] extras (markdown-it-py / pygments / wcwidth) are absent.
"""

import asyncio
from collections import OrderedDict
from contextlib import contextmanager
import contextvars
from functools import lru_cache
import re
import threading
import unicodedata

from plumb.cli.i18n import tr
from plumb.cli.scrollback import display_text

try:
    from wcwidth import wcwidth as _wcwidth
except ImportError:  # pragma: no cover - optional [cli] extra
    _wcwidth = None

try:
    from markdown_it import MarkdownIt as _MarkdownIt
except ImportError:  # pragma: no cover - optional [cli] extra
    _MarkdownIt = None

try:
    from pygments import lex as _pygments_lex
    from pygments.lexers import TextLexer as _TextLexer, get_lexer_by_name as _get_lexer_by_name
    from pygments.token import Token as _PygToken
except ImportError:  # pragma: no cover - optional [cli] extra
    _pygments_lex = None
    _get_lexer_by_name = None
    _TextLexer = None
    _PygToken = None


Fragment = tuple[str, str]
FragmentLine = list[Fragment]


def char_width(ch: str) -> int:
    """Display column width of a single Unicode character."""
    if not ch:
        return 0
    if ch == '\t':
        return 4
    if ord(ch) < 32 or ord(ch) == 127:
        return 0
    if _wcwidth is not None:
        w = _wcwidth(ch)
        return 0 if w < 0 else w
    category = unicodedata.category(ch)
    if category in ('Mn', 'Me', 'Cf'):
        return 0
    if unicodedata.east_asian_width(ch) in ('W', 'F'):
        return 2
    return 1


def cell_width(text: str) -> int:
    """Display column width of a string (handles CJK wide glyphs and zero-width combiners)."""
    total = 0
    for ch in text:
        total += char_width(ch)
    return total


def clip_cells(text: str, max_cells: int, *, ellipsis: str = '…') -> str:
    """Truncate single-line text to fit within ``max_cells`` terminal columns."""
    clean = ' '.join(display_text(text).split())
    limit = max(1, int(max_cells))
    if cell_width(clean) <= limit:
        return clean
    ell_w = cell_width(ellipsis)
    if limit <= ell_w:
        return ellipsis[:limit]
    budget = limit - ell_w
    out: list[str] = []
    used = 0
    for ch in clean:
        w = char_width(ch)
        if used + w > budget:
            break
        out.append(ch)
        used += w
    return ''.join(out) + ellipsis


def pad_cells(text: str, target_cells: int, *, align: str = 'left') -> str:
    """Pad text with spaces to reach ``target_cells`` display columns."""
    w = cell_width(text)
    if w >= target_cells:
        return text
    pad = ' ' * (target_cells - w)
    if align == 'right':
        return pad + text
    return text + pad


def wrap_fragments(fragments: list[Fragment], width: int) -> list[FragmentLine]:
    """Word/character-wrap a single logical line of styled fragments to terminal column width."""
    limit = max(1, int(width))
    # Fast O(N) path for single-line pure-ASCII fragments that already fit within width.
    if fragments:
        fast_len = 0
        fast_ok = True
        for _style, text in fragments:
            if not text:
                continue
            if not text.isascii() or '\n' in text or '\t' in text or '\r' in text:
                fast_ok = False
                break
            for ch in text:
                if ord(ch) < 32 or ord(ch) == 127:
                    fast_ok = False
                    break
            if not fast_ok:
                break
            fast_len += len(text)
            if fast_len > limit:
                fast_ok = False
                break
        if fast_ok:
            merged: FragmentLine = []
            for style, text in fragments:
                if not text:
                    continue
                if merged and merged[-1][0] == style:
                    merged[-1] = (style, merged[-1][1] + text)
                else:
                    merged.append((style, text))
            return [merged]

    lines: list[FragmentLine] = [[]]
    col = 0
    for style, text in fragments:
        if not text:
            continue
        for ch in text:
            if ch == '\n':
                lines.append([])
                col = 0
                continue
            w = char_width(ch)
            if col > 0 and col + w > limit:
                lines.append([])
                col = 0
            current = lines[-1]
            if current and current[-1][0] == style:
                current[-1] = (style, current[-1][1] + ch)
            else:
                current.append((style, ch))
            col += w
    return lines


def flatten_fragment_lines(lines: list[FragmentLine]) -> list[Fragment]:
    """Join styled lines with newline separators into a single FormattedText list."""
    out: list[Fragment] = []
    for idx, line in enumerate(lines):
        if idx:
            out.append(('', '\n'))
        out.extend(line)
    return out


def fragments_plain_text(lines: list[FragmentLine]) -> str:
    """Extract raw plain text from styled lines (used for copy-safety & assertions)."""
    return '\n'.join(''.join(text for _style, text in line) for line in lines)


# ---- Syntax highlighting ----------------------------------------------------

_MD_PARSER_SINGLETON = None
_MD_PARSER_CLS = None


def _get_markdown_parser():
    global _MD_PARSER_SINGLETON, _MD_PARSER_CLS
    if _MarkdownIt is None:
        return None
    if _MD_PARSER_SINGLETON is None or _MD_PARSER_CLS is not _MarkdownIt:
        md = _MarkdownIt('commonmark')
        try:
            md.enable('strikethrough')
        except Exception:
            pass
        _MD_PARSER_SINGLETON = md
        _MD_PARSER_CLS = _MarkdownIt
    return _MD_PARSER_SINGLETON


@lru_cache(maxsize=64)
def _cached_lexer(lang: str):
    if _get_lexer_by_name is None or not lang:
        return None
    try:
        return _get_lexer_by_name(lang, stripnl=False)
    except Exception:
        return None


_MD_CACHE_LOCK = threading.Lock()
_MD_RENDER_CACHE: OrderedDict[tuple[int, str], list[FragmentLine]] = OrderedDict()
_MD_RENDER_CACHE_MAX = 128
_MD_RENDER_CACHE_MAX_CHARS = 262_144
_CODE_BLOCK_CACHE: OrderedDict[tuple[str, str], list[FragmentLine]] = OrderedDict()
_CODE_BLOCK_CACHE_MAX = 64
_EVENT_LOOP_SYNC_HIGHLIGHT_MAX_LINES = 80
_EVENT_LOOP_SYNC_HIGHLIGHT_MAX_CHARS = 3_000
_EVENT_LOOP_SYNC_MARKDOWN_MAX_CHARS = 8_192
_PREWARM_MIN_CHARS = 1_600
_PREWARM_FENCE_MIN_LINES = 40
_FRAME_PRERENDERED_MD: contextvars.ContextVar[dict[tuple[int, str], list[FragmentLine]] | None] = (
    contextvars.ContextVar('_FRAME_PRERENDERED_MD', default=None)
)


@contextmanager
def bind_prerendered_markdown(mapping: dict[tuple[int, str], list[FragmentLine]] | None):
    """Bind frame-scoped worker-prerendered Markdown (including >262KB blocks) during scrollback flush."""
    token = _FRAME_PRERENDERED_MD.set(mapping)
    try:
        yield
    finally:
        _FRAME_PRERENDERED_MD.reset(token)


def _in_asyncio_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def _clone_fragment_lines(lines: list[FragmentLine]) -> list[FragmentLine]:
    return [list(line) for line in lines]


def needs_async_markdown_prewarm(text: str, width: int = 80) -> bool:
    """Return True when ``text`` is large enough that Pygments/Markdown should run on a worker thread."""
    clean = display_text(text or '')
    if not clean.strip():
        return False
    limit = max(8, int(width))
    if len(clean) <= _MD_RENDER_CACHE_MAX_CHARS:
        with _MD_CACHE_LOCK:
            if (limit, clean) in _MD_RENDER_CACHE:
                return False
    if len(clean) > _PREWARM_MIN_CHARS:
        return True
    if ('```' in clean or '~~~' in clean) and clean.count('\n') > _PREWARM_FENCE_MIN_LINES:
        return True
    return False


def prewarm_markdown_blocks(
    items: list[str] | tuple[str, ...],
    width: int = 80,
) -> dict[tuple[int, str], list[FragmentLine]]:
    """Pre-render heavy Markdown/Pygments blocks off the asyncio loop thread.

    Returns a frame-local dictionary holding ALL rendered blocks (including payloads exceeding
    ``_MD_RENDER_CACHE_MAX_CHARS`` or ``_MD_RENDER_CACHE_MAX``) while still populating the bounded
    persistent LRU cache for normal-sized blocks.
    """
    limit = max(8, int(width))
    out: dict[tuple[int, str], list[FragmentLine]] = {}
    for raw in items:
        clean = display_text(raw or '')
        if not clean.strip():
            continue
        key = (limit, clean)
        if key in out:
            continue
        if len(clean) <= _MD_RENDER_CACHE_MAX_CHARS:
            with _MD_CACHE_LOCK:
                cached = _MD_RENDER_CACHE.get(key)
                if cached is not None:
                    _MD_RENDER_CACHE.move_to_end(key)
                    out[key] = _clone_fragment_lines(cached)
                    continue
        rendered = _render_markdown_lines_uncached(clean, limit)
        out[key] = _clone_fragment_lines(rendered)
        if len(clean) <= _MD_RENDER_CACHE_MAX_CHARS:
            with _MD_CACHE_LOCK:
                _MD_RENDER_CACHE[key] = _clone_fragment_lines(rendered)
                _MD_RENDER_CACHE.move_to_end(key)
                while len(_MD_RENDER_CACHE) > _MD_RENDER_CACHE_MAX:
                    _MD_RENDER_CACHE.popitem(last=False)
    return out


def prewarm_markdown_cache(items: list[str] | tuple[str, ...], width: int = 80) -> None:
    """Pre-render heavy Markdown/Pygments blocks off the asyncio loop thread into the bounded LRU."""
    prewarm_markdown_blocks(items, width=width)


def _highlight_code_block_lines(raw_lines: list[str], lang: str) -> list[FragmentLine]:
    if _pygments_lex is None or not lang:
        return [[('class:surface.code', display_text(line))] for line in raw_lines]
    lexer = _cached_lexer(lang)
    if lexer is None:
        return [[('class:surface.code', display_text(line))] for line in raw_lines]
    joined = '\n'.join(display_text(line) for line in raw_lines)
    cache_key = (lang, joined)
    if len(joined) <= _MD_RENDER_CACHE_MAX_CHARS:
        with _MD_CACHE_LOCK:
            cached = _CODE_BLOCK_CACHE.get(cache_key)
            if cached is not None:
                _CODE_BLOCK_CACHE.move_to_end(cache_key)
                return _clone_fragment_lines(cached)
    # Circuit breaker: never run heavy synchronous Pygments lexing directly on the asyncio loop thread.
    if _in_asyncio_event_loop() and (
        len(raw_lines) > _EVENT_LOOP_SYNC_HIGHLIGHT_MAX_LINES
        or len(joined) > _EVENT_LOOP_SYNC_HIGHLIGHT_MAX_CHARS
    ):
        return [[('class:surface.code', display_text(line))] for line in raw_lines]
    lines: list[FragmentLine] = [[]]
    for ttype, value in _pygments_lex(joined, lexer):
        if not value:
            continue
        style = _pyg_style(ttype)
        parts = value.replace('\r\n', '\n').replace('\r', '\n').split('\n')
        for idx, chunk in enumerate(parts):
            if idx > 0:
                lines.append([])
            if chunk:
                cur = lines[-1]
                if cur and cur[-1][0] == style:
                    cur[-1] = (style, cur[-1][1] + chunk)
                else:
                    cur.append((style, chunk))
    # Trim trailing empty line added by Pygments lexer newline normalization when exceeding raw_lines
    while len(lines) > len(raw_lines) and not lines[-1]:
        lines.pop()
    result = [line or [('class:surface.code', '')] for line in lines]
    if len(joined) <= _MD_RENDER_CACHE_MAX_CHARS:
        with _MD_CACHE_LOCK:
            _CODE_BLOCK_CACHE[cache_key] = _clone_fragment_lines(result)
            _CODE_BLOCK_CACHE.move_to_end(cache_key)
            while len(_CODE_BLOCK_CACHE) > _CODE_BLOCK_CACHE_MAX:
                _CODE_BLOCK_CACHE.popitem(last=False)
    return result


def _pyg_style(ttype) -> str:
    if _PygToken is None:
        return 'class:surface.code'
    if ttype in _PygToken.Keyword or ttype in _PygToken.Operator.Word:
        return 'class:surface.code class:md.keyword'
    if ttype in _PygToken.Literal.String:
        return 'class:surface.code class:md.string'
    if ttype in _PygToken.Comment:
        return 'class:surface.code class:md.comment'
    if ttype in _PygToken.Literal.Number:
        return 'class:surface.code class:md.number'
    if ttype in _PygToken.Name.Function or ttype in _PygToken.Name.Class:
        return 'class:surface.code class:md.function'
    return 'class:surface.code'


# ---- Copy-Safe Markdown rendering ------------------------------------------

_INLINE_TOKEN = re.compile(
    r'(`[^`]+`|\*\*[^*]+\*\*|__[^_]+__|\*[^*\n]+\*|\[([^\]]+)\]\(([^)]+)\))'
)


def _inline_fragments(text: str, base_style: str = '') -> FragmentLine:
    parts: FragmentLine = []
    pos = 0
    for match in _INLINE_TOKEN.finditer(text):
        if match.start() > pos:
            parts.append((base_style, text[pos:match.start()]))
        token = match.group(0)
        if token.startswith('`') and token.endswith('`'):
            parts.append(('class:md.code.inline', token[1:-1]))
        elif (token.startswith('**') and token.endswith('**')) or (token.startswith('__') and token.endswith('__')):
            style = f'{base_style} class:md.bold'.strip()
            parts.append((style, token[2:-2]))
        elif token.startswith('*') and token.endswith('*'):
            style = f'{base_style} class:md.italic'.strip()
            parts.append((style, token[1:-1]))
        elif match.group(2) is not None:
            parts.append(('class:md.link', match.group(2)))
            parts.append(('class:text.muted', f' ({match.group(3)})'))
        pos = match.end()
    if pos < len(text):
        parts.append((base_style, text[pos:]))
    return parts or [(base_style, '')]


def _render_code_block(code: str, lang: str, width: int) -> list[FragmentLine]:
    """Render an open-side hairline code block: ZERO left/right vertical border chars!"""
    limit = max(12, width)
    label = f' {lang} ' if lang else ' code '
    top_fill = max(2, limit - cell_width(label) - 2)
    lines: list[FragmentLine] = [[
        ('class:surface.rule', '──'),
        ('class:surface.code.header', label),
        ('class:surface.rule', '─' * top_fill),
    ]]
    raw_lines = code.rstrip('\n').splitlines() or ['']
    for highlighted in _highlight_code_block_lines(raw_lines, lang):
        wrapped = wrap_fragments(highlighted, limit)
        for wline in wrapped:
            lines.append(wline)
    lines.append([('class:surface.rule', '─' * limit)])
    return lines


def _render_with_markdown_it(text: str, width: int) -> list[FragmentLine]:
    md = _get_markdown_parser()
    if md is None:
        return []
    tokens = md.parse(text)
    lines: list[FragmentLine] = []
    idx = 0
    in_quote = 0
    list_stack: list[tuple[str, int, bool]] = []

    def _blank():
        if lines and lines[-1]:
            lines.append([])

    while idx < len(tokens):
        tok = tokens[idx]
        ttype = tok.type
        if ttype == 'heading_open':
            _blank()
            if idx + 1 < len(tokens) and tokens[idx + 1].type == 'inline':
                heading_frags = _render_inline_children(tokens[idx + 1], 'class:md.heading')
                lines.extend(wrap_fragments(heading_frags, width))
                idx += 2
        elif ttype in ('fence', 'code_block'):
            _blank()
            lang = (tok.info or '').strip().split()[0] if tok.info else ''
            lines.extend(_render_code_block(tok.content, lang, width))
            _blank()
        elif ttype == 'html_block':
            _blank()
            lines.extend(_render_code_block(tok.content, 'html', width))
            _blank()
        elif ttype == 'blockquote_open':
            in_quote += 1
        elif ttype == 'blockquote_close':
            in_quote = max(0, in_quote - 1)
            _blank()
        elif ttype == 'bullet_list_open':
            list_stack.append(('bullet', 0, False))
        elif ttype == 'ordered_list_open':
            start = int(tok.attrGet('start') or 1)
            list_stack.append(('ordered', start, False))
        elif ttype in ('bullet_list_close', 'ordered_list_close'):
            if list_stack:
                list_stack.pop()
            if not list_stack:
                _blank()
        elif ttype == 'list_item_open':
            if list_stack:
                kind, num, _pending = list_stack[-1]
                list_stack[-1] = (kind, num + 1 if kind == 'ordered' else num, True)
        elif ttype == 'hr':
            _blank()
            lines.append([('class:surface.rule', '─' * max(8, width))])
            _blank()
        elif ttype == 'inline':
            base = 'class:md.quote' if in_quote else ''
            prefix: FragmentLine = []
            if list_stack:
                indent = '  ' * max(0, len(list_stack) - 1)
                kind, num, marker_pending = list_stack[-1]
                marker = f'{indent}• ' if kind == 'bullet' else f'{indent}{num - 1}. '
                if marker_pending:
                    prefix.append(('class:work.active', marker))
                    list_stack[-1] = (kind, num, False)
                else:
                    prefix.append(('', ' ' * len(marker)))
            elif in_quote:
                prefix.append(('class:text.muted', '  '))
            rendered = prefix + _render_inline_children(tok, base)
            lines.extend(wrap_fragments(rendered, width))
            if not list_stack:
                lines.append([])
        idx += 1

    while lines and not lines[-1]:
        lines.pop()
    return lines or [[]]


def _render_inline_children(tok, base_style: str) -> FragmentLine:
    children = tok.children or ()
    if not children:
        return _inline_fragments(display_text(tok.content or ''), base_style)
    out: FragmentLine = []
    bold = 0
    italic = 0
    link_href: str | None = None
    for child in children:
        ct = child.type
        if ct == 'strong_open':
            bold += 1
        elif ct == 'strong_close':
            bold = max(0, bold - 1)
        elif ct == 'em_open':
            italic += 1
        elif ct == 'em_close':
            italic = max(0, italic - 1)
        elif ct == 'link_open':
            link_href = child.attrGet('href')
        elif ct == 'link_close':
            if link_href:
                out.append(('class:text.muted', f' ({display_text(link_href)})'))
            link_href = None
        elif ct == 'code_inline':
            out.append(('class:md.code.inline', display_text(child.content)))
        elif ct == 'image':
            alt = display_text(child.content or '') or tr('图片', 'image')
            src = display_text(child.attrGet('src') or '')
            out.append(('class:md.link', tr(f'[图片: {alt}]', f'[Image: {alt}]')))
            if src:
                out.append(('class:text.muted', f' ({src})'))
        elif ct in ('softbreak', 'hardbreak'):
            out.append(('', '\n'))
        elif ct in ('text', 'html_inline'):
            styles = [s for s in (base_style,
                                  'class:md.link' if link_href else '',
                                  'class:md.bold' if bold else '',
                                  'class:md.italic' if italic else '') if s]
            out.append((' '.join(styles), display_text(child.content)))
    return out or [(base_style, '')]


def _render_stdlib_fallback(text: str, width: int) -> list[FragmentLine]:
    """Clean stdlib block renderer when markdown-it-py is not installed."""
    lines: list[FragmentLine] = []
    raw_lines = display_text(text).splitlines()
    idx = 0
    while idx < len(raw_lines):
        raw = raw_lines[idx]
        stripped = raw.strip()
        if stripped.startswith('```'):
            fence = stripped[:3]
            lang = stripped[3:].strip().split()[0] if len(stripped) > 3 else ''
            idx += 1
            code_buf: list[str] = []
            while idx < len(raw_lines) and not raw_lines[idx].strip().startswith(fence):
                code_buf.append(raw_lines[idx])
                idx += 1
            if idx < len(raw_lines):
                idx += 1
            lines.extend(_render_code_block('\n'.join(code_buf), lang, width))
            continue
        if not stripped:
            if lines and lines[-1]:
                lines.append([])
            idx += 1
            continue
        if stripped.startswith('#'):
            heading = stripped.lstrip('#').strip()
            lines.extend(wrap_fragments([('class:md.heading', heading)], width))
            idx += 1
            continue
        if re.fullmatch(r'[-*_]{3,}', stripped):
            lines.append([('class:surface.rule', '─' * max(8, width))])
            idx += 1
            continue
        if stripped.startswith(('> ', '>')):
            quote = stripped[1:].lstrip()
            lines.extend(wrap_fragments([('class:md.quote', '  ' + quote)], width))
            idx += 1
            continue
        bullet_match = re.match(r'^(\s*)[-*+]\s+(.*)$', raw)
        if bullet_match:
            indent, body = bullet_match.group(1), bullet_match.group(2)
            frags = [('class:work.active', f'{indent}• ')] + _inline_fragments(body)
            lines.extend(wrap_fragments(frags, width))
            idx += 1
            continue
        ordered_match = re.match(r'^(\s*)(\d+\.)\s+(.*)$', raw)
        if ordered_match:
            indent, num, body = ordered_match.group(1), ordered_match.group(2), ordered_match.group(3)
            frags = [('class:work.active', f'{indent}{num} ')] + _inline_fragments(body)
            lines.extend(wrap_fragments(frags, width))
            idx += 1
            continue
        lines.extend(wrap_fragments(_inline_fragments(raw), width))
        idx += 1
    while lines and not lines[-1]:
        lines.pop()
    return lines or [[]]


def _render_markdown_lines_uncached(clean: str, limit: int) -> list[FragmentLine]:
    if _MarkdownIt is not None:
        return _render_with_markdown_it(clean, limit)
    return _render_stdlib_fallback(clean, limit)


def _render_fast_plain_lines(clean: str, limit: int) -> list[FragmentLine]:
    """O(N) non-blocking plain-text fallback when an uncached >8KB block hits the asyncio loop."""
    lines: list[FragmentLine] = []
    in_fence = False
    fence_char = ''
    step = max(8, int(limit))
    for raw_line in clean.splitlines():
        stripped = raw_line.strip()
        if not in_fence and (stripped.startswith('```') or stripped.startswith('~~~')):
            in_fence = True
            fence_char = stripped[:3]
            lang = stripped[3:].strip()
            rule = f'── {lang} ' + '─' * max(2, step - len(lang) - 5) if lang else '─' * step
            lines.append([('class:text.subtle', clip_cells(rule, step))])
            continue
        if in_fence and stripped.startswith(fence_char) and stripped.strip(fence_char[0]) == '':
            in_fence = False
            fence_char = ''
            lines.append([('class:text.subtle', '─' * step)])
            continue
        style = 'class:surface.code' if in_fence else 'class:text.primary'
        if not raw_line:
            lines.append([])
            continue
        if raw_line.isascii():
            for pos in range(0, len(raw_line), step):
                lines.append([(style, raw_line[pos:pos + step])])
        else:
            lines.extend(wrap_fragments([(style, raw_line)], step))
    while lines and not lines[-1]:
        lines.pop()
    return lines or [[]]


def render_markdown_lines(text: str, width: int = 80) -> list[FragmentLine]:
    """Render Markdown directly into styled FormattedText lines without Rich->ANSI roundtrips."""
    clean = display_text(text or '')
    if not clean.strip():
        return [[]]
    limit = max(8, int(width))
    key = (limit, clean)
    frame_map = _FRAME_PRERENDERED_MD.get()
    if frame_map is not None:
        prerendered = frame_map.get(key)
        if prerendered is not None:
            return _clone_fragment_lines(prerendered)
    if len(clean) <= _MD_RENDER_CACHE_MAX_CHARS:
        with _MD_CACHE_LOCK:
            cached = _MD_RENDER_CACHE.get(key)
            if cached is not None:
                _MD_RENDER_CACHE.move_to_end(key)
                return _clone_fragment_lines(cached)
    if _in_asyncio_event_loop() and len(clean) > _EVENT_LOOP_SYNC_MARKDOWN_MAX_CHARS:
        return _render_fast_plain_lines(clean, limit)
    rendered = _render_markdown_lines_uncached(clean, limit)
    # Only cache when not running under the event-loop sync-highlight fallback for huge code blocks.
    if len(clean) <= _MD_RENDER_CACHE_MAX_CHARS and not (
        _in_asyncio_event_loop()
        and ('```' in clean or '~~~' in clean)
        and (len(clean) > _EVENT_LOOP_SYNC_HIGHLIGHT_MAX_CHARS or clean.count('\n') > _EVENT_LOOP_SYNC_HIGHLIGHT_MAX_LINES)
    ):
        with _MD_CACHE_LOCK:
            _MD_RENDER_CACHE[key] = _clone_fragment_lines(rendered)
            _MD_RENDER_CACHE.move_to_end(key)
            while len(_MD_RENDER_CACHE) > _MD_RENDER_CACHE_MAX:
                _MD_RENDER_CACHE.popitem(last=False)
    return rendered


def render_markdown_fragments(text: str, width: int = 80) -> list[Fragment]:
    """Render Markdown directly into a flat prompt_toolkit FormattedText fragment list."""
    return flatten_fragment_lines(render_markdown_lines(text, width))


def split_committed_blocks_with_offset(markdown_text: str) -> tuple[list[str], str, int]:
    """Split streaming Markdown into closed top-level blocks, trailing active text, and exact source offset.

    Returning the exact raw character offset lets scrollback committers slice remainders directly
    from the source string without falsely diverging on multi-blank-lines or tight fenced blocks.
    """
    if not markdown_text:
        return [], '', 0
    lines = markdown_text.splitlines(keepends=True)
    committed: list[str] = []
    buf: list[str] = []
    fence_marker: str | None = None
    pos = 0
    committed_end = 0

    for line in lines:
        pos += len(line)
        stripped = line.strip()
        if fence_marker is None:
            if stripped.startswith('```') or stripped.startswith('~~~'):
                fence_marker = stripped[:3]
                buf.append(line)
                continue
            if not stripped:
                if buf:
                    committed.append(''.join(buf).rstrip('\n'))
                    buf = []
                    committed_end = pos
                elif not buf and committed:
                    # Absorb extra consecutive blank lines into committed offset cleanly
                    committed_end = pos
                continue
            buf.append(line)
        else:
            buf.append(line)
            if stripped.startswith(fence_marker) and stripped.strip(fence_marker[0]) == '':
                fence_marker = None
                committed.append(''.join(buf).rstrip('\n'))
                buf = []
                committed_end = pos

    trailing = markdown_text[committed_end:]
    return committed, trailing, committed_end


def split_committed_blocks(markdown_text: str) -> tuple[list[str], str]:
    """Split streaming Markdown into closed top-level blocks and one trailing active block."""
    committed, trailing, _offset = split_committed_blocks_with_offset(markdown_text)
    return committed, trailing
