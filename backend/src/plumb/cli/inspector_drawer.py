"""In-process Alt-Screen Inspector Drawer sharing the main Event Loop and bottom Composer.

Replaces legacy standalone full-screen Applications (ExpertReader, PinnedConversation, QueuedReader):
- 4-section left navigation tree: Experts / Artifacts & 0-Day / Settlement & Report / Trace.
- O(viewport) true virtual row slicing (eliminating '\\n' * start padding).
- Line-level '/' / 'n' / 'N' search across single-block reports, traces, and multi-lang code previews.
- Off-thread pre-rendered Markdown/Pygments cache so asyncio render ticks stay strictly O(1) slice-only.
- Dynamic SGR 1006 mouse wheel & click support only while Drawer is open.
- Honest clipboard transfer (verified local clipboard via expert_transfer.copy_record; transparent
  OSC 52 fallback whenever local clipboard tools are unavailable or remote).
- Single-press Esc deterministic return to Inline mode (unwinds search -> zoom -> preview -> close).
"""

import base64
import os
from pathlib import PurePosixPath
import re
import threading

from plumb.cli.delivery_display import publication_text
from plumb.cli.expert_content import timeline_blocks
from plumb.cli.expert_projection import expert_rows
from plumb.cli.expert_transfer import copy_record, export_record, record_text
from plumb.cli.i18n import current_lang, tr
from plumb.cli.markdown_ft import (
    FragmentLine,
    cell_width,
    clip_cells,
    display_text,
    pad_cells,
    render_markdown_lines,
)
from plumb.cli.terminal_render import report_text
from plumb.cli.trace_display import trace_text
from plumb.cli.usage_display import dialogue_usage_text
from plumb.cli.view_model import ResearchViewModel

SECTIONS = (
    ('experts', '全部专家'),
    ('artifacts', '产物与证据'),
    ('report', '结算与完整报告'),
    ('trace', '耗时与调用链'),
)

SECTIONS_EN = {
    'experts': 'Experts',
    'artifacts': '0-Day & Artifacts',
    'report': 'Report & Settlement',
    'trace': 'Trace & Timings',
}

MAX_ARTIFACT_PREVIEW_CHARS = 200_000
LARGE_ASYNC_RENDER_CHARS = 8_000

_ARTIFACT_EXT_LANG_MAP = {
    '.json': 'json',
    '.jsonl': 'json',
    '.py': 'python',
    '.pyw': 'python',
    '.java': 'java',
    '.js': 'javascript',
    '.mjs': 'javascript',
    '.cjs': 'javascript',
    '.jsx': 'javascript',
    '.ts': 'typescript',
    '.tsx': 'typescript',
    '.go': 'go',
    '.rs': 'rust',
    '.c': 'c',
    '.h': 'c',
    '.cpp': 'cpp',
    '.cc': 'cpp',
    '.cxx': 'cpp',
    '.hpp': 'cpp',
    '.sh': 'bash',
    '.bash': 'bash',
    '.zsh': 'bash',
    '.yml': 'yaml',
    '.yaml': 'yaml',
    '.sql': 'sql',
    '.xml': 'xml',
    '.html': 'html',
    '.htm': 'html',
    '.toml': 'toml',
    '.php': 'php',
    '.rb': 'ruby',
    '.cs': 'csharp',
}


def localized_sections() -> tuple[tuple[str, str], ...]:
    if current_lang() == 'en':
        return tuple((key, SECTIONS_EN[key]) for key, _zh in SECTIONS)
    return SECTIONS


def _infer_artifact_fence_lang(title: str, media_type: str) -> str:
    lower_title = str(title or '').strip().lower()
    suffix = PurePosixPath(lower_title.replace('\\', '/')).suffix
    if suffix in _ARTIFACT_EXT_LANG_MAP:
        return _ARTIFACT_EXT_LANG_MAP[suffix]
    mtype = str(media_type or '').strip().lower()
    for token, lang in (
        ('json', 'json'),
        ('python', 'python'),
        ('javascript', 'javascript'),
        ('typescript', 'typescript'),
        ('yaml', 'yaml'),
        ('xml', 'xml'),
        ('html', 'html'),
        ('sql', 'sql'),
        ('x-sh', 'bash'),
        ('shellscript', 'bash'),
    ):
        if token in mtype:
            return lang
    return 'text'


def _controller_state_version(controller) -> int:
    sv = getattr(controller, 'state_version', None)
    if sv is not None:
        return int(sv)
    return int(getattr(controller, 'poll_version', 0))


class VirtualViewport:
    """O(viewport) true line-slicing viewport with line-level search index."""

    def __init__(self):
        self.lines: list[FragmentLine] = []
        self._line_search_index: list[str] = []
        self.block_spans: list[tuple[str, int, int]] = []
        self.blocks_by_key: dict[str, dict] = {}
        self.scroll_top: int = 0
        self.cursor: int = 0
        self.following: bool = True
        self.zoom_copy_safe: bool = False
        self._cache_lock = threading.Lock()
        self._block_render_cache: dict[tuple[str, int, int, int], list[FragmentLine]] = {}
        self._pending_async_blocks: list[tuple[str, str, int]] = []

    def prerender_blocks(self, blocks: list[dict], width: int) -> None:
        """Pre-render Markdown/Pygments blocks on a worker thread so render ticks stay O(1)."""
        gutter = 0 if self.zoom_copy_safe else 3
        inner = max(16, width - gutter)
        rendered_entries: dict[tuple[str, int, int, int], list[FragmentLine]] = {}
        for block in blocks:
            key = block['key']
            md_text = block.get('markdown', '')
            sig = (key, inner, len(md_text), hash(md_text))
            with self._cache_lock:
                existing = self._block_render_cache.get(sig)
            if existing is None:
                rendered_entries[sig] = render_markdown_lines(md_text, width=inner)
        if rendered_entries:
            with self._cache_lock:
                self._block_render_cache.update(rendered_entries)
                if len(self._block_render_cache) > 256:
                    for old_k in list(self._block_render_cache.keys())[:-192]:
                        self._block_render_cache.pop(old_k, None)

    def set_blocks(self, blocks: list[dict], width: int, *, async_nonblocking: bool = False) -> None:
        lines: list[FragmentLine] = []
        spans: list[tuple[str, int, int]] = []
        by_key: dict[str, dict] = {}
        gutter = 0 if self.zoom_copy_safe else 3
        inner = max(16, width - gutter)
        pending_async: list[tuple[str, str, int]] = []
        with self._cache_lock:
            cache_snapshot = dict(self._block_render_cache)
        new_cached: dict[tuple[str, int, int, int], list[FragmentLine]] = {}
        sync_chars_used = 0
        max_total_sync_chars = 3_000
        for block in blocks:
            key = block['key']
            by_key[key] = block
            start = len(lines)
            md_text = block.get('markdown', '')
            cache_sig = (key, inner, len(md_text), hash(md_text))
            rendered = cache_snapshot.get(cache_sig)
            if rendered is None:
                has_fence = '```' in md_text or '~~~' in md_text
                defer_threshold = 1_500 if has_fence else LARGE_ASYNC_RENDER_CHARS
                if async_nonblocking and (
                    len(md_text) > defer_threshold
                    or (sync_chars_used + len(md_text) > max_total_sync_chars and len(md_text) > 400)
                ):
                    pending_async.append((key, md_text, inner))
                    # Fast O(1) plain line preview while worker thread highlights AST/Pygments
                    raw_preview = display_text(md_text).splitlines()[:400]
                    rendered = [[('class:text.primary', clip_cells(ln, inner))] if ln else [] for ln in raw_preview]
                else:
                    rendered = render_markdown_lines(md_text, width=inner)
                    new_cached[cache_sig] = rendered
                    sync_chars_used += len(md_text)
            else:
                new_cached[cache_sig] = rendered
            lines.extend(rendered)
            lines.append([])
            spans.append((key, start, len(lines)))
        if new_cached:
            with self._cache_lock:
                self._block_render_cache.update(new_cached)
                if len(self._block_render_cache) > 256:
                    for old_k in list(self._block_render_cache.keys())[:-192]:
                        self._block_render_cache.pop(old_k, None)
        self._pending_async_blocks = pending_async
        self.lines = lines or [[('class:text.muted', tr('暂无记录，有新进展时会自动更新。', 'No records yet; updates stream automatically.'))]]
        self._line_search_index = [(''.join(text for _s, text in line)).casefold() for line in self.lines]
        self.block_spans = spans
        self.blocks_by_key = by_key
        max_idx = max(0, len(self.lines) - 1)
        if self.following:
            self.cursor = max_idx
        else:
            self.cursor = min(self.cursor, max_idx)
        self.scroll_top = min(self.scroll_top, max_idx)

    def visible_slice(self, viewport_rows: int) -> list[FragmentLine]:
        """Return strictly O(viewport_rows) lines for the visible screen window."""
        rows = max(1, int(viewport_rows))
        total = len(self.lines)
        if self.following:
            self.scroll_top = max(0, total - rows)
            self.cursor = max(0, total - 1)
        else:
            if self.cursor < self.scroll_top:
                self.scroll_top = self.cursor
            elif self.cursor >= self.scroll_top + rows:
                self.scroll_top = self.cursor - rows + 1
            self.scroll_top = max(0, min(self.scroll_top, max(0, total - rows)))
        window = self.lines[self.scroll_top:self.scroll_top + rows]
        result: list[FragmentLine] = []
        for offset, line in enumerate(window):
            if self.zoom_copy_safe:
                result.append(list(line))
            else:
                abs_line = self.scroll_top + offset
                prefix = ('class:cursor', '❯ ') if abs_line == self.cursor else ('', '  ')
                result.append([prefix, *line])
        while len(result) < rows:
            result.append([])
        return result

    def move(self, delta: int) -> None:
        self.following = False
        self.cursor = max(0, min(max(0, len(self.lines) - 1), self.cursor + delta))

    def scroll(self, delta: int, viewport_rows: int) -> None:
        self.following = False
        max_top = max(0, len(self.lines) - max(1, viewport_rows))
        self.scroll_top = max(0, min(max_top, self.scroll_top + delta))
        self.cursor = max(self.scroll_top, min(self.scroll_top + max(1, viewport_rows) - 1, self.cursor))

    def latest(self) -> None:
        self.following = True
        self.cursor = max(0, len(self.lines) - 1)

    @property
    def current_block(self) -> dict | None:
        for key, start, end in self.block_spans:
            if start <= self.cursor < end:
                return self.blocks_by_key.get(key)
        return None

    def find(self, query: str, *, backward: bool = False) -> bool:
        """Line-level forward/backward search across rendered lines + collapsed block search_text."""
        needle = (query or '').strip().casefold()
        if not needle:
            return False
        matched_lines: set[int] = {
            line_idx
            for line_idx, plain_lower in enumerate(self._line_search_index)
            if needle in plain_lower
        }
        # Include start line of any collapsed timeline block whose hidden search_text matches
        for key, start, end in self.block_spans:
            if any(start <= idx < end for idx in matched_lines):
                continue
            extra = (self.blocks_by_key.get(key) or {}).get('search_text') or ''
            if extra and needle in extra.casefold():
                matched_lines.add(start)
        if not matched_lines:
            return False
        matches = sorted(matched_lines)
        if backward:
            candidates = [pos for pos in matches if pos < self.cursor]
            target = candidates[-1] if candidates else matches[-1]
        else:
            candidates = [pos for pos in matches if pos > self.cursor]
            target = candidates[0] if candidates else matches[0]
        self.following = False
        self.cursor = target
        return True


class InspectorDrawerState:
    """Unified state for the In-Process Alt-Screen Inspector Drawer."""

    def __init__(self, controller):
        self.controller = controller
        self.open: bool = False
        self.section: str = 'experts'
        self.focus_pane: str = 'nav'  # 'nav' | 'detail' | 'composer'
        self.selected_agent_id: str | None = None
        self.expert_index: int = 0
        self.expanded_keys: dict[str, set[str]] = {}
        self.viewport = VirtualViewport()
        self.searching: bool = False
        self.search_query: str = ''
        self.status_message: str = ''
        self.artifact_preview: tuple[str, str, str] | None = None  # (title, markdown_body, raw_text)
        self._expert_rows: list[dict] = []
        self._nav_targets: list[tuple[str, object]] = []
        self._pending_artifact_focus: tuple[str | None, str | None] | None = None
        self._refresh_cache_key = None
        self._last_detail_width: int = 72
        self._async_mode: bool = False
        self._async_loading_key: tuple | None = None
        self._async_report_cache: tuple[tuple, list[dict]] | None = None
        self._async_trace_cache: tuple[tuple, list[dict]] | None = None
        self.zoom_copy_safe: bool = False

    def toggle_zoom_copy_safe(self) -> bool:
        self.zoom_copy_safe = not self.zoom_copy_safe
        self.viewport.zoom_copy_safe = self.zoom_copy_safe
        if self.zoom_copy_safe:
            self.focus_pane = 'detail'
            self.status_message = '__zoom_copy_safe__'
        else:
            self.status_message = ''
        self._refresh_cache_key = None
        return self.zoom_copy_safe

    def select_agent_by_id(self, agent_id: str) -> bool:
        for idx, row in enumerate(self._expert_rows):
            if row.get('agent_id') == agent_id:
                self.section = 'experts'
                self.expert_index = idx
                self.selected_agent_id = agent_id
                self.artifact_preview = None
                self.focus_pane = 'detail'
                self.viewport.following = True
                self._refresh_cache_key = None
                return True
        return False

    def open_drawer(self, *, section: str = 'experts', agent_id: str | None = None) -> None:
        self.open = True
        self.section = section if section in dict(SECTIONS) else 'experts'
        self.artifact_preview = None
        self.searching = False
        self.status_message = ''
        if agent_id:
            self.selected_agent_id = agent_id
            self.focus_pane = 'detail'
        elif self.zoom_copy_safe:
            self.focus_pane = 'detail'
        else:
            self.focus_pane = 'nav' if self.section == 'experts' else 'detail'

    def close_drawer(self) -> None:
        self.open = False
        self.searching = False
        self.artifact_preview = None
        self.status_message = ''
        self.zoom_copy_safe = False
        self.viewport.zoom_copy_safe = False

    def reset(self) -> None:
        self.close_drawer()
        self.selected_agent_id = None
        self.expert_index = 0
        self.expanded_keys.clear()
        self.viewport = VirtualViewport()
        self._expert_rows = []
        self._nav_targets = []
        self._pending_artifact_focus = None
        self._refresh_cache_key = None
        self._async_loading_key = None
        self._async_report_cache = None
        self._async_trace_cache = None

    def handle_escape(self) -> str:
        """Deterministic single-Esc rule: search -> zoom -> preview -> close drawer."""
        if self.searching:
            self.searching = False
            return 'search_closed'
        if self.zoom_copy_safe:
            self.toggle_zoom_copy_safe()
            return 'zoom_closed'
        if self.artifact_preview is not None:
            self.artifact_preview = None
            return 'preview_closed'
        self.close_drawer()
        return 'drawer_closed'

    def cycle_focus(self, *, reverse: bool = False) -> str:
        """Cycle focus across currently visible panes ONLY (never focus hidden 'nav' during zoom!)."""
        order = ('detail', 'composer') if self.zoom_copy_safe else ('nav', 'detail', 'composer')
        if self.focus_pane not in order:
            self.focus_pane = order[0]
            return self.focus_pane
        idx = order.index(self.focus_pane)
        self.focus_pane = order[(idx + (-1 if reverse else 1)) % len(order)]
        return self.focus_pane

    def select_section(self, section: str) -> None:
        if section in dict(SECTIONS):
            self.section = section
            self.artifact_preview = None
            self.status_message = ''
            self.viewport.following = section == 'experts'
            self.viewport.scroll_top = 0
            self.viewport.cursor = 0

    def move_nav(self, delta: int) -> None:
        self.status_message = ''
        if delta == 0:
            return
        keys = [row[0] for row in SECTIONS]
        if delta > 0:
            if self.section == 'experts' and self._expert_rows:
                if self.expert_index + delta < len(self._expert_rows):
                    self.expert_index += delta
                    self.selected_agent_id = self._expert_rows[self.expert_index]['agent_id']
                    self.artifact_preview = None
                    self.viewport.following = True
                    return
                self.select_section('artifacts')
                return
            idx = keys.index(self.section)
            next_sec = keys[(idx + 1) % len(keys)]
            self.select_section(next_sec)
            if next_sec == 'experts' and self._expert_rows:
                self.expert_index = 0
                self.selected_agent_id = self._expert_rows[0]['agent_id']
            return

        # delta < 0
        if self.section == 'experts' and self._expert_rows:
            if self.expert_index + delta >= 0:
                self.expert_index += delta
                self.selected_agent_id = self._expert_rows[self.expert_index]['agent_id']
                self.artifact_preview = None
                self.viewport.following = True
                return
            self.select_section('trace')
            return
        idx = keys.index(self.section)
        prev_sec = keys[(idx - 1) % len(keys)]
        self.select_section(prev_sec)
        if prev_sec == 'experts' and self._expert_rows:
            self.expert_index = len(self._expert_rows) - 1
            self.selected_agent_id = self._expert_rows[self.expert_index]['agent_id']

    def select_nav_row(self, row: int) -> None:
        self.status_message = ''
        if 0 <= row < len(self._nav_targets):
            kind, target = self._nav_targets[row]
            if kind == 'section':
                self.select_section(str(target))
            elif kind == 'expert' and isinstance(target, int) and 0 <= target < len(self._expert_rows):
                self.section = 'experts'
                self.expert_index = target
                self.selected_agent_id = self._expert_rows[target]['agent_id']
                self.artifact_preview = None
                self.viewport.following = True

    def activate_current(self) -> None:
        self.status_message = ''
        if self.focus_pane == 'nav':
            self.focus_pane = 'detail'
            return
        if self.section == 'report':
            return
        block = self.viewport.current_block
        if not block:
            return
        if block.get('expandable') and self.selected_agent_id:
            self.viewport.following = False
            bucket = self.expanded_keys.setdefault(self.selected_agent_id, set())
            bucket.symmetric_difference_update({block['key']})
        elif block.get('artifacts'):
            items = block['artifacts']
            if len(items) == 1:
                self.open_artifact(items[0])
            else:
                first_ref = items[0].get('reference')
                owner = items[0].get('agent_id') or self.selected_agent_id
                self.select_section('artifacts')
                self._pending_artifact_focus = (owner, first_ref)
                self._refresh_cache_key = None
                self.status_message = tr(
                    f'已展开 {len(items)} 项产物与证据，按 ↑↓ 选择后回车阅读全文。',
                    f'Expanded {len(items)} artifacts & evidence items; select with ↑↓ and press Enter to open.',
                )

    def open_artifact(self, row: dict) -> None:
        owner_agent_id = row.get('agent_id') or self.selected_agent_id
        task_id = getattr(self.controller, 'task_id', None)
        if not owner_agent_id or not task_id:
            return
        try:
            service = self.controller.terminal._service()
            is_evidence = row.get('status') == 'evidence' or ('source' in row and 'media_type' not in row)
            if is_evidence:
                res = service.agent_evidence(task_id, owner_agent_id, row['reference'])
            else:
                res = service.agent_artifact(task_id, owner_agent_id, row['reference'])
            title = row.get('name') or row.get('reference') or tr('产物内容', 'Artifact')
            if isinstance(res, dict) and res.get('binary'):
                size_b = res.get('bytes', 0)
                mtype = row.get('media_type') or res.get('media_type') or 'application/octet-stream'
                sha = res.get('sha256') or ''
                err = res.get('error') or tr(
                    '该文件为二进制内容，终端内不做原始字节直接渲染。',
                    'Binary payload; raw bytes are not rendered directly in the terminal.',
                )
                summary_lines = [
                    f'### {title}',
                    '',
                    tr(
                        f'- 类型：`{mtype}`（二进制文件，{size_b} 字节）',
                        f'- Type: `{mtype}` (binary file, {size_b} bytes)',
                    ),
                ]
                if sha:
                    summary_lines.append(f'- SHA-256: `{sha}`')
                summary_lines.extend([
                    '',
                    err,
                    '',
                    tr('提示：可按 `x` 将说明导出到工作区查看。', 'Tip: press `x` to export metadata to workspace.'),
                ])
                md_body = '\n'.join(summary_lines)
                self.artifact_preview = (title, md_body, md_body)
            else:
                if isinstance(res, dict):
                    content = res['text'] if 'text' in res else (res['content'] if 'content' in res else '')
                    mtype = str(row.get('media_type') or res.get('media_type') or '')
                else:
                    content = str(res)
                    mtype = str(row.get('media_type') or '')
                if not isinstance(content, str):
                    content = str(content)
                if not content:
                    md_body = f'### {title}\n\n' + tr('（空文件，0 字节）', '(Empty file, 0 bytes)')
                else:
                    truncated_note = ''
                    preview_text = content
                    if len(content) > MAX_ARTIFACT_PREVIEW_CHARS:
                        preview_text = content[:MAX_ARTIFACT_PREVIEW_CHARS]
                        truncated_note = tr(
                            f'\n\n---\n*（预览已截断至前 {MAX_ARTIFACT_PREVIEW_CHARS:,} 字符以保持终端响应流畅；'
                            f'全文共 {len(content):,} 字符，按 `x` 可导出完整原文件。）*',
                            f'\n\n---\n*(Preview truncated to first {MAX_ARTIFACT_PREVIEW_CHARS:,} chars for smooth scrolling; '
                            f'total {len(content):,} chars — press `x` to export full file.)*',
                        )
                    lower_title = str(title).lower()
                    if mtype == 'text/markdown' or lower_title.endswith(('.md', '.markdown')):
                        md_body = f'### {title}\n\n{preview_text}{truncated_note}'
                    else:
                        runs = [len(m.group(0)) for m in re.finditer(r'`+', preview_text)]
                        fence = '`' * max(3, (max(runs) + 1) if runs else 3)
                        lang = _infer_artifact_fence_lang(str(title), mtype)
                        md_body = f'### {title}\n\n{fence}{lang}\n{preview_text}\n{fence}{truncated_note}'
                self.artifact_preview = (title, md_body, content)
            # Pre-render immediately on this worker thread so the next asyncio render tick is O(1) slice-only!
            self.viewport.zoom_copy_safe = self.zoom_copy_safe
            self.viewport.prerender_blocks(
                [{'key': 'preview', 'markdown': self.artifact_preview[1]}],
                width=max(24, self._last_detail_width),
            )
            self._refresh_cache_key = None
            self.viewport.following = False
            self.viewport.cursor = 0
            self.viewport.scroll_top = 0
        except Exception as error:
            self.status_message = tr(f'读取失败：{error}', f'Failed to read artifact: {error}')

    def trigger_retry_publication(self) -> None:
        try:
            self.controller.retry_publication()
            self.status_message = tr(
                '已启动严格成果发布检查，结果将在完成后显示。',
                'Started strict publication check; result will appear once complete.',
            )
        except Exception as error:
            self.status_message = tr(f'无法重试发布：{error}', f'Cannot retry publication: {error}')

    def copy_selected(self, *, write_osc52=None) -> str:
        """Honest clipboard copy: local verified clipboard, or OSC 52 fallback when unavailable/remote."""
        block = self.viewport.current_block
        if self.artifact_preview is not None:
            payload = self.artifact_preview[2]
        elif block and 'raw_record' in block:
            payload = record_text(block['raw_record'], self.controller.task_id)
        elif block:
            payload = block.get('markdown', '')
        else:
            self.status_message = tr('当前选中行没有可复制的内容。', 'Nothing selectable to copy on current line.')
            return self.status_message
        try:
            copy_record(payload)
            self.status_message = tr('已确认写入本机剪贴板。', 'Copied to local system clipboard.')
        except ValueError as error:
            # Never fabricate OS clipboard confirmation; trigger OSC 52 fallback whenever local clipboard
            # tools (pbcopy/wl-copy/xclip) fail or are unavailable (SSH, Docker, headless Linux, tmux).
            if write_osc52 is not None:
                raw_bytes = payload.encode('utf-8')
                if len(raw_bytes) > 74_000:
                    self.status_message = tr(
                        '内容超过 74KB 终端剪贴板上限，请按 x 安全导出到工作区文件。',
                        'Payload exceeds 74KB OSC 52 terminal limit; press x to export to workspace.',
                    )
                    return self.status_message
                encoded = base64.b64encode(raw_bytes).decode('ascii')
                seq = f'\x1b]52;c;{encoded}\x07'
                if os.environ.get('TMUX'):
                    seq = f'\x1bPtmux;\x1b{seq}\x1b\\'
                write_osc52(seq)
                self.status_message = tr(
                    '已发送终端 OSC 52 剪贴板序列（未收到系统回执确认；大段内容也可按 z 全宽框选或按 x 导出）。',
                    'Sent OSC 52 clipboard sequence to terminal (unconfirmed; press z for Copy-Safe zoom or x to export).',
                )
            else:
                self.status_message = str(error)
        return self.status_message

    def export_selected(self) -> str:
        block = self.viewport.current_block
        suggested_name = None
        if self.artifact_preview is not None:
            suggested_name = self.artifact_preview[0]
            payload = self.artifact_preview[2]
        elif block and 'raw_record' in block:
            payload = record_text(block['raw_record'], self.controller.task_id)
        elif block:
            arts = block.get('artifacts') or ()
            if arts and isinstance(arts[0], dict):
                suggested_name = arts[0].get('name') or arts[0].get('reference')
            payload = block.get('markdown', '')
        else:
            self.status_message = tr('当前没有可导出的记录。', 'No record selected to export.')
            return self.status_message
        try:
            workspace = self.controller.terminal.args.workspace
            path = export_record(payload, workspace, suggested_name=suggested_name)
            self.status_message = tr(f'已安全导出到：{path}', f'Exported safely to: {path}')
        except Exception as error:
            self.status_message = tr(f'导出失败：{error}', f'Export failed: {error}')
        return self.status_message

    def needs_background_load(self) -> tuple | None:
        if not self.open:
            return None
        if self.viewport._pending_async_blocks:
            first_key, _md, inner = self.viewport._pending_async_blocks[0]
            return ('prerender', first_key, inner, len(self.viewport._pending_async_blocks))
        if self.artifact_preview is not None:
            return None
        task_id = getattr(self.controller, 'task_id', None)
        conv = getattr(self.controller, 'conversation', None)
        conv_id = conv.get('conversation_id') if isinstance(conv, dict) else None
        state_ver = _controller_state_version(self.controller)
        lang = current_lang()
        if self.section == 'report':
            if not task_id and not conv_id:
                return None
            cache_id = task_id or f'__conv__:{conv_id}'
            sig = (cache_id, state_ver, lang)
            if self._async_report_cache is None or self._async_report_cache[0][:2] != (cache_id, state_ver) or (
                len(self._async_report_cache[0]) >= 3 and self._async_report_cache[0][2] != lang
            ):
                # Preserve exact 4-tuple signature ('report', task_id, conv_id, state_ver) for compatibility!
                return ('report', task_id, conv_id, state_ver)
            return None
        if not task_id:
            return None
        has_unhydrated = getattr(self.controller, 'has_unhydrated_streams', None)
        if self.section == 'experts' and callable(has_unhydrated):
            aid = self.selected_agent_id
            if aid and has_unhydrated(aid):
                return ('hydrate_expert', task_id, aid)
        elif self.section == 'artifacts' and callable(has_unhydrated):
            if has_unhydrated(None):
                return ('hydrate_all', task_id)
        elif self.section == 'trace':
            sig = (task_id, state_ver, lang)
            if self._async_trace_cache is None or self._async_trace_cache[0][:2] != (task_id, state_ver) or (
                len(self._async_trace_cache[0]) >= 3 and self._async_trace_cache[0][2] != lang
            ):
                return ('trace', task_id, state_ver)
        return None

    def preload_in_background(self, req: tuple) -> None:
        from plumb.contracts.callable_compat import supports_kwarg

        kind = req[0]
        hydrate = getattr(self.controller, 'hydrate_agent_streams', None)
        width = max(24, self._last_detail_width)
        if kind == 'prerender':
            vp = self.viewport
            pending = list(vp._pending_async_blocks)
            blocks = [{'key': k, 'markdown': md} for k, md, _inner in pending]
            vp.zoom_copy_safe = self.zoom_copy_safe
            vp.prerender_blocks(blocks, width=width)
            del vp._pending_async_blocks[:len(pending)]
        elif kind in ('hydrate_expert', 'hydrate_all') and callable(hydrate):
            target = req[2] if kind == 'hydrate_expert' else None
            if supports_kwarg(hydrate, 'expected_task_id'):
                hydrate(target, expected_task_id=req[1])
            else:
                hydrate(target)
        elif kind == 'report':
            _, task_id, conv_id, state_ver = req if len(req) == 4 else (
                req[0], req[1], (getattr(self.controller, 'conversation', None) or {}).get('conversation_id'), req[2],
            )
            lang = current_lang()
            blocks = self._compute_report_blocks(task_id)
            self.viewport.zoom_copy_safe = self.zoom_copy_safe
            self.viewport.prerender_blocks(blocks, width=width)
            cur_conv_id = (getattr(self.controller, 'conversation', None) or {}).get('conversation_id')
            if getattr(self.controller, 'task_id', None) == task_id and cur_conv_id == conv_id:
                self._async_report_cache = (((task_id or f'__conv__:{conv_id}'), state_ver, lang), blocks)
        elif kind == 'trace':
            _, task_id, state_ver = req
            lang = current_lang()
            blocks = self._compute_trace_blocks(task_id)
            self.viewport.zoom_copy_safe = self.zoom_copy_safe
            self.viewport.prerender_blocks(blocks, width=width)
            if getattr(self.controller, 'task_id', None) == task_id:
                self._async_trace_cache = ((task_id, state_ver, lang), blocks)
        self._refresh_cache_key = None

    def _compute_report_blocks(self, task_id: str | None) -> list[dict]:
        try:
            service = self.controller.terminal._service()
            conv = getattr(self.controller, 'conversation', None)
            usage_section = ''
            if isinstance(conv, dict) and conv.get('conversation_id') and hasattr(service, 'conversation_usage'):
                try:
                    view = service.conversation_usage(conv['conversation_id'])
                    usage_section = dialogue_usage_text(view.get('usage') or {})
                except Exception:
                    usage_section = ''
            if not task_id:
                if usage_section:
                    return [{'key': 'conv_usage', 'markdown': usage_section}]
                return [{'key': 'no_rep', 'markdown': tr('当前会话尚未关联研究任务。', 'No research task bound to this conversation yet.')}]
            from plumb.contracts.callable_compat import supports_kwarg

            if supports_kwarg(service.report, 'materialize_packages'):
                rep = service.report(task_id, materialize_packages=False)
            else:
                rep = service.report(task_id)
            body = report_text(rep)
            pub = publication_text(rep.get('publication'))
            if pub:
                body += '\n\n' + pub
            if usage_section:
                body += '\n\n---\n' + usage_section
            body += '\n\n---\n' + tr(
                '提示：按 `r` 键可重新检查严格成果发布（不影响研究状态）；按 `z` 可全宽纯净复制。',
                'Tip: press `r` to re-check strict publication; press `z` for full-width Copy-Safe selection.',
            )
            return [{'key': 'report', 'markdown': body}]
        except Exception as error:
            return [{'key': 'rep_err', 'markdown': tr(f'报告读取失败：{error}', f'Failed to load report: {error}')}]

    def _compute_trace_blocks(self, task_id: str) -> list[dict]:
        try:
            body = trace_text(self.controller.terminal._service().trace(task_id))
            return [{'key': 'trace', 'markdown': body}]
        except Exception as error:
            return [{'key': 'trace_err', 'markdown': tr(f'调用链读取失败：{error}', f'Failed to load trace: {error}')}]

    def refresh(self, *, detail_width: int, force: bool = False) -> None:
        self._last_detail_width = max(24, int(detail_width))
        task_id = getattr(self.controller, 'task_id', None)
        state_ver = _controller_state_version(self.controller)
        lang = current_lang()
        transcript = getattr(self.controller, 'transcript', None)
        raw_rev = getattr(transcript, 'revision', 0) if transcript is not None else 0
        # Isolate cache key per selected expert & section so chat streaming never thrashes report/trace/AST!
        if self.artifact_preview is not None or self.section in ('report', 'trace'):
            rev = 0
        elif self.section == 'experts' and self.selected_agent_id and hasattr(transcript, 'agent_revision'):
            rev = transcript.agent_revision(self.selected_agent_id)
        else:
            rev = raw_rev
        expanded_sig = tuple(sorted(self.expanded_keys.get(self.selected_agent_id or '', ())))
        preview_sig = (self.artifact_preview[0], len(self.artifact_preview[1])) if self.artifact_preview else None
        loading_sig = self._async_loading_key
        cache_key = (
            task_id,
            self.section,
            self.selected_agent_id,
            self.expert_index,
            state_ver,
            lang,
            rev,
            detail_width,
            self.zoom_copy_safe,
            expanded_sig,
            preview_sig,
            loading_sig,
        )
        if not force and cache_key == self._refresh_cache_key:
            return

        agents = list(getattr(self.controller, 'agents', ()) or ())
        state = self.controller.state if isinstance(self.controller.state, dict) else {}
        raw_rows = expert_rows(agents, state=state, include_progress=False, transcript=transcript)

        def _nav_priority(row: dict) -> int:
            st = row.get('status') or ''
            if st in ('external_input', 'blocked', 'failed', 'format_blocked', 'cleanup_pending'):
                return 0
            if st in ('running', 'review_running', 'format_repair_running', 'rework'):
                return 1
            if st in ('waiting', 'reviewing', 'startup_retry', 'provider_retry'):
                return 2
            return 3

        # Stable sort puts urgent/active specialists above completed ones while preserving original dispatch order within each group
        self._expert_rows = [
            row for _prio, _idx, row in sorted(
                ((_nav_priority(r), idx, r) for idx, r in enumerate(raw_rows)),
                key=lambda item: (item[0], item[1]),
            )
        ]
        if self._expert_rows:
            if self.selected_agent_id:
                idx = next((i for i, r in enumerate(self._expert_rows) if r['agent_id'] == self.selected_agent_id), None)
                self.expert_index = idx if idx is not None else min(self.expert_index, len(self._expert_rows) - 1)
            self.selected_agent_id = self._expert_rows[self.expert_index]['agent_id']
        else:
            self.selected_agent_id = None
            self.expert_index = 0

        entries = (
            transcript.visible(agent_id=self.selected_agent_id)
            if (transcript is not None and self.section == 'experts' and self.selected_agent_id)
            else (transcript.visible(details=True) if (transcript is not None and self.section == 'artifacts') else ())
        )
        blocks = self._build_detail_blocks(agents, entries, state)
        self.viewport.zoom_copy_safe = self.zoom_copy_safe
        self.viewport.set_blocks(
            blocks,
            width=max(24, detail_width),
            async_nonblocking=self._async_mode,
        )
        if self._pending_artifact_focus is not None and self.section == 'artifacts':
            focus_owner, focus_ref = self._pending_artifact_focus
            self._pending_artifact_focus = None
            for key, start, _end in self.viewport.block_spans:
                blk = self.viewport.blocks_by_key.get(key) or {}
                arts = blk.get('artifacts') or ()
                if arts and arts[0].get('agent_id') == focus_owner and (
                    not focus_ref or arts[0].get('reference') == focus_ref
                ):
                    self.viewport.following = False
                    self.viewport.cursor = start
                    break
        effective_rev = (
            0 if (self.artifact_preview is not None or self.section in ('report', 'trace'))
            else (
                transcript.agent_revision(self.selected_agent_id)
                if (self.section == 'experts' and self.selected_agent_id and hasattr(transcript, 'agent_revision'))
                else raw_rev
            )
        )
        self._refresh_cache_key = (
            task_id,
            self.section,
            self.selected_agent_id,
            self.expert_index,
            state_ver,
            lang,
            effective_rev,
            detail_width,
            self.zoom_copy_safe,
            expanded_sig,
            preview_sig,
            self._async_loading_key,
        )

    def _build_detail_blocks(self, agents, entries, state) -> list[dict]:
        if self.artifact_preview is not None:
            _title, md_body, _raw = self.artifact_preview
            return [{'key': 'preview', 'markdown': md_body, 'expandable': False}]
        if self.section == 'experts':
            agent = next((row for row in agents if row.get('agent_id') == self.selected_agent_id), None)
            if agent is None:
                return [{'key': 'empty', 'markdown': tr(
                    '还没有派出专家；启动研究后可在此查看每位专家的详细步骤与证据。',
                    'No specialists dispatched yet; start a task to inspect live reasoning & evidence.',
                )}]
            has_unhydrated = getattr(self.controller, 'has_unhydrated_streams', None)
            if callable(has_unhydrated) and has_unhydrated(agent['agent_id']):
                if self._async_mode:
                    return [{'key': 'loading_exp', 'markdown': tr(
                        '正在后台加载该专家的历史执行流与证据…',
                        'Loading historical execution stream & evidence in background…',
                    )}]
                self.controller.hydrate_agent_streams(agent['agent_id'])
                transcript = getattr(self.controller, 'transcript', None)
                entries = transcript.visible(details=True) if transcript is not None else entries
            expanded = self.expanded_keys.get(agent['agent_id'], set())
            own_entries = [e for e in entries if e.agent_id == agent['agent_id']]
            return timeline_blocks(agent, own_entries, expanded, agents=agents)
        if self.section == 'artifacts':
            has_unhydrated = getattr(self.controller, 'has_unhydrated_streams', None)
            if callable(has_unhydrated) and has_unhydrated(None) and not self._async_mode:
                self.controller.hydrate_agent_streams(None)
                transcript = getattr(self.controller, 'transcript', None)
                entries = transcript.visible(details=True) if transcript is not None else entries
            entries_by_agent: dict[str, list] = {}
            for entry in entries:
                if entry.agent_id:
                    entries_by_agent.setdefault(entry.agent_id, []).append(entry)
            blocks = []
            seen_items: set[tuple[str, str, str]] = set()
            stage_label_map = {
                'accepted': tr('已接纳产物', 'Accepted artifact'),
                'submitted': tr('已提交产物', 'Submitted artifact'),
                'staged': tr('暂存产物', 'Staged artifact'),
            }
            # Pin high-value stage deliverables (formal reports, PoCs, verified chains, limited snapshots) at top.
            for row in state.get('stage_deliveries') or ():
                if not isinstance(row, dict):
                    continue
                row_title = row.get('title') or row.get('expert_id') or tr('阶段材料', 'Stage Deliverable')
                del_id = row.get('delivery_id') or ''
                scope = row.get('publication_scope') or ''
                scope_tag = (
                    tr('已跑通攻击链（待 PoC 固化与双审）', 'Verified attack chain (pending PoC & dual review)')
                    if scope == 'accepted_stage_chain_unverified_poc'
                    else (
                        tr('受限快照（非最终结论）', 'Blocked snapshot (not a finding)')
                        if scope == 'limited_report'
                        else tr('阶段已接纳材料', 'Accepted stage deliverable')
                    )
                )
                for art in row.get('artifacts') or ():
                    if not isinstance(art, dict):
                        continue
                    ref = art.get('artifact_ref') or art.get('path') or ''
                    rel = art.get('relative_path') or ref
                    full_path = art.get('path') or ''
                    path_line = tr(f'\n  本机路径：`{full_path}`', f'\n  Local path: `{full_path}`') if full_path else ''
                    blocks.append({
                        'key': f'stage:{del_id}:{ref}',
                        'markdown': f'★ **{row_title}** ({scope_tag}) · `{rel}`{path_line}',
                        'artifacts': [{
                            'reference': ref,
                            'name': f'{del_id}-{rel}' if del_id else rel,
                            'media_type': art.get('media_type'),
                            'status': 'accepted',
                            'agent_id': row.get('session_id') or '',
                        }],
                        'expandable': False,
                    })
            for agent in agents:
                if agent.get('role') == 'lead':
                    continue
                aid = agent['agent_id']
                alabel = agent.get('label') or agent.get('expert_id') or aid
                for work in agent.get('work_orders', ()):
                    for item in work.get('artifacts', ()):
                        ref = item.get('artifact_ref') or item.get('path') or ''
                        if ref and (aid, 'artifact', ref) not in seen_items:
                            seen_items.add((aid, 'artifact', ref))
                            name = item.get('relative_path') or ref
                            blocks.append({
                                'key': f'art:{aid}:{ref}',
                                'markdown': f'**{alabel}** · {stage_label_map["accepted"]} · `{name}`',
                                'artifacts': [{
                                    'reference': ref,
                                    'name': name,
                                    'media_type': item.get('media_type'),
                                    'status': 'accepted',
                                    'agent_id': aid,
                                }],
                                'expandable': False,
                            })
                for tblock in timeline_blocks(agent, entries_by_agent.get(aid, ()), (), agents=agents):
                    if tblock.get('kind') == 'artifact':
                        for act in tblock.get('artifacts') or ():
                            ref = act.get('reference') or ''
                            if ref and (aid, 'artifact', ref) not in seen_items:
                                seen_items.add((aid, 'artifact', ref))
                                st = act.get('status') or 'staged'
                                name = act.get('name') or ref
                                blocks.append({
                                    'key': f'art:{aid}:{ref}',
                                    'markdown': f'**{alabel}** · {stage_label_map.get(st, tr("产物", "Artifact"))} · `{name}`',
                                    'artifacts': [{
                                        'reference': ref,
                                        'name': name,
                                        'media_type': act.get('media_type'),
                                        'status': st,
                                        'agent_id': aid,
                                    }],
                                    'expandable': False,
                                })
                for ev in agent.get('evidence_references', ()):
                    ref = ev.get('reference') or ''
                    if ref and (aid, 'evidence', ref) not in seen_items:
                        seen_items.add((aid, 'evidence', ref))
                        src = ev.get('source') or tr('证据记录', 'evidence')
                        blocks.append({
                            'key': f'ev:{aid}:{ref}',
                            'markdown': tr(
                                f'**{alabel}** · 原始证据（{src}） · `{ref}`',
                                f'**{alabel}** · Raw evidence ({src}) · `{ref}`',
                            ),
                            'artifacts': [{
                                'reference': ref,
                                'name': f'{ref} ({src})',
                                'status': 'evidence',
                                'source': src,
                                'agent_id': aid,
                            }],
                            'expandable': False,
                        })
            return blocks or [{'key': 'no_art', 'markdown': tr(
                '暂未生成可读取的产物文件或原始证据。',
                'No readable artifacts or raw evidence generated yet.',
            )}]
        state_ver = _controller_state_version(self.controller)
        lang = current_lang()
        if self.section == 'report':
            task_id = self.controller.task_id
            conv = getattr(self.controller, 'conversation', None)
            conv_id = conv.get('conversation_id') if isinstance(conv, dict) else None
            if not task_id and not conv_id:
                return [{'key': 'no_rep', 'markdown': tr('当前会话尚未关联研究任务。', 'No research task bound to this conversation yet.')}]
            cache_id = task_id or f'__conv__:{conv_id}'
            if (
                self._async_report_cache is not None
                and self._async_report_cache[0][0] == cache_id
                and self._async_report_cache[0][2] == lang
            ):
                if self._async_report_cache[0] == (cache_id, state_ver, lang) or self._async_mode:
                    return self._async_report_cache[1]
            if self._async_mode:
                return [{'key': 'loading_rep', 'markdown': tr('正在后台生成结算与报告视图…', 'Loading settlement & report view in background…')}]
            blocks = self._compute_report_blocks(task_id)
            self._async_report_cache = ((cache_id, state_ver, lang), blocks)
            return blocks
        # Trace section
        task_id = self.controller.task_id
        if not task_id:
            return [{'key': 'no_trace', 'markdown': tr('当前会话尚无任务调用链路记录。', 'No call-chain trace recorded for this conversation yet.')}]
        if (
            self._async_trace_cache is not None
            and self._async_trace_cache[0][0] == task_id
            and self._async_trace_cache[0][2] == lang
        ):
            if self._async_trace_cache[0] == (task_id, state_ver, lang) or self._async_mode:
                return self._async_trace_cache[1]
        if self._async_mode:
            return [{'key': 'loading_trace', 'markdown': tr('正在后台加载耗时与调用链视图…', 'Loading trace & timings view in background…')}]
        blocks = self._compute_trace_blocks(task_id)
        self._async_trace_cache = ((task_id, state_ver, lang), blocks)
        return blocks

    def render_nav_lines(self, width: int, rows: int) -> list[FragmentLine]:
        """Render left navigation tree with all 4 section headers visible even for 20+ experts."""
        w = max(18, int(width))
        max_rows = max(4, int(rows))
        lines: list[FragmentLine] = []
        targets: list[tuple[str, object]] = []
        sections = localized_sections()
        avail_experts = max(1, max_rows - len(sections))
        total_experts = len(self._expert_rows)
        if total_experts <= avail_experts:
            exp_start, exp_end = 0, total_experts
        else:
            exp_start = max(0, min(self.expert_index - avail_experts // 2, total_experts - avail_experts))
            exp_end = exp_start + avail_experts

        for sec_key, sec_title in sections:
            active_sec = self.section == sec_key
            arrow = '▾ ' if active_sec else '▸ '
            count_suffix = f' ({total_experts})' if sec_key == 'experts' else ''
            label = clip_cells(arrow + sec_title + count_suffix, w)
            style = 'class:frame.title' if (active_sec and self.focus_pane == 'nav') else (
                'class:work.active' if active_sec else 'class:text.muted'
            )
            lines.append([(style, pad_cells(label, w))])
            targets.append(('section', sec_key))
            if sec_key == 'experts' and active_sec:
                for idx in range(exp_start, exp_end):
                    row = self._expert_rows[idx]
                    selected = idx == self.expert_index
                    marker = '❯ ' if selected else '  '
                    st = row.get('status') or ''
                    icon = '⚡' if st in ('running', 'review_running') else (
                        '✋' if st == 'external_input' else (
                            '✕' if st in ('blocked', 'failed') else (
                                '▪' if st in ('completed', 'accepted') else '⏸'
                            )
                        )
                    )
                    text = clip_cells(f'{marker}{icon} {row["name"]}', w)
                    row_style = 'class:surface.selected' if selected else (
                        'class:work.done' if st in ('completed', 'accepted') else 'class:text.primary'
                    )
                    lines.append([(row_style, pad_cells(text, w))])
                    targets.append(('expert', idx))
        while len(lines) < max_rows:
            lines.append([('', ' ' * w)])
        self._nav_targets = targets[:max_rows]
        return lines[:max_rows]

    def render_header_line(self, vm: ResearchViewModel, width: int) -> FragmentLine:
        del vm
        cols = max(40, int(width))
        task_label = f' · {self.controller.task_id}' if self.controller.task_id else ''
        left = tr(f' ◆ PLUMB 详细检视台{task_label} ', f' ◆ PLUMB INSPECTOR{task_label} ')
        right = tr(' Tab 切区域 · Esc/⌃O 返回对话 ', ' Tab switch pane · Esc/⌃O back ')
        fill = '━' * max(1, cols - cell_width(left) - cell_width(right) - 2)
        return [
            ('class:brand.rule', '┏━'),
            ('class:frame.title', left),
            ('class:brand.rule', fill),
            ('class:text.muted', right),
        ]

    def render_footer_hint(self, width: int) -> FragmentLine:
        if self.searching:
            return [('class:work.active', tr(
                f' 查找：/{self.search_query}  （Enter 确认 · Esc 关闭搜索）',
                f' Search: /{self.search_query}  (Enter confirm · Esc close)',
            ))]
        if self.status_message:
            msg = (
                tr(
                    '已进入全宽纯净复制模式（左栏与游标已隐藏，可直接鼠标框选代码；再按 z 或 Esc 恢复）',
                    'Full-width Copy-Safe mode active (drag-select cleanly; press z or Esc to restore)',
                )
                if self.status_message == '__zoom_copy_safe__'
                else self.status_message
            )
            return [('class:state.warn', ' ' + clip_cells(msg, max(20, width - 2)))]
        if self.section == 'report':
            text = tr(
                ' ↑↓/j/k 浏览  z 全宽纯净复制  r 重试发布  c 复制  x 导出  Tab 切栏  Esc 返回',
                ' ↑↓/j/k scroll  z Copy-Safe zoom  r retry publish  c copy  x export  Tab pane  Esc back',
            )
        else:
            text = tr(
                ' ↑↓/j/k 浏览  1-4 槽位直达  z 全宽纯净复制  ↵ 展开/打开  a 产物  / 搜索  c 复制  x 导出  Esc 返回',
                ' ↑↓/j/k scroll  1-4 slot jump  z Copy-Safe zoom  ↵ open  a artifacts  / find  c copy  x export  Esc back',
            )
        return [('class:text.muted', clip_cells(text, max(20, width)))]
