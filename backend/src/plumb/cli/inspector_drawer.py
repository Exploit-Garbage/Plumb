"""In-process Alt-Screen Inspector Drawer sharing the main Event Loop and bottom Composer.

Replaces legacy standalone full-screen Applications (ExpertReader, PinnedConversation, QueuedReader):
- 4-section left navigation tree: Experts / Artifacts & Evidence / Settlement & Report / Trace.
- O(viewport) true virtual row slicing (eliminating '\n' * start padding).
- Dynamic SGR 1006 mouse wheel & click support only while Drawer is open.
- Honest clipboard transfer (verified local clipboard via expert_transfer.copy_record; transparent
  OSC 52 remote hint without faking confirmation).
- Single-press Esc deterministic return to Inline mode (2 presses only when search bar is active).
"""

import base64
import re

from plumb.cli.delivery_display import publication_text
from plumb.cli.expert_content import timeline_blocks
from plumb.cli.expert_projection import expert_rows
from plumb.cli.expert_transfer import copy_record, export_record, record_text
from plumb.cli.markdown_ft import FragmentLine, cell_width, clip_cells, pad_cells, render_markdown_lines
from plumb.cli.terminal_render import report_text
from plumb.cli.trace_display import trace_text
from plumb.cli.view_model import EXPERT_STATUS_LABELS, ResearchViewModel

SECTIONS = (
    ('experts', '全部专家'),
    ('artifacts', '产物与证据'),
    ('report', '结算与完整报告'),
    ('trace', '耗时与调用链'),
)
MAX_ARTIFACT_PREVIEW_CHARS = 200_000


class VirtualViewport:
    """O(viewport) true line-slicing viewport without empty-newline inflation."""

    def __init__(self):
        self.lines: list[FragmentLine] = []
        self.block_spans: list[tuple[str, int, int]] = []
        self.blocks_by_key: dict[str, dict] = {}
        self.scroll_top: int = 0
        self.cursor: int = 0
        self.following: bool = True

    def set_blocks(self, blocks: list[dict], width: int) -> None:
        lines: list[FragmentLine] = []
        spans: list[tuple[str, int, int]] = []
        by_key: dict[str, dict] = {}
        inner = max(16, width - 3)
        for block in blocks:
            key = block['key']
            by_key[key] = block
            start = len(lines)
            rendered = render_markdown_lines(block.get('markdown', ''), width=inner)
            lines.extend(rendered)
            lines.append([])
            spans.append((key, start, len(lines)))
        self.lines = lines or [[('class:text.muted', '暂无记录，有新进展时会自动更新。')]]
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
        needle = (query or '').strip().casefold()
        if not needle:
            return False
        matches = [
            start for key, start, _end in self.block_spans
            if needle in (self.blocks_by_key[key].get('search_text')
                          or self.blocks_by_key[key].get('markdown') or '').casefold()
        ]
        if not matches:
            return False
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
        self._async_mode: bool = False
        self._async_loading_key: tuple | None = None
        self._async_report_cache: tuple[tuple, list[dict]] | None = None
        self._async_trace_cache: tuple[tuple, list[dict]] | None = None

    def open_drawer(self, *, section: str = 'experts', agent_id: str | None = None) -> None:
        self.open = True
        self.section = section if section in dict(SECTIONS) else 'experts'
        self.artifact_preview = None
        self.searching = False
        self.status_message = ''
        if agent_id:
            self.selected_agent_id = agent_id
            self.focus_pane = 'detail'
        else:
            self.focus_pane = 'nav' if self.section == 'experts' else 'detail'

    def close_drawer(self) -> None:
        self.open = False
        self.searching = False
        self.artifact_preview = None
        self.status_message = ''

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
        """Deterministic single-Esc rule: search -> close search; anything else -> close drawer."""
        if self.searching:
            self.searching = False
            return 'search_closed'
        if self.artifact_preview is not None:
            self.artifact_preview = None
            return 'preview_closed'
        self.close_drawer()
        return 'drawer_closed'

    def cycle_focus(self, *, reverse: bool = False) -> str:
        order = ('nav', 'detail', 'composer')
        idx = order.index(self.focus_pane) if self.focus_pane in order else 0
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
            # Allow one-key publication retry from the report view (replaces removed /retry-publication)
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
                self.status_message = f'已展开 {len(items)} 项产物与证据，按 ↑↓ 选择后回车阅读全文。'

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
            title = row.get('name') or row.get('reference') or '产物内容'
            if isinstance(res, dict) and res.get('binary'):
                size_b = res.get('bytes', 0)
                mtype = row.get('media_type') or res.get('media_type') or 'application/octet-stream'
                sha = res.get('sha256') or ''
                err = res.get('error') or '该文件为二进制内容，终端内不做原始字节直接渲染。'
                summary_lines = [
                    f'### {title}',
                    '',
                    f'- 类型：`{mtype}`（二进制文件，{size_b} 字节）',
                ]
                if sha:
                    summary_lines.append(f'- SHA-256：`{sha}`')
                summary_lines.extend(['', err, '', '提示：可按 `x` 将说明导出到工作区查看。'])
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
                    md_body = f'### {title}\n\n（空文件，0 字节）'
                else:
                    truncated_note = ''
                    preview_text = content
                    if len(content) > MAX_ARTIFACT_PREVIEW_CHARS:
                        preview_text = content[:MAX_ARTIFACT_PREVIEW_CHARS]
                        truncated_note = (
                            f'\n\n---\n*（预览已截断至前 {MAX_ARTIFACT_PREVIEW_CHARS:,} 字符以保持终端响应流畅；'
                            f'全文共 {len(content):,} 字符，按 `x` 可导出完整原文件。）*'
                        )
                    if mtype == 'text/markdown' or str(title).lower().endswith('.md'):
                        md_body = f'### {title}\n\n{preview_text}{truncated_note}'
                    else:
                        runs = [len(m.group(0)) for m in re.finditer(r'`+', preview_text)]
                        fence = '`' * max(3, (max(runs) + 1) if runs else 3)
                        lang = 'json' if (mtype.endswith('json') or str(title).lower().endswith('.json')) else 'text'
                        md_body = f'### {title}\n\n{fence}{lang}\n{preview_text}\n{fence}{truncated_note}'
                self.artifact_preview = (title, md_body, content)
            self._refresh_cache_key = None
            self.viewport.following = False
            self.viewport.cursor = 0
            self.viewport.scroll_top = 0
        except Exception as error:
            self.status_message = f'读取失败：{error}'

    def trigger_retry_publication(self) -> None:
        try:
            self.controller.retry_publication()
            self.status_message = '已启动严格成果发布检查，结果将在完成后显示。'
        except Exception as error:
            self.status_message = f'无法重试发布：{error}'

    def copy_selected(self, *, write_osc52=None) -> str:
        """Honest clipboard copy: local verified clipboard, or transparent OSC 52 SSH notice."""
        block = self.viewport.current_block
        if self.artifact_preview is not None:
            payload = self.artifact_preview[2]
        elif block and 'raw_record' in block:
            payload = record_text(block['raw_record'], self.controller.task_id)
        elif block:
            payload = block.get('markdown', '')
        else:
            self.status_message = '当前选中行没有可复制的内容。'
            return self.status_message
        try:
            copy_record(payload)
            self.status_message = '已确认写入本机剪贴板。'
        except ValueError as error:
            # Never fabricate clipboard confirmation over SSH; emit OSC 52 honestly when callback given
            if write_osc52 is not None and '远程终端' in str(error):
                encoded = base64.b64encode(payload.encode('utf-8')).decode('ascii')
                write_osc52(f'\x1b]52;c;{encoded}\x07')
                self.status_message = '已发送终端剪贴板序列（远程终端无法确认写入，建议按 x 导出文件）。'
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
            self.status_message = '当前没有可导出的记录。'
            return self.status_message
        try:
            workspace = self.controller.terminal.args.workspace
            path = export_record(payload, workspace, suggested_name=suggested_name)
            self.status_message = f'已安全导出到：{path}'
        except Exception as error:
            self.status_message = f'导出失败：{error}'
        return self.status_message

    def needs_background_load(self) -> tuple | None:
        if not self.open or self.artifact_preview is not None:
            return None
        task_id = getattr(self.controller, 'task_id', None)
        if not task_id:
            return None
        poll_ver = getattr(self.controller, 'poll_version', 0)
        has_unhydrated = getattr(self.controller, 'has_unhydrated_streams', None)
        if self.section == 'experts' and callable(has_unhydrated):
            aid = self.selected_agent_id
            if aid and has_unhydrated(aid):
                return ('hydrate_expert', task_id, aid)
        elif self.section == 'artifacts' and callable(has_unhydrated):
            if has_unhydrated(None):
                return ('hydrate_all', task_id)
        elif self.section == 'report':
            sig = (task_id, poll_ver)
            if self._async_report_cache is None or self._async_report_cache[0] != sig:
                return ('report', task_id, poll_ver)
        elif self.section == 'trace':
            sig = (task_id, poll_ver)
            if self._async_trace_cache is None or self._async_trace_cache[0] != sig:
                return ('trace', task_id, poll_ver)
        return None

    def preload_in_background(self, req: tuple) -> None:
        kind = req[0]
        hydrate = getattr(self.controller, 'hydrate_agent_streams', None)
        if kind == 'hydrate_expert' and callable(hydrate):
            try:
                hydrate(req[2], expected_task_id=req[1])
            except TypeError:
                hydrate(req[2])
        elif kind == 'hydrate_all' and callable(hydrate):
            try:
                hydrate(None, expected_task_id=req[1])
            except TypeError:
                hydrate(None)
        elif kind == 'report':
            _, task_id, poll_ver = req
            blocks = self._compute_report_blocks(task_id)
            if getattr(self.controller, 'task_id', None) == task_id:
                self._async_report_cache = ((task_id, poll_ver), blocks)
        elif kind == 'trace':
            _, task_id, poll_ver = req
            blocks = self._compute_trace_blocks(task_id)
            if getattr(self.controller, 'task_id', None) == task_id:
                self._async_trace_cache = ((task_id, poll_ver), blocks)
        self._refresh_cache_key = None

    def _compute_report_blocks(self, task_id: str) -> list[dict]:
        try:
            service = self.controller.terminal._service()
            try:
                rep = service.report(task_id, materialize_packages=False)
            except TypeError:
                rep = service.report(task_id)
            body = report_text(rep)
            pub = publication_text(rep.get('publication'))
            if pub:
                body += '\n\n' + pub
            body += '\n\n---\n提示：按 `r` 键可重新检查严格成果发布（不影响研究状态）。'
            return [{'key': 'report', 'markdown': body}]
        except Exception as error:
            return [{'key': 'rep_err', 'markdown': f'报告读取失败：{error}'}]

    def _compute_trace_blocks(self, task_id: str) -> list[dict]:
        try:
            body = trace_text(self.controller.terminal._service().trace(task_id))
            return [{'key': 'trace', 'markdown': body}]
        except Exception as error:
            return [{'key': 'trace_err', 'markdown': f'调用链读取失败：{error}'}]

    def refresh(self, *, detail_width: int, force: bool = False) -> None:
        task_id = getattr(self.controller, 'task_id', None)
        poll_ver = getattr(self.controller, 'poll_version', 0)
        transcript = getattr(self.controller, 'transcript', None)
        raw_rev = getattr(transcript, 'revision', 0) if transcript is not None else 0
        # Report & Trace depend on task/poll state, never on high-frequency streaming token deltas!
        rev = raw_rev if self.section in ('experts', 'artifacts') else 0
        expanded_sig = tuple(sorted(self.expanded_keys.get(self.selected_agent_id or '', ())))
        preview_sig = (self.artifact_preview[0], len(self.artifact_preview[1])) if self.artifact_preview else None
        loading_sig = self._async_loading_key
        cache_key = (
            task_id,
            self.section,
            self.selected_agent_id,
            self.expert_index,
            poll_ver,
            rev,
            detail_width,
            expanded_sig,
            preview_sig,
            loading_sig,
        )
        if not force and cache_key == self._refresh_cache_key:
            return

        agents = list(getattr(self.controller, 'agents', ()) or ())
        entries = transcript.visible(details=True) if transcript is not None else ()
        state = self.controller.state if isinstance(self.controller.state, dict) else {}
        self._expert_rows = expert_rows(agents, entries, state)
        if self._expert_rows:
            if self.selected_agent_id:
                idx = next((i for i, r in enumerate(self._expert_rows) if r['agent_id'] == self.selected_agent_id), None)
                self.expert_index = idx if idx is not None else min(self.expert_index, len(self._expert_rows) - 1)
            self.selected_agent_id = self._expert_rows[self.expert_index]['agent_id']
        else:
            self.selected_agent_id = None
            self.expert_index = 0

        blocks = self._build_detail_blocks(agents, entries, state)
        self.viewport.set_blocks(blocks, width=max(24, detail_width))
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
        self._refresh_cache_key = (
            task_id,
            self.section,
            self.selected_agent_id,
            self.expert_index,
            poll_ver,
            rev,
            detail_width,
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
                return [{'key': 'empty', 'markdown': '还没有派出专家；启动研究后可在此查看每位专家的详细步骤与证据。'}]
            has_unhydrated = getattr(self.controller, 'has_unhydrated_streams', None)
            if callable(has_unhydrated) and has_unhydrated(agent['agent_id']):
                if self._async_mode:
                    return [{'key': 'loading_exp', 'markdown': '正在后台加载该专家的历史执行流与证据…'}]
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
            stage_zh = {'accepted': '已接纳产物', 'submitted': '已提交产物', 'staged': '暂存产物'}
            # Pin high-value stage deliverables (formal reports, PoCs, verified chains, limited snapshots) at top.
            for row in state.get('stage_deliveries') or ():
                if not isinstance(row, dict):
                    continue
                row_title = row.get('title') or row.get('expert_id') or '阶段材料'
                del_id = row.get('delivery_id') or ''
                scope = row.get('publication_scope') or ''
                scope_tag = (
                    '已跑通攻击链（待 PoC 固化与双审）'
                    if scope == 'accepted_stage_chain_unverified_poc'
                    else ('受限快照（非最终结论）' if scope == 'limited_report' else '阶段已接纳材料')
                )
                for art in row.get('artifacts') or ():
                    if not isinstance(art, dict):
                        continue
                    ref = art.get('artifact_ref') or art.get('path') or ''
                    rel = art.get('relative_path') or ref
                    full_path = art.get('path') or ''
                    path_line = f'\n  本机路径：`{full_path}`' if full_path else ''
                    blocks.append({
                        'key': f'stage:{del_id}:{ref}',
                        'markdown': f'★ **{row_title}**（{scope_tag}）· `{rel}`{path_line}',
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
                                'markdown': f'**{alabel}** · 已接纳产物 · `{name}`',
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
                                    'markdown': f'**{alabel}** · {stage_zh.get(st, "产物")} · `{name}`',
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
                        src = ev.get('source') or '证据记录'
                        blocks.append({
                            'key': f'ev:{aid}:{ref}',
                            'markdown': f'**{alabel}** · 原始证据（{src}） · `{ref}`',
                            'artifacts': [{
                                'reference': ref,
                                'name': f'{ref} ({src})',
                                'status': 'evidence',
                                'source': src,
                                'agent_id': aid,
                            }],
                            'expandable': False,
                        })
            return blocks or [{'key': 'no_art', 'markdown': '暂未生成可读取的产物文件或原始证据。'}]
        if self.section == 'report':
            task_id = self.controller.task_id
            if not task_id:
                return [{'key': 'no_rep', 'markdown': '当前会话尚未关联研究任务。'}]
            poll_ver = getattr(self.controller, 'poll_version', 0)
            if self._async_report_cache is not None and self._async_report_cache[0][0] == task_id:
                if self._async_report_cache[0] == (task_id, poll_ver) or self._async_mode:
                    return self._async_report_cache[1]
            if self._async_mode:
                return [{'key': 'loading_rep', 'markdown': '正在后台生成结算与报告视图…'}]
            blocks = self._compute_report_blocks(task_id)
            self._async_report_cache = ((task_id, poll_ver), blocks)
            return blocks
        # Trace section
        task_id = self.controller.task_id
        if not task_id:
            return [{'key': 'no_trace', 'markdown': '当前会话尚无任务调用链路记录。'}]
        poll_ver = getattr(self.controller, 'poll_version', 0)
        if self._async_trace_cache is not None and self._async_trace_cache[0][0] == task_id:
            if self._async_trace_cache[0] == (task_id, poll_ver) or self._async_mode:
                return self._async_trace_cache[1]
        if self._async_mode:
            return [{'key': 'loading_trace', 'markdown': '正在后台加载耗时与调用链视图…'}]
        blocks = self._compute_trace_blocks(task_id)
        self._async_trace_cache = ((task_id, poll_ver), blocks)
        return blocks

    def render_nav_lines(self, width: int, rows: int) -> list[FragmentLine]:
        """Render left navigation tree with all 4 section headers visible even for 20+ experts."""
        w = max(18, int(width))
        max_rows = max(4, int(rows))
        lines: list[FragmentLine] = []
        targets: list[tuple[str, object]] = []
        avail_experts = max(1, max_rows - len(SECTIONS))
        total_experts = len(self._expert_rows)
        if total_experts <= avail_experts:
            exp_start, exp_end = 0, total_experts
        else:
            exp_start = max(0, min(self.expert_index - avail_experts // 2, total_experts - avail_experts))
            exp_end = exp_start + avail_experts

        for sec_key, sec_title in SECTIONS:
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
        cols = max(40, int(width))
        task_label = f' · {self.controller.task_id}' if self.controller.task_id else ''
        left = f' ◆ PLUMB 详细检视台{task_label} '
        right = ' Tab 切区域 · Esc/⌃O 返回对话 '
        fill = '━' * max(1, cols - cell_width(left) - cell_width(right) - 2)
        return [
            ('class:brand.rule', '┏━'),
            ('class:frame.title', left),
            ('class:brand.rule', fill),
            ('class:text.muted', right),
        ]

    def render_footer_hint(self, width: int) -> FragmentLine:
        if self.searching:
            return [('class:work.active', f' 查找：/{self.search_query}  （Enter 确认 · Esc 关闭搜索）')]
        if self.status_message:
            return [('class:state.warn', ' ' + clip_cells(self.status_message, max(20, width - 2)))]
        if self.section == 'report':
            text = ' ↑↓/滚轮 浏览  r 重试严格成果发布  c 复制  x 导出  Tab 切栏  Esc 返回对话'
        else:
            text = ' ↑↓/滚轮 浏览  ↵ 展开/打开  a/e 产物与证据  / 搜索  n 下一处  c 复制  x 导出  Tab 切栏  Esc 返回对话'
        return [('class:text.muted', clip_cells(text, max(20, width)))]
