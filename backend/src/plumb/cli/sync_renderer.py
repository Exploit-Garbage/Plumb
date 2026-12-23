"""DEC Mode 2026 synchronized output framing and block-level progressive scrollback committer.

Eliminates per-write CPR roundtrips, bottom HUD flicker, and mid-stream paragraph breaks
while strictly maintaining Copy-Safe scrollback (zero left/right vertical borders on body text).
"""

from datetime import datetime

from plumb.cli.markdown_ft import (
    Fragment,
    FragmentLine,
    cell_width,
    clip_cells,
    flatten_fragment_lines,
    render_markdown_lines,
    split_committed_blocks_with_offset,
)
from plumb.cli.scrollback import display_text
from plumb.cli.terminal_render import public_message
from plumb.contracts.ui_stream import NATIVE_TEXT_FORMATS, STREAM_CHANNEL_THINKING

BEGIN_SYNC = '\x1b[?2026h'
END_SYNC = '\x1b[?2026l'


def wrap_sync_frame(payload: str) -> str:
    """Wrap raw terminal escape/text payload in DEC Mode 2026 synchronized update delimiters."""
    if not payload:
        return ''
    return f'{BEGIN_SYNC}{payload}{END_SYNC}'


# 100% pure Box-Drawing & Block-Element (U+2500..U+259F) hero logo:
# Zero East-Asian ambiguous-width drift across macOS / Linux / Windows / CJK terminals.
# Left emblem reproduces Plumb's official SVG plumb-bob (suspended plumb line + split shoulders + core + tip).
_PLUMB_EMBLEM_ROWS = (
    '      │      ',
    '      │      ',
    '   ▄▄███▄▄   ',
    '   ▀▀█╬█▀▀   ',
    '     ▀█▀     ',
    '      ▀      ',
)

_PLUMB_WORDMARK_ROWS = (
    '██████╗  ██╗      ██╗   ██╗ ███╗   ███╗ ██████╗ ',
    '██╔══██╗ ██║      ██║   ██║ ████╗ ████║ ██╔══██╗',
    '██████╔╝ ██║      ██║   ██║ ██╔████╔██║ ██████╔╝',
    '██╔═══╝  ██║      ██║   ██║ ██║╚██╔╝██║ ██╔══██╗',
    '██║      ███████╗ ╚██████╔╝ ██║ ╚═╝ ██║ ██████╔╝',
    '╚═╝      ╚══════╝  ╚═════╝  ╚═╝     ╚═╝ ╚═════╝ ',
)

_LOGO_ROW_FACE_STYLES = (
    'class:brand.logo.top',
    'class:brand.logo.top',
    'class:brand.logo.mid',
    'class:brand.logo.mid',
    'class:brand.logo.bot',
    'class:brand.logo.bot',
)
_LOGO_SHADOW_CHARS = frozenset('╔╗╚╝═║│')
_LOGO_FACE_CHARS = frozenset('█▄▀')


def _stylize_logo_row(raw: str, face_style: str) -> FragmentLine:
    """Group consecutive face / 3D-bevel-shadow / focal-core glyphs into styled fragments."""
    frags: FragmentLine = []
    for ch in raw:
        if ch in _LOGO_FACE_CHARS:
            style = face_style
        elif ch in _LOGO_SHADOW_CHARS:
            style = 'class:brand.logo.shadow'
        elif ch == '╬':
            style = 'class:brand.logo.core'
        else:
            style = ''
        if frags and frags[-1][0] == style:
            frags[-1] = (style, frags[-1][1] + ch)
        else:
            frags.append((style, ch))
    return frags


def format_ansi_startup_logo(*, width: int = 80, env=None) -> str:
    """Render the 6-row 3D PLUMB hero logo as depth-aware ANSI/plain text for non-TUI TTY commands."""
    from plumb.cli.theme import DEPTH_16, DEPTH_256, DEPTH_NONE, detect_color_depth

    cols = max(36, int(width))
    if cols >= 65:
        rows = [f'{emblem}  {word}'.rstrip() for emblem, word in zip(_PLUMB_EMBLEM_ROWS, _PLUMB_WORDMARK_ROWS)]
    elif cols >= 52:
        rows = [f'  {word}'.rstrip() for word in _PLUMB_WORDMARK_ROWS]
    else:
        return '  ◆ PLUMB 安全研究工作台\n'

    depth = detect_color_depth(env)
    if depth == DEPTH_NONE:
        return '\n' + '\n'.join(rows) + '\n'

    if depth == DEPTH_16:
        face_codes = ('\x1b[1;37m', '\x1b[1;37m', '\x1b[1;96m', '\x1b[1;96m', '\x1b[1;36m', '\x1b[1;36m')
        shadow_code = '\x1b[90m'
        core_code = '\x1b[1;35m'
    elif depth == DEPTH_256:
        face_codes = (
            '\x1b[1;38;5;231m', '\x1b[1;38;5;231m',
            '\x1b[1;38;5;75m', '\x1b[1;38;5;75m',
            '\x1b[1;38;5;45m', '\x1b[1;38;5;45m',
        )
        shadow_code = '\x1b[38;5;31m'
        core_code = '\x1b[1;38;5;141m'
    else:
        face_codes = (
            '\x1b[1;38;2;230;247;255m', '\x1b[1;38;2;230;247;255m',
            '\x1b[1;38;2;64;196;255m', '\x1b[1;38;2;64;196;255m',
            '\x1b[1;38;2;0;229;255m', '\x1b[1;38;2;0;229;255m',
        )
        shadow_code = '\x1b[38;2;0;131;143m'
        core_code = '\x1b[1;38;2;179;136;255m'

    reset = '\x1b[0m'
    out_lines = ['']
    for idx, raw in enumerate(rows):
        styled = ''.join(
            f'{code}{chunk}' if code else chunk
            for style, chunk in _stylize_logo_row(raw, 'face')
            for code in [(
                face_codes[idx] if style == 'face'
                else shadow_code if style == 'class:brand.logo.shadow'
                else core_code if style == 'class:brand.logo.core'
                else reset
            )]
        )
        out_lines.append(styled + reset)
    out_lines.append('')
    return '\n'.join(out_lines)


def format_startup_banner(
    *,
    workspace: str,
    product: str = 'default',
    authorized_roots: tuple[str, ...] = (),
    width: int = 80,
) -> list[FragmentLine]:
    """High-contrast 3D PLUMB hero logo + plain-Chinese tactical workspace strip."""
    cols = max(36, int(width))
    lines: list[FragmentLine] = [[]]

    # Responsive big PLUMB hero logo (63 cols full emblem+wordmark, 50 cols wordmark-only, <52 graceful fallback)
    if cols >= 65:
        for idx, (emblem, word) in enumerate(zip(_PLUMB_EMBLEM_ROWS, _PLUMB_WORDMARK_ROWS)):
            lines.append(_stylize_logo_row(f'{emblem}  {word}'.rstrip(), _LOGO_ROW_FACE_STYLES[idx]))
        lines.append([])
    elif cols >= 52:
        for idx, word in enumerate(_PLUMB_WORDMARK_ROWS):
            lines.append(_stylize_logo_row(f'  {word}'.rstrip(), _LOGO_ROW_FACE_STYLES[idx]))
        lines.append([])

    title = ' ◆ PLUMB 安全研究工作台 · 自主多智能体漏洞研究 ' if cols >= 64 else ' ◆ PLUMB 安全研究工作台 '
    top_fill = max(2, cols - cell_width(title) - 2)
    auth_text = (
        f'已授权 {len(authorized_roots)} 个目录'
        if authorized_roots else '按需弹窗确认'
    )
    meta = '  ' + clip_cells(
        f'工作目录 {workspace} · 产品 {product} · 目录授权 {auth_text}',
        cols - 2,
    )
    guide = '  ' + clip_cells(
        '直接打字就能和 Plumb 聊方案；需要读代码或启动测试环境时，会先弹卡片征求你同意。',
        cols - 2,
    )
    lines.extend([
        [('class:brand.rule', '┏━'), ('class:brand.banner', title), ('class:brand.rule', '━' * top_fill)],
        [('class:text.primary', meta)],
        [('class:text.muted', guide)],
        [('class:brand.rule', '┗' + '━' * (cols - 1))],
        [],
    ])
    return lines


def format_role_header(
    *,
    role: str,
    actor: str,
    timestamp: float | None = None,
    badge_text: str = '',
    badge_style: str = 'class:text.muted',
) -> FragmentLine:
    """First-line inverted role pill — zero left border characters on following body lines."""
    if role == 'user':
        pill_style = 'class:role.user.pill'
        pill_label = f' ❯ {actor or "你"} '
    elif role == 'system':
        pill_style = 'class:role.system.pill'
        pill_label = f' ◆ {actor or "系统"} '
    else:
        pill_style = 'class:role.lead.pill'
        pill_label = f' ● {actor or "Plumb"} '
    line: FragmentLine = [(pill_style, pill_label)]
    if timestamp:
        try:
            stamp = datetime.fromtimestamp(timestamp).strftime('%H:%M')
        except (OSError, OverflowError, ValueError):
            stamp = ''
        if stamp:
            line.append(('class:text.muted', f'  {stamp}'))
    if badge_text:
        line.append(('', '  '))
        line.append((badge_style, f'[{badge_text}]'))
    return line


def format_zero_day_card(findings: list[dict], width: int = 80) -> list[FragmentLine]:
    """Open-side heavy hairline 0day highlight card — 100% Copy-Safe for paths & filenames."""
    if not findings:
        return []
    cols = max(36, int(width))
    label = f' ★ 已确认 0day 成果 · 共 {len(findings)} 项 '
    fill = max(2, cols - cell_width(label) - 3)
    lines: list[FragmentLine] = [
        [
            ('class:verdict.0day', '━━ '),
            ('class:verdict.0day.pill', label),
            ('class:verdict.0day', ' ' + '━' * fill),
        ],
    ]
    for item in findings:
        vul_name = display_text(item.get('vul_name') or '未命名漏洞')
        directory = display_text(item.get('directory_path') or '')
        lines.append([('class:text.muted', '漏洞名称  '), ('class:verdict.0day', vul_name)])
        lines.append([('class:text.muted', '保存位置  '), ('class:text.primary', directory + '/')])
        lines.append([
            ('class:text.muted', '包含文件  '),
            ('class:text.primary', f'poc.py  ·  {vul_name}.md  ·  evidence/'),
        ])
    lines.append([('class:verdict.0day', '━' * cols)])
    lines.append([])
    return lines


def format_milestone_line(
    *,
    icon: str,
    icon_style: str,
    timestamp: str,
    text: str,
    width: int = 80,
) -> FragmentLine:
    """Compact single-line L1 milestone chip (stage transitions, handoffs, failure+recovery pairs)."""
    prefix = f'  {icon} {timestamp}  ' if timestamp else f'  {icon}  '
    body = clip_cells(text, max(12, width - cell_width(prefix)))
    return [
        ('', '  '),
        (icon_style, icon),
        ('class:text.muted', f' {timestamp}  ' if timestamp else '  '),
        ('class:text.primary', body),
    ]


class ProgressiveScrollbackCommitter:
    """Commits closed Markdown blocks monotonically to scrollback while keeping live tail elastic.

    Under native_text_v3:
    - 'thinking' channel items stay strictly in the live viewport and never pollute scrollback.
    - 'final' channel items commit closed paragraphs/code blocks immediately, then seal cleanly
      when the durable reply arrives with zero duplicate headings or '回复更新：' fractures.
    """

    def __init__(self):
        self.header_printed: set[str] = set()
        self.committed_blocks: dict[str, int] = {}
        self.committed_raw_prefix: dict[str, str] = {}
        self.committed_text: dict[str, str] = {}
        self.finalized: set[str] = set()
        self.finalized_versions: dict[str, tuple[str, int]] = {}
        self.user_causal_state: dict[str, str] = {}
        self.milestone_keys: set[str] = set()
        self.zero_day_dirs: set[str] = set()
        self.native_sources: dict[str, str] = {}  # stream_key -> reply_id

    def reset(self):
        self.header_printed.clear()
        self.committed_blocks.clear()
        self.committed_raw_prefix.clear()
        self.committed_text.clear()
        self.finalized.clear()
        self.finalized_versions.clear()
        self.user_causal_state.clear()
        self.milestone_keys.clear()
        self.zero_day_dirs.clear()
        self.native_sources.clear()

    def collect(
        self,
        entries,
        *,
        milestones=(),
        zero_days=(),
        causal_badges: dict[str, tuple[str, str]] | None = None,
        width: int = 80,
        max_live_lines: int = 12,
    ) -> tuple[list[FragmentLine], list[FragmentLine]]:
        """Return ``(commit_lines, live_tail_lines)`` for the current render tick."""
        commit_lines: list[FragmentLine] = []
        live_lines: list[FragmentLine] = []
        badges = causal_badges or {}
        unflushed_siblings: dict[str, list[tuple[str, object, str, str]]] = {}

        for entry in entries:
            if entry.kind in ('tool', 'host_progress', 'leader_input', 'dialogue_receipt'):
                continue
            if entry.kind == 'status' and entry.text.startswith('本轮模型回复已结束'):
                continue
            if self._is_thinking_ephemeral(entry):
                if entry.streaming and entry.text:
                    snippet = clip_cells(entry.text.splitlines()[-1], max(16, width - 16))
                    live_lines.append([
                        ('class:text.muted', '  💭 Plumb 正在思考：'),
                        ('class:text.subtle', snippet),
                    ])
                continue

            logical_key = self._logical_key(entry)
            if entry.reply_id and entry.response_format in NATIVE_TEXT_FORMATS:
                self.native_sources[entry.key] = entry.reply_id

            if entry.role == 'user':
                self._handle_user_entry(entry, badges, width, commit_lines)
                continue

            if entry.streaming:
                self._flush_prior_siblings(logical_key, unflushed_siblings, width, commit_lines)
                self._handle_streaming_assistant(entry, logical_key, width, commit_lines, live_lines)
            else:
                self._handle_settled_assistant(
                    entry, logical_key, unflushed_siblings, width, commit_lines, live_lines,
                )

        # Render any completed stream items still awaiting their durable dialogue_reply in live_lines
        for logical_key, pending_list in unflushed_siblings.items():
            if logical_key in self.finalized:
                continue
            for _item_key, item_entry, _full_body, tail in pending_list:
                if tail.strip():
                    if logical_key not in self.header_printed:
                        actor = 'Plumb' if item_entry.label in ('', 'conductor', 'Plumb') else item_entry.label
                        live_lines.append(format_role_header(
                            role=item_entry.role, actor=actor, timestamp=item_entry.created_at,
                            badge_text='整理中', badge_style='class:text.muted',
                        ))
                    live_lines.extend(render_markdown_lines(tail, width=width))

        # Commit newly arrived L1 milestone chips (stage transitions, handoffs, failure+recovery pairs)
        for chip in milestones:
            if chip.key in self.milestone_keys:
                continue
            self.milestone_keys.add(chip.key)
            commit_lines.append(format_milestone_line(
                icon=chip.icon,
                icon_style=chip.style,
                timestamp=chip.timestamp,
                text=chip.text,
                width=width,
            ))

        # Commit newly exported 0day highlight cards (never merge distinct directory paths)
        fresh_zero_days = [
            item for item in zero_days
            if item.get('directory_path') and item['directory_path'] not in self.zero_day_dirs
        ]
        if fresh_zero_days:
            for item in fresh_zero_days:
                self.zero_day_dirs.add(item['directory_path'])
            commit_lines.extend(format_zero_day_card(fresh_zero_days, width=width))

        if max_live_lines > 0 and len(live_lines) > max_live_lines:
            live_lines = live_lines[-max_live_lines:]
        return commit_lines, live_lines

    def _is_thinking_ephemeral(self, entry) -> bool:
        if entry.stream_channel == STREAM_CHANNEL_THINKING:
            return True
        if entry.response_format in NATIVE_TEXT_FORMATS and entry.message_phase in ('commentary', 'partial_answer'):
            return True
        return False

    def _logical_key(self, entry) -> str:
        if entry.response_format in NATIVE_TEXT_FORMATS and entry.reply_id:
            return entry.reply_id
        return entry.key

    def _handle_user_entry(self, entry, badges, width, commit_lines):
        badge_text, badge_style = badges.get(entry.key, ('', 'class:text.muted'))
        if entry.key not in self.finalized:
            self.finalized.add(entry.key)
            self.user_causal_state[entry.key] = badge_text
            commit_lines.append(format_role_header(
                role='user',
                actor='你',
                timestamp=entry.created_at,
                badge_text=badge_text,
                badge_style=badge_style,
            ))
            commit_lines.extend(render_markdown_lines(entry.text, width=width))
            commit_lines.append([])
        elif badge_text and badge_text != self.user_causal_state.get(entry.key, ''):
            # Only emit compact single-line causal update when status advances to a decisive milestone
            self.user_causal_state[entry.key] = badge_text
            if badge_text.startswith(('✓', '✕', '已')):
                commit_lines.append([
                    ('class:text.muted', '  ↳ 上条消息状态：'),
                    (badge_style, f'[{badge_text}]'),
                ])

    def _public_body(self, entry) -> str:
        from plumb.contracts.json_preview import string_prefixes
        from plumb.contracts.ui_stream import RESPONSE_FORMAT_LEGACY_JSON

        raw = entry.text or ''
        if entry.role == 'assistant' and entry.kind == 'message' and entry.content_format != 'plain_text':
            if entry.response_format == RESPONSE_FORMAT_LEGACY_JSON:
                extracted = next((val for path, val in string_prefixes(raw) if path == ('reply',)), None)
                if isinstance(extracted, str):
                    return display_text(extracted)
            raw = public_message(raw, streaming=entry.streaming or bool(entry.stream_outcome))
        return display_text(raw)

    def _append_logical_prefix(self, logical_key: str, segment: str) -> None:
        if not segment:
            return
        prev_logical = self.committed_raw_prefix.get(logical_key, '')
        if segment.startswith(prev_logical):
            self.committed_raw_prefix[logical_key] = segment
        elif prev_logical:
            self.committed_raw_prefix[logical_key] = prev_logical.rstrip('\n') + '\n\n' + segment
        else:
            self.committed_raw_prefix[logical_key] = segment

    def _flush_prior_siblings(self, logical_key: str, unflushed_siblings: dict, width: int, commit_lines) -> None:
        pending = unflushed_siblings.pop(logical_key, None)
        if not pending or logical_key in self.finalized:
            return
        for item_key, item_entry, full_body, tail in pending:
            if not tail.strip():
                self.committed_raw_prefix[item_key] = full_body
                continue
            if logical_key not in self.header_printed:
                self.header_printed.add(logical_key)
                actor = 'Plumb' if item_entry.label in ('', 'conductor', 'Plumb') else item_entry.label
                commit_lines.append(format_role_header(
                    role=item_entry.role, actor=actor, timestamp=item_entry.created_at,
                ))
            commit_lines.extend(render_markdown_lines(tail, width=width))
            commit_lines.append([])
            prev_item_prefix = self.committed_raw_prefix.get(item_key, '')
            self.committed_raw_prefix[item_key] = full_body
            if not prev_item_prefix:
                self._append_logical_prefix(logical_key, full_body)
            else:
                self._append_logical_prefix(logical_key, tail)

    def _handle_streaming_assistant(self, entry, logical_key, width, commit_lines, live_lines):
        if entry.reply_id and logical_key in self.finalized:
            return
        body = self._public_body(entry)
        if not body.strip():
            live_lines.append([('class:work.active', '  ⠋ Plumb 正在组织回复…')])
            return
        item_key = entry.key
        blocks, trailing, committed_end = split_committed_blocks_with_offset(body)
        already = self.committed_blocks.get(item_key, 0)
        if len(blocks) > already:
            if logical_key not in self.header_printed:
                self.header_printed.add(logical_key)
                actor = 'Plumb' if entry.label in ('', 'conductor', 'Plumb') else entry.label
                commit_lines.append(format_role_header(
                    role=entry.role, actor=actor, timestamp=entry.created_at,
                ))
            prev_item_prefix = self.committed_raw_prefix.get(item_key, '')
            for block in blocks[already:]:
                commit_lines.extend(render_markdown_lines(block, width=width))
                commit_lines.append([])
            self.committed_blocks[item_key] = len(blocks)
            new_item_prefix = body[:committed_end]
            self.committed_raw_prefix[item_key] = new_item_prefix
            prev_logical = self.committed_raw_prefix.get(logical_key, '')
            if not prev_logical or prev_logical == prev_item_prefix:
                self.committed_raw_prefix[logical_key] = new_item_prefix
            elif prev_item_prefix and prev_logical.endswith(prev_item_prefix):
                base = prev_logical[:len(prev_logical) - len(prev_item_prefix)]
                self.committed_raw_prefix[logical_key] = base + new_item_prefix
            else:
                self._append_logical_prefix(logical_key, new_item_prefix[len(prev_item_prefix):].lstrip('\n'))
        if trailing.strip():
            if logical_key not in self.header_printed:
                actor = 'Plumb' if entry.label in ('', 'conductor', 'Plumb') else entry.label
                live_lines.append(format_role_header(
                    role=entry.role, actor=actor, timestamp=entry.created_at,
                    badge_text='正在回复', badge_style='class:work.active',
                ))
            live_lines.extend(render_markdown_lines(trailing, width=width))

    def _handle_settled_assistant(self, entry, logical_key, unflushed_siblings, width, commit_lines, live_lines):
        # Completed stream item awaiting durable dialogue_reply: keep uncommitted tail ordered & visible!
        if entry.reply_id and entry.response_format in NATIVE_TEXT_FORMATS and entry.stream_outcome not in ('failed', 'interrupted'):
            if logical_key in self.finalized:
                return
            if entry.kind == 'message':
                if unflushed_siblings.get(logical_key):
                    self._flush_prior_siblings(logical_key, unflushed_siblings, width, commit_lines)
                body = self._public_body(entry)
                prefix = self.committed_raw_prefix.get(entry.key, '')
                tail = body[len(prefix):] if (prefix and body.startswith(prefix)) else ('' if prefix == body else body)
                if tail.strip():
                    unflushed_siblings.setdefault(logical_key, []).append((entry.key, entry, body, tail))
                return
        unflushed_siblings.pop(logical_key, None)
        ver_sig = (entry.key, getattr(entry, 'version', 0))
        if ver_sig[1] > 0 and logical_key in self.finalized and self.finalized_versions.get(logical_key) == ver_sig:
            return
        body = self._public_body(entry)
        if logical_key in self.finalized and self.committed_text.get(logical_key) == body:
            self.finalized_versions[logical_key] = ver_sig
            return
        if not body.strip():
            self.finalized.add(logical_key)
            self.finalized_versions[logical_key] = ver_sig
            return
        prev_raw = self.committed_raw_prefix.get(logical_key, '')
        if logical_key not in self.header_printed:
            self.header_printed.add(logical_key)
            actor = '系统' if entry.role == 'system' else (
                'Plumb' if entry.label in ('', 'conductor', 'Plumb') else entry.label
            )
            commit_lines.append(format_role_header(
                role=entry.role, actor=actor, timestamp=entry.created_at,
            ))
        if prev_raw and body.startswith(prev_raw):
            remainder = body[len(prev_raw):].lstrip('\n')
            if remainder:
                commit_lines.extend(render_markdown_lines(remainder, width=width))
                commit_lines.append([])
        elif prev_raw and body.startswith(prev_raw.rstrip('\n')):
            remainder = body[len(prev_raw.rstrip('\n')):].lstrip('\n')
            if remainder:
                commit_lines.extend(render_markdown_lines(remainder, width=width))
                commit_lines.append([])
        elif not prev_raw:
            commit_lines.extend(render_markdown_lines(body, width=width))
            commit_lines.append([])
        else:
            commit_lines.append([('class:state.warn', '  ↻ 补充更新：')])
            commit_lines.extend(render_markdown_lines(body, width=width))
            commit_lines.append([])
        self.committed_text[logical_key] = body
        self.committed_raw_prefix[logical_key] = body
        self.finalized.add(logical_key)
        self.finalized_versions[logical_key] = ver_sig
