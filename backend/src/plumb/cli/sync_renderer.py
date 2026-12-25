"""DEC Mode 2026 synchronized output framing and block-level progressive scrollback committer.

Eliminates per-write CPR roundtrips, bottom HUD flicker, and mid-stream paragraph breaks
while strictly maintaining Copy-Safe scrollback (zero left/right vertical borders on body text).
"""

from datetime import datetime
import time

from plumb.cli.i18n import BRAND_SLOGAN, tr
from plumb.cli.markdown_ft import (
    Fragment,
    FragmentLine,
    cell_width,
    clip_cells,
    flatten_fragment_lines,
    needs_async_markdown_prewarm,
    render_markdown_lines,
    split_committed_blocks_with_offset,
    wrap_fragments,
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


def _format_slogan_fragments(cols: int) -> FragmentLine:
    """Option A: Plumb-Line Gravity Datum Lockup aligning col 6 tip '▀' to col 15 'P' and col 62 'B'."""
    if cols >= 65:
        # col 6: '╰', col 7..14: '─────── ' (8 chars -> col 15 'G'), col 15..42: 28-char slogan,
        # col 43..62: ' ───────────────────' (20 chars -> ends at col 62, exact right edge of 'B'!)
        return [
            ('', '      '),
            ('class:brand.logo.core', '╰'),
            ('class:brand.logo.shadow', '─────── '),
            ('class:brand.slogan', BRAND_SLOGAN),
            ('class:brand.logo.shadow', ' ───────────────────'),
        ]
    if cols >= 52:
        # Wordmark starts at col 2, ends at col 49 (len 50) -> 5 + 28 + 17 = 50 cols <= 52
        return [
            ('class:brand.logo.shadow', '  ── '),
            ('class:brand.slogan', BRAND_SLOGAN),
            ('class:brand.logo.shadow', ' ────────────────'),
        ]
    return [('class:brand.slogan', clip_cells(f'  {BRAND_SLOGAN}', cols))]


def _build_hero_logo_lines(cols: int) -> list[FragmentLine]:
    """Single source of truth for the 3D PLUMB hero logo + Plumb-Line Gravity Datum lockup."""
    if cols >= 65:
        lines = [
            _stylize_logo_row(f'{emblem}  {word}'.rstrip(), _LOGO_ROW_FACE_STYLES[idx])
            for idx, (emblem, word) in enumerate(zip(_PLUMB_EMBLEM_ROWS, _PLUMB_WORDMARK_ROWS))
        ]
        lines.append(_format_slogan_fragments(cols))
        return lines
    if cols >= 52:
        lines = [
            _stylize_logo_row(f'  {word}'.rstrip(), _LOGO_ROW_FACE_STYLES[idx])
            for idx, word in enumerate(_PLUMB_WORDMARK_ROWS)
        ]
        lines.append(_format_slogan_fragments(cols))
        return lines
    return []


def _sqlite_wal_advisory_candidates(ver_str: str, *, use_en: bool) -> tuple[tuple[str, ...], str]:
    if use_en:
        return (
            f'⚠ WAL-reset advisory: SQLite {ver_str} (< 3.51.3 recommended; official Docker ships 3.55+)',
            f'⚠ WAL-reset: SQLite {ver_str} (< 3.51.3; upgrade or use Docker 3.55+)',
            f'⚠ WAL-reset: SQLite {ver_str} (upgrade >= 3.51.3)',
            f'⚠ WAL-reset: SQLite {ver_str} (<3.51.3)',
            f'⚠ WAL-reset SQLite {ver_str} <3.51.3',
            f'⚠ WAL-reset {ver_str} <3.51.3',
            f'⚠ WAL-reset {ver_str}<3.51.3',
            '⚠ WAL-reset (<3.51.3)',
        ), '⚠ WAL-reset (<3.51.3)'
    return (
        f'⚠ WAL-reset 风险：当前 SQLite {ver_str}（建议 >= 3.51.3；官方 Docker 镜像内置 3.55+）',
        f'⚠ WAL-reset 风险：SQLite {ver_str}（建议 >= 3.51.3 或用官方 Docker 3.55+）',
        f'⚠ WAL-reset 风险：SQLite {ver_str}（需 >= 3.51.3）',
        f'⚠ WAL-reset 风险: SQLite {ver_str} (<3.51.3)',
        f'⚠ WAL-reset 风险 {ver_str} <3.51.3',
        f'⚠ WAL-reset 风险 {ver_str}<3.51.3',
        '⚠ WAL-reset 风险 (<3.51.3)',
        '⚠ WAL-reset 风险<3.51.3',
        '⚠ WAL-reset (<3.51.3)',
    ), '⚠ WAL-reset 风险 (<3.51.3)'


def _sqlite_wal_advisory_text(
    *,
    lang: str | None = None,
    env=None,
    sqlite_version_info: tuple[int, int, int] | None = None,
    max_cols: int | None = None,
) -> str:
    if sqlite_version_info is not None:
        sq_ver = sqlite_version_info
    else:
        try:
            import sqlite3
            sq_ver = sqlite3.sqlite_version_info[:3]
        except Exception:
            return ''
    if sq_ver >= (3, 51, 3):
        return ''
    ver_str = '.'.join(map(str, sq_ver))
    candidates, ultra_narrow = _sqlite_wal_advisory_candidates(
        ver_str, use_en=(tr('', 'en', lang=lang, env=env) == 'en'),
    )
    if max_cols is None:
        return candidates[0]
    budget = max(1, int(max_cols))
    return next((cand for cand in candidates if cell_width(cand) <= budget), ultra_narrow)


def _wrap_words_preserving_tokens(text: str, max_cols: int) -> list[str]:
    """Word-boundary greedy wrapper that never drops words via ellipsis and never exceeds ``max_cols``."""
    if not text:
        return []
    budget = max(1, int(max_cols))
    out: list[str] = []
    cur = ''
    cur_w = 0

    def _split_long_token(token: str) -> list[str]:
        parts: list[str] = []
        chunk: list[str] = []
        w = 0
        for ch in token:
            cw = max(0, cell_width(ch))
            if chunk and w + cw > budget:
                parts.append(''.join(chunk))
                chunk = [ch]
                w = cw
            else:
                chunk.append(ch)
                w += cw
        if chunk:
            parts.append(''.join(chunk))
        return parts

    for word in text.split():
        ww = cell_width(word)
        if ww <= budget:
            if not cur:
                cur, cur_w = word, ww
            elif cur_w + 1 + ww <= budget:
                cur = f'{cur} {word}'
                cur_w += 1 + ww
            else:
                out.append(cur)
                cur, cur_w = word, ww
        else:
            if cur:
                out.append(cur)
                cur, cur_w = '', 0
            pieces = _split_long_token(word)
            if pieces:
                out.extend(pieces[:-1])
                cur = pieces[-1]
                cur_w = cell_width(cur)
    if cur:
        out.append(cur)
    return out


def _wrap_advisory_lines(text: str, max_cols: int) -> list[str]:
    """Wrap SQLite advisory across narrow viewports without truncating WAL-reset or exceeding max_cols."""
    if not text:
        return []
    budget = max(1, int(max_cols))
    if cell_width(text) <= budget:
        return [text]
    return _wrap_words_preserving_tokens(text, budget)


def format_ansi_startup_logo(
    *,
    width: int = 80,
    env=None,
    lang: str | None = None,
    include_sqlite_advisory: bool = False,
    sqlite_version_info: tuple[int, int, int] | None = None,
) -> str:
    """Render the 3D PLUMB hero logo + Plumb-Line Gravity Datum slogan for non-TUI TTY commands."""
    from plumb.cli.theme import DEPTH_16, DEPTH_256, DEPTH_NONE, POLARITY_LIGHT, detect_color_depth, detect_polarity

    cols = max(1, int(width))
    indent = '' if cols < 20 else '  '
    avail = max(1, cols - len(indent))
    hero_lines = _build_hero_logo_lines(cols)
    advisory = (
        _sqlite_wal_advisory_text(lang=lang, env=env, sqlite_version_info=sqlite_version_info, max_cols=avail)
        if include_sqlite_advisory
        else ''
    )
    adv_lines = [f'{indent}{line}' for line in _wrap_advisory_lines(advisory, avail)] if advisory else []

    if not hero_lines:
        one_line = f'{indent}◆ PLUMB · {BRAND_SLOGAN}'
        if cell_width(one_line) <= cols:
            base = one_line + '\n'
        else:
            raw_title = (
                f'{indent}◆ PLUMB'
                if cols < 24
                else tr(f'{indent}◆ PLUMB 安全研究工作台', f'{indent}◆ PLUMB WORKBENCH', lang=lang, env=env)
            )
            slogan_rows = [f'{indent}{ln}' for ln in _wrap_words_preserving_tokens(BRAND_SLOGAN, avail)]
            base = '\n'.join([clip_cells(raw_title, cols), *slogan_rows]) + '\n'
        return f'{base}' + ''.join(f'{ln}\n' for ln in adv_lines)

    depth = detect_color_depth(env)
    if depth == DEPTH_NONE:
        plain_rows = [''.join(chunk for _s, chunk in row) for row in hero_lines]
        plain_rows.extend(adv_lines)
        return '\n' + '\n'.join(plain_rows) + '\n'

    light = detect_polarity(env) == POLARITY_LIGHT
    if depth == DEPTH_16:
        if light:
            style_map = {
                'class:brand.logo.top': '\x1b[1;34m',
                'class:brand.logo.mid': '\x1b[36m',
                'class:brand.logo.bot': '\x1b[34m',
                'class:brand.logo.shadow': '\x1b[90m',
                'class:brand.logo.core': '\x1b[1;35m',
                'class:brand.slogan': '\x1b[1;34m',
            }
            warn_code = '\x1b[33m'
        else:
            style_map = {
                'class:brand.logo.top': '\x1b[1;37m',
                'class:brand.logo.mid': '\x1b[1;96m',
                'class:brand.logo.bot': '\x1b[1;36m',
                'class:brand.logo.shadow': '\x1b[90m',
                'class:brand.logo.core': '\x1b[1;35m',
                'class:brand.slogan': '\x1b[1;37m',
            }
            warn_code = '\x1b[1;33m'
    elif depth == DEPTH_256:
        if light:
            style_map = {
                'class:brand.logo.top': '\x1b[1;38;5;23m',
                'class:brand.logo.mid': '\x1b[1;38;5;31m',
                'class:brand.logo.bot': '\x1b[1;38;5;30m',
                'class:brand.logo.shadow': '\x1b[38;5;66m',
                'class:brand.logo.core': '\x1b[1;38;5;92m',
                'class:brand.slogan': '\x1b[1;38;5;23m',
            }
            warn_code = '\x1b[1;38;5;130m'
        else:
            style_map = {
                'class:brand.logo.top': '\x1b[1;38;5;231m',
                'class:brand.logo.mid': '\x1b[1;38;5;75m',
                'class:brand.logo.bot': '\x1b[1;38;5;45m',
                'class:brand.logo.shadow': '\x1b[38;5;31m',
                'class:brand.logo.core': '\x1b[1;38;5;141m',
                'class:brand.slogan': '\x1b[1;38;5;195m',
            }
            warn_code = '\x1b[1;38;5;220m'
    else:
        if light:
            style_map = {
                'class:brand.logo.top': '\x1b[1;38;2;0;77;97m',
                'class:brand.logo.mid': '\x1b[1;38;2;0;105;148m',
                'class:brand.logo.bot': '\x1b[1;38;2;0;131;143m',
                'class:brand.logo.shadow': '\x1b[38;2;120;144;156m',
                'class:brand.logo.core': '\x1b[1;38;2;111;66;193m',
                'class:brand.slogan': '\x1b[1;38;2;0;77;97m',
            }
            warn_code = '\x1b[1;38;2;178;106;0m'
        else:
            style_map = {
                'class:brand.logo.top': '\x1b[1;38;2;230;247;255m',
                'class:brand.logo.mid': '\x1b[1;38;2;64;196;255m',
                'class:brand.logo.bot': '\x1b[1;38;2;0;229;255m',
                'class:brand.logo.shadow': '\x1b[38;2;0;131;143m',
                'class:brand.logo.core': '\x1b[1;38;2;179;136;255m',
                'class:brand.slogan': '\x1b[1;38;2;208;240;255m',
            }
            warn_code = '\x1b[1;38;2;255;215;64m'

    reset = '\x1b[0m'
    out_lines = ['']
    for row in hero_lines:
        styled = ''.join(f'{style_map.get(style, reset)}{chunk}' for style, chunk in row)
        out_lines.append(styled + reset)
    for ln in adv_lines:
        out_lines.append(f'{warn_code}{ln}{reset}')
    out_lines.append('')
    return '\n'.join(out_lines)


def format_startup_banner(
    *,
    workspace: str,
    product: str = 'default',
    authorized_roots: tuple[str, ...] = (),
    width: int = 80,
    lang: str | None = None,
    sqlite_version_info: tuple[int, int, int] | None = None,
) -> list[FragmentLine]:
    """High-contrast 3D PLUMB hero logo + Plumb-Line Gravity Datum slogan + bilingual workspace strip."""
    cols = max(1, int(width))
    indent = '' if cols < 20 else '  '
    avail = max(1, cols - len(indent))
    lines: list[FragmentLine] = [[]]

    hero_lines = _build_hero_logo_lines(cols)
    if hero_lines:
        lines.extend(hero_lines)
        lines.append([])

    if cols < 4:
        top_row: FragmentLine = [('class:brand.rule', ('┏' + '━' * max(0, cols - 1))[:cols])]
    else:
        if cols < 24:
            title = ' ◆ PLUMB ' if cols >= 12 else ' PLUMB '
        else:
            title = tr(
                ' ◆ PLUMB 安全研究工作台 · 自主多智能体漏洞研究 ' if cols >= 64 else ' ◆ PLUMB 安全研究工作台 ',
                ' ◆ PLUMB WORKBENCH · Autonomous Multi-Agent Vulnerability Research ' if cols >= 76 else ' ◆ PLUMB WORKBENCH ',
                lang=lang,
            )
        max_title = max(1, cols - 3)
        if cell_width(title) > max_title:
            title = clip_cells(title, max_title)
        top_fill = max(0, cols - cell_width(title) - 2)
        top_row = [('class:brand.rule', '┏━'), ('class:brand.banner', title), ('class:brand.rule', '━' * top_fill)]

    auth_text = (
        tr(f'已授权 {len(authorized_roots)} 个目录', f'{len(authorized_roots)} root(s) authorized', lang=lang)
        if authorized_roots
        else tr('按需弹窗确认', 'ask via card before access', lang=lang)
    )
    meta = indent + clip_cells(
        tr(
            f'工作目录 {workspace} · 产品 {product} · 目录授权 {auth_text}',
            f'Workspace {workspace} · Product {product} · Scope {auth_text}',
            lang=lang,
        ),
        avail,
    )
    guide = indent + clip_cells(
        tr(
            '直接打字就能和 Plumb 聊方案；需要读代码或启动测试环境时，会先弹卡片征求你同意。',
            'Type to plan with Plumb; file access and lab execution always ask via card first.',
            lang=lang,
        ),
        avail,
    )
    box_rows: list[FragmentLine] = [top_row]
    if cols < 52:
        for slogan_ln in _wrap_words_preserving_tokens(BRAND_SLOGAN, avail):
            box_rows.append([('class:brand.slogan', indent + slogan_ln)])
    box_rows.extend([
        [('class:text.primary', meta)],
        [('class:text.muted', guide)],
    ])
    advisory = _sqlite_wal_advisory_text(lang=lang, sqlite_version_info=sqlite_version_info, max_cols=avail)
    if advisory:
        for adv_ln in _wrap_advisory_lines(advisory, avail):
            box_rows.append([('class:state.warn', indent + adv_ln)])
    bot_rule = ('┗' + '━' * (cols - 1)) if cols >= 2 else '┗'[:cols]
    box_rows.append([('class:brand.rule', bot_rule)])
    box_rows.append([])
    lines.extend(box_rows)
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
        pill_label = f' ❯ {actor or tr("你", "You")} '
    elif role == 'system':
        pill_style = 'class:role.system.pill'
        pill_label = f' ◆ {actor or tr("系统", "System")} '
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


def format_zero_day_card(findings: list[dict], width: int = 80, *, lang: str | None = None) -> list[FragmentLine]:
    """Open-side heavy hairline 0day highlight card — 100% Copy-Safe for paths & filenames."""
    if not findings:
        return []
    cols = max(20, int(width))
    label = tr(
        f' ★ 已确认 0day 成果 · 共 {len(findings)} 项 ',
        f' ★ Verified 0-Day Findings · {len(findings)} exported ',
        lang=lang,
    )
    max_label = max(8, cols - 5)
    if cell_width(label) > max_label:
        label = clip_cells(label, max_label)
    fill = max(0, cols - cell_width(label) - 4)
    lines: list[FragmentLine] = [
        [
            ('class:verdict.0day', '━━ '),
            ('class:verdict.0day.pill', label),
            ('class:verdict.0day', ' ' + '━' * fill),
        ],
    ]
    for item in findings:
        vul_name = display_text(item.get('vul_name') or tr('未命名漏洞', 'unnamed_finding', lang=lang))
        directory = display_text(item.get('directory_path') or '')
        lines.append([('class:text.muted', tr('漏洞名称  ', 'Finding   ', lang=lang)), ('class:verdict.0day', vul_name)])
        lines.append([('class:text.muted', tr('保存位置  ', 'Saved to  ', lang=lang)), ('class:text.primary', directory + '/')])
        lines.append([
            ('class:text.muted', tr('包含文件  ', 'Contents  ', lang=lang)),
            ('class:text.primary', f'poc.py  ·  {vul_name}.md  ·  evidence/'),
        ])
    lines.append([('class:verdict.0day', '━' * cols)])
    lines.append([])
    return lines


def format_zero_day_retracted_card(retracted: list[dict], width: int = 80, *, lang: str | None = None) -> list[FragmentLine]:
    """Copy-Safe retraction receipt card when an exported 0day is subsequently refuted or invalidated."""
    if not retracted:
        return []
    cols = max(20, int(width))
    label = tr(
        f' ↺ 0day 成果已撤回（经后续独立复核/证伪冲正 · {len(retracted)} 项） ',
        f' ↺ 0-Day Retracted (Refuted / Invalidated on Independent Review · {len(retracted)}) ',
        lang=lang,
    )
    max_label = max(8, cols - 5)
    if cell_width(label) > max_label:
        label = clip_cells(label, max_label)
    fill = max(0, cols - cell_width(label) - 4)
    lines: list[FragmentLine] = [
        [
            ('class:state.warn', '━━ '),
            ('class:state.warn.pill', label),
            ('class:state.warn', ' ' + '━' * fill),
        ],
    ]
    for item in retracted:
        vul_name = display_text(item.get('vul_name') or tr('未命名漏洞', 'unnamed_finding', lang=lang))
        directory = display_text(item.get('directory_path') or '')
        retracted_to = display_text(item.get('retracted_path') or '')
        reason = display_text(item.get('reason') or '')
        lines.append([(
            'class:text.muted', tr('撤回项目  ', 'Finding   ', lang=lang),
        ), ('class:state.warn', vul_name)])
        if directory:
            lines.append([(
                'class:text.muted', tr('原导出位  ', 'Original  ', lang=lang),
            ), ('class:text.subtle', directory + '/')])
        if retracted_to:
            lines.append([(
                'class:text.muted', tr('已迁入    ', 'Archived  ', lang=lang),
            ), ('class:text.primary', retracted_to + '/')])
        if reason:
            lines.append([(
                'class:text.muted', tr('证伪原因  ', 'Reason    ', lang=lang),
            ), ('class:text.primary', clip_cells(reason, max(16, cols - 12)))])
    lines.append([('class:state.warn', '━' * cols)])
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
    body = clip_cells(text, max(1, int(width) - cell_width(prefix)))
    return [
        ('', '  '),
        (icon_style, icon),
        ('class:text.muted', f' {timestamp}  ' if timestamp else '  '),
        ('class:text.primary', body),
    ]


def _slice_streaming_tail(text: str, *, max_tail_lines: int = 80, max_tail_chars: int = 8_000) -> str:
    """Keep live streaming tail O(1) even inside a huge unclosed fenced code block or long single line."""
    if not text:
        return ''
    lines = text.splitlines()
    if len(lines) <= max_tail_lines and len(text) <= max_tail_chars:
        return text
    dropped_prefix = lines[:-max_tail_lines] if len(lines) > max_tail_lines else []
    open_fence: str | None = None
    open_char: str = ''
    for line in dropped_prefix:
        stripped = line.lstrip()
        if stripped.startswith('```') or stripped.startswith('~~~'):
            marker = stripped[:3]
            if open_fence is None:
                open_fence = stripped
                open_char = marker
            elif marker == open_char:
                open_fence = None
                open_char = ''
    tail_lines = lines[-max_tail_lines:]
    joined = '\n'.join(tail_lines)
    if len(joined) > max_tail_chars:
        cut_prefix = joined[:-max_tail_chars]
        for line in cut_prefix.splitlines():
            stripped = line.lstrip()
            if stripped.startswith('```') or stripped.startswith('~~~'):
                marker = stripped[:3]
                if open_fence is None:
                    open_fence = stripped
                    open_char = marker
                elif marker == open_char:
                    open_fence = None
                    open_char = ''
        joined = joined[-max_tail_chars:]
    if open_fence is not None:
        return open_fence + '\n' + joined
    return joined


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
        self.active_zero_days: dict[str, dict] = {}
        self.native_sources: dict[str, str] = {}  # stream_key -> reply_id
        self._thinking_started_at: dict[str, float] = {}
        self._finalized_order: list[str] = []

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
        self.active_zero_days.clear()
        self.native_sources.clear()
        self._thinking_started_at.clear()
        self._finalized_order.clear()

    def pending_heavy_blocks(self, entries, *, width: int = 80) -> list[str]:
        """Identify uncommitted heavy Markdown blocks to prewarm off the asyncio loop."""
        heavy: list[str] = []
        seen: set[str] = set()

        def _maybe_add(text: str) -> None:
            if not text or text in seen:
                return
            if needs_async_markdown_prewarm(text, width=width):
                seen.add(text)
                heavy.append(text)

        for entry in entries:
            if entry.kind in ('tool', 'host_progress', 'leader_input', 'dialogue_receipt'):
                continue
            if entry.kind == 'status' and entry.text.startswith(('本轮模型回复已结束', 'Model reply turn finished')):
                continue
            if self._is_thinking_ephemeral(entry):
                continue
            logical_key = self._logical_key(entry)
            if entry.role == 'user':
                if entry.key not in self.finalized:
                    _maybe_add(entry.text)
                continue
            if entry.streaming:
                if entry.reply_id and logical_key in self.finalized:
                    continue
                body = self._public_body(entry)
                if not body.strip():
                    continue
                blocks, trailing, _committed_end = split_committed_blocks_with_offset(body)
                already = self.committed_blocks.get(entry.key, 0)
                for block in blocks[already:]:
                    _maybe_add(block)
                if trailing.strip():
                    _maybe_add(_slice_streaming_tail(trailing))
            else:
                if entry.reply_id and entry.response_format in NATIVE_TEXT_FORMATS and entry.stream_outcome not in ('failed', 'interrupted'):
                    if logical_key in self.finalized:
                        continue
                    if entry.kind == 'message':
                        body = self._public_body(entry)
                        prefix = self.committed_raw_prefix.get(entry.key, '')
                        tail = body[len(prefix):] if (prefix and body.startswith(prefix)) else ('' if prefix == body else body)
                        if tail.strip():
                            _maybe_add(tail)
                        continue
                raw_sig = (entry.key, getattr(entry, 'version', 0), entry.text, getattr(entry, 'stream_outcome', None))
                if logical_key in self.finalized and self.finalized_versions.get(logical_key) == raw_sig:
                    continue
                body = self._public_body(entry)
                if not body.strip():
                    continue
                if logical_key in self.finalized and self.committed_text.get(logical_key) == body:
                    continue
                prev_raw = self.committed_raw_prefix.get(logical_key, '')
                if prev_raw and body.startswith(prev_raw):
                    _maybe_add(body[len(prev_raw):].lstrip('\n'))
                elif prev_raw and body.startswith(prev_raw.rstrip('\n')):
                    _maybe_add(body[len(prev_raw.rstrip('\n')):].lstrip('\n'))
                else:
                    _maybe_add(body)
        return heavy

    def collect(
        self,
        entries,
        *,
        milestones=(),
        zero_days=(),
        retracted_zero_days=(),
        track_zero_day_retractions: bool = False,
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
            if entry.kind == 'status' and entry.text.startswith(('本轮模型回复已结束', 'Model reply turn finished')):
                continue
            if self._is_thinking_ephemeral(entry):
                if entry.streaming and entry.text:
                    non_fence_lines = [
                        ln.strip() for ln in entry.text.splitlines()
                        if ln.strip() and not ln.strip().startswith('```')
                    ]
                    raw_line = non_fence_lines[-1] if non_fence_lines else ''
                    if raw_line:
                        started = self._thinking_started_at.setdefault(entry.key, time.monotonic())
                        sec = max(0, int(time.monotonic() - started))
                        timer = f' ({sec}s)' if sec >= 2 else ''
                        prefix_label = tr(f'  💭 Plumb 正在思考{timer}：', f'  💭 Plumb thinking{timer}: ')
                        snippet = clip_cells(raw_line, max(12, width - cell_width(prefix_label) - 2))
                        live_lines.append([
                            ('class:text.muted', prefix_label),
                            ('class:text.subtle', snippet),
                        ])
                else:
                    self._thinking_started_at.pop(entry.key, None)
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
                            badge_text=tr('整理中', 'finalizing'), badge_style='class:text.muted',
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

        # Reconcile retracted 0day directories first (clears active set so repaired PoCs at same path can re-emit!)
        current_dirs = {
            str(item.get('directory_path') or '').rstrip('/')
            for item in zero_days
            if isinstance(item, dict) and item.get('directory_path')
        }
        retracted_by_dir: dict[str, dict] = {
            str(item.get('directory_path') or '').rstrip('/'): item
            for item in retracted_zero_days
            if isinstance(item, dict) and item.get('directory_path')
        }
        newly_retracted: list[dict] = []
        for active_dir in list(self.zero_day_dirs):
            norm_dir = active_dir.rstrip('/')
            if norm_dir in retracted_by_dir or (track_zero_day_retractions and norm_dir not in current_dirs):
                prior_meta = self.active_zero_days.pop(active_dir, {})
                self.zero_day_dirs.discard(active_dir)
                meta = retracted_by_dir.get(norm_dir) or {
                    'directory_path': norm_dir,
                    'vul_name': prior_meta.get('vul_name') or norm_dir.rsplit('/', 1)[-1],
                }
                newly_retracted.append(meta)
        if newly_retracted:
            commit_lines.extend(format_zero_day_retracted_card(newly_retracted, width=width))

        # Commit newly exported 0day highlight cards (never merge distinct directory paths)
        fresh_zero_days = [
            item for item in zero_days
            if item.get('directory_path') and item['directory_path'].rstrip('/') not in self.zero_day_dirs
        ]
        if fresh_zero_days:
            for item in fresh_zero_days:
                norm_dir = item['directory_path'].rstrip('/')
                self.zero_day_dirs.add(norm_dir)
                self.active_zero_days[norm_dir] = dict(item)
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
                actor=tr('你', 'You'),
                timestamp=entry.created_at,
                badge_text=badge_text,
                badge_style=badge_style,
            ))
            commit_lines.extend(render_markdown_lines(entry.text, width=width))
            commit_lines.append([])
        elif badge_text and badge_text != self.user_causal_state.get(entry.key, ''):
            # Only emit compact single-line causal update when status advances to a decisive milestone
            self.user_causal_state[entry.key] = badge_text
            if badge_text.startswith(('✓', '✕', '已', 'Edited', 'Withdrawn', 'Recorded', 'Skipped', 'Task stopped')):
                commit_lines.append([
                    ('class:text.muted', tr('  ↳ 上条消息状态：', '  ↳ Prior message: ')),
                    (badge_style, f'[{badge_text}]'),
                ])

    def _public_body(self, entry) -> str:
        from plumb.contracts.card_copy import localize_dialogue_error_text
        from plumb.contracts.json_preview import string_prefixes
        from plumb.contracts.ui_stream import RESPONSE_FORMAT_LEGACY_JSON

        raw = entry.text or ''
        if entry.kind == 'dialogue_error':
            raw = localize_dialogue_error_text(
                raw,
                partial_reply_text=getattr(entry, 'partial_reply_text', None),
                error_reason=getattr(entry, 'error_reason', None),
            )
            return display_text(raw)
        if entry.role == 'assistant' and entry.kind == 'message' and entry.content_format != 'plain_text':
            if entry.response_format in NATIVE_TEXT_FORMATS:
                return display_text(raw)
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
            live_lines.append([('class:work.active', tr('  ⠋ Plumb 正在组织回复…', '  ⠋ Plumb is composing a reply…'))])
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
                    badge_text=tr('正在回复', 'replying'), badge_style='class:work.active',
                ))
            live_lines.extend(render_markdown_lines(_slice_streaming_tail(trailing), width=width))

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
        raw_sig = (entry.key, getattr(entry, 'version', 0), entry.text, getattr(entry, 'stream_outcome', None))
        if logical_key in self.finalized and self.finalized_versions.get(logical_key) == raw_sig:
            return
        body = self._public_body(entry)
        if logical_key in self.finalized and self.committed_text.get(logical_key) == body:
            self.finalized_versions[logical_key] = raw_sig
            return
        if not body.strip():
            self.finalized.add(logical_key)
            self.finalized_versions[logical_key] = raw_sig
            return
        prev_raw = self.committed_raw_prefix.get(logical_key, '')
        if logical_key not in self.header_printed:
            self.header_printed.add(logical_key)
            actor = tr('系统', 'System') if entry.role == 'system' else (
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
            commit_lines.append([('class:state.warn', tr('  ↻ 补充更新：', '  ↻ Updated reply:'))])
            commit_lines.extend(render_markdown_lines(body, width=width))
            commit_lines.append([])
        self.committed_text[logical_key] = body
        self.committed_raw_prefix[logical_key] = body
        if logical_key not in self.finalized:
            self.finalized.add(logical_key)
            self._finalized_order.append(logical_key)
            while len(self._finalized_order) > 64:
                old_key = self._finalized_order.pop(0)
                self.committed_text.pop(old_key, None)
                self.committed_raw_prefix.pop(old_key, None)
        self.finalized_versions[logical_key] = raw_sig
