"""Non-hijacking pending interaction card deck, inline pickers, and Ctrl-C cleanup gate.

Core UX invariants:
1. Incoming PendingInteractionCards NEVER steal keyboard focus from Composer.
2. Pressing Shift+Tab (or Up on empty Composer) moves focus into the Deck; Esc ALWAYS returns
   cleanly to Composer (preserving user draft) and never suggests /exit.
3. Replaces legacy /configure input hijacking and 30-second /resume blind numeric countdown.
4. Ctrl-C 16ms bar -> [Q] enters EXIT_CLEANUP_GATE showing live per-operation_id cleanup receipts.
"""

from dataclasses import dataclass
from pathlib import Path
import shlex

from plumb.cli.markdown_ft import FragmentLine, cell_width, clip_cells, pad_cells
from plumb.cli.view_model import ResearchViewModel
from plumb.contracts.ui_stream import PendingInteractionCard


@dataclass
class InlineFormState:
    kind: str  # 'authorize_path' | 'external_input' | 'goal_input'
    title: str
    prompt: str
    value: str = ''
    metadata: dict | None = None
    error: str = ''


class CardDeckController:
    """Pure-Python testable state machine for non-hijacking cards, pickers, and cleanup gate."""

    def __init__(self):
        self.cards: tuple[PendingInteractionCard, ...] = ()
        self.active_index: int = 0
        self.focused: bool = False
        self.form: InlineFormState | None = None
        self.resume_items: list[dict] = []
        self.resume_index: int = 0
        self.ctrl_c_open: bool = False
        self.help_open: bool = False
        self.cleanup_gate_active: bool = False
        self.status_banner: str = ''

    def sync_cards(self, cards: tuple[PendingInteractionCard, ...] | list[PendingInteractionCard]) -> None:
        """Update deck contents without stealing focus from Composer."""
        current_id = self.current_card.card_id if self.current_card else None
        self.cards = tuple(cards)
        if not self.cards:
            self.active_index = 0
            if not self.has_overlay:
                self.focused = False
            return
        if current_id is not None:
            match = next((i for i, item in enumerate(self.cards) if item.card_id == current_id), None)
            self.active_index = match if match is not None else min(self.active_index, len(self.cards) - 1)
        else:
            self.active_index = min(self.active_index, len(self.cards) - 1)

    @property
    def current_card(self) -> PendingInteractionCard | None:
        if 0 <= self.active_index < len(self.cards):
            return self.cards[self.active_index]
        return None

    @property
    def has_overlay(self) -> bool:
        return bool(
            self.form is not None
            or self.resume_items
            or self.ctrl_c_open
            or self.help_open
            or self.cleanup_gate_active
        )

    @property
    def active_surface(self) -> str:
        """Strictly identifies the single currently visible Deck surface (prevents blind card actions)."""
        if self.cleanup_gate_active:
            return 'cleanup_gate'
        if self.ctrl_c_open:
            return 'ctrl_c_bar'
        if self.help_open:
            return 'help'
        if self.resume_items:
            return 'resume_picker'
        if self.form is not None:
            return 'form'
        if self.current_card is not None:
            return 'card'
        return 'none'

    @property
    def visible(self) -> bool:
        return self.active_surface != 'none'

    def focus_deck(self) -> bool:
        if not self.visible:
            return False
        self.focused = True
        return True

    def blur(self) -> None:
        self.focused = False

    def next_card(self) -> None:
        if self.cards:
            self.active_index = (self.active_index + 1) % len(self.cards)

    def prev_card(self) -> None:
        if self.cards:
            self.active_index = (self.active_index - 1) % len(self.cards)

    # ---- Overlay openers (never hijack silently; always Esc-dismissible) ----

    def open_config_form(self, current_roots: tuple[str, ...] | None, *, action_metadata: dict | None = None) -> None:
        if current_roots is None:
            default_text = str(Path.cwd())
        else:
            default_text = shlex.join(current_roots) if current_roots else ''
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        self.form = InlineFormState(
            kind='authorize_path',
            title='授权读取目录配置',
            prompt='允许读取的本地目录（多个路径空格分隔）',
            value=default_text,
            metadata=dict(action_metadata or {}),
        )
        self.focused = True

    def open_external_input_form(self, card: PendingInteractionCard) -> None:
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        self.form = InlineFormState(
            kind='external_input',
            title=card.title,
            prompt=card.summary,
            value='',
            metadata=dict(card.metadata),
        )
        self.focused = True

    def open_goal_form(self) -> None:
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        self.form = InlineFormState(
            kind='goal_input',
            title='设定持续研究目标',
            prompt='输入要持续推进并验收的目标描述',
            value='',
            metadata={},
        )
        self.focused = True

    def open_resume_picker(self, conversations: list[dict]) -> None:
        self.form = None
        self.ctrl_c_open = False
        self.help_open = False
        self.resume_items = list(conversations)
        self.resume_index = 0
        self.focused = bool(self.resume_items)

    def move_resume(self, delta: int) -> None:
        if self.resume_items:
            self.resume_index = max(0, min(len(self.resume_items) - 1, self.resume_index + delta))

    def selected_resume_id(self) -> str | None:
        if 0 <= self.resume_index < len(self.resume_items):
            return self.resume_items[self.resume_index].get('conversation_id')
        return None

    def open_ctrl_c_bar(self) -> None:
        if self.cleanup_gate_active:
            return
        self.help_open = False
        self.ctrl_c_open = True
        self.focused = True

    def toggle_help(self) -> None:
        if self.cleanup_gate_active:
            return
        self.ctrl_c_open = False
        self.help_open = not self.help_open
        self.focused = self.help_open

    def enter_cleanup_gate(self) -> None:
        self.form = None
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        self.cleanup_gate_active = True
        self.focused = False

    def escape(self) -> bool:
        """Single-layer deterministic Esc dismissal: closes overlay or blurs deck, never quits."""
        if self.cleanup_gate_active:
            return False  # Cleanup gate cannot be bypassed by Esc (strict redline)
        if self.ctrl_c_open:
            self.ctrl_c_open = False
            self.focused = False
            return True
        if self.help_open:
            self.help_open = False
            self.focused = False
            return True
        if self.form is not None:
            self.form = None
            self.focused = False
            return True
        if self.resume_items:
            self.resume_items = []
            self.resume_index = 0
            self.focused = False
            return True
        if self.focused:
            self.focused = False
            return True
        return False


# ---- High-Contrast Tactical Box Renderers (Plain Human Chinese) -------------

def render_card_deck_lines(
    deck: CardDeckController,
    vm: ResearchViewModel,
    *,
    width: int = 80,
) -> list[FragmentLine]:
    cols = max(44, int(width))
    if deck.cleanup_gate_active:
        return _render_cleanup_gate(vm, cols)
    if deck.ctrl_c_open:
        return _render_ctrl_c_bar(cols, has_task=vm.has_active_task)
    if deck.help_open:
        return _render_hotkey_help(cols)
    if deck.resume_items:
        return _render_resume_picker(deck, cols)
    if deck.form is not None:
        return _render_inline_form(deck.form, cols)
    if deck.current_card is not None:
        return _render_pending_card(deck, cols)
    return []


def _box_frame(
    title: str,
    body_rows: list[FragmentLine],
    *,
    cols: int,
    border_style: str,
    title_style: str,
    right_tag: str = '',
) -> list[FragmentLine]:
    inner = cols - 2
    t_str = f' {title} '
    r_str = f' {right_tag} ' if right_tag else ''
    used = 2 + cell_width(t_str) + cell_width(r_str) + 1
    if used > cols:
        t_str = clip_cells(t_str, max(8, cols - 4))
        r_str = ''
        used = 2 + cell_width(t_str) + 1
    fill = '─' * max(0, cols - used)
    top: FragmentLine = [(border_style, '╭─'), (title_style, t_str), (border_style, fill)]
    if r_str:
        top.append(('class:text.muted', r_str))
    top.append((border_style, '╮'))

    lines: list[FragmentLine] = [top]
    for row in body_rows:
        row_w = sum(cell_width(text) for _s, text in row)
        if row_w > inner:
            plain = ''.join(text for _s, text in row)
            content: FragmentLine = [('class:text.primary', pad_cells(clip_cells(plain, inner), inner))]
        else:
            content = list(row) + [('', ' ' * (inner - row_w))]
        lines.append([(border_style, '│'), *content, (border_style, '│')])
    lines.append([(border_style, '╰' + '─' * inner + '╯')])
    return lines


def _render_pending_card(deck: CardDeckController, cols: int) -> list[FragmentLine]:
    card = deck.current_card
    assert card is not None
    counter = f'({deck.active_index + 1}/{len(deck.cards)} · ◀ ▶ 切换)' if len(deck.cards) > 1 else ''
    title = f'✋ 需要你确认 {counter} · {card.title}'.strip()
    right_tag = '已聚焦 · 按方向键/回车操作' if deck.focused else 'Shift+Tab 移到此处操作'
    border_style = 'class:frame.border.warn' if deck.focused else 'class:frame.border'
    title_style = 'class:frame.title.card' if deck.focused else 'class:state.warn'

    rows: list[FragmentLine] = [
        [('class:text.primary', '  ' + clip_cells(card.summary, cols - 6))],
    ]
    for detail in card.detail_lines[:2]:
        rows.append([('class:text.muted', '  ' + clip_cells(detail, cols - 6))])
    action_frags: FragmentLine = [('class:text.muted', '  操作：')]
    for action in card.actions:
        key_label = {'enter': '↵', 'e': 'E', 'd': 'D'}.get(action.key, action.key.upper())
        # Keep emerald green (verdict.ok) 100% exclusive to verified Goal & reviewed Formal Report!
        style = (
            'class:work.active' if action.primary
            else 'class:state.danger' if action.destructive
            else 'class:evidence.candidate'
        )
        action_frags.append((style, f'[ {key_label} {action.label} ]  '))
    if not deck.focused:
        action_frags.append(('class:text.subtle', '（下方可先继续聊天）'))
    rows.append(action_frags)
    return _box_frame(title, rows, cols=cols, border_style=border_style, title_style=title_style, right_tag=right_tag)


def _render_inline_form(form: InlineFormState, cols: int) -> list[FragmentLine]:
    rows: list[FragmentLine] = [
        [('class:text.muted', '  ' + clip_cells(form.prompt, cols - 6))],
    ]
    if form.error:
        rows.append([('class:state.danger', '  ✕ ' + clip_cells(form.error, cols - 8))])
    rows.append([('class:text.muted', '  在下方单行输入框中输入后按 ↵ 保存；按 Esc 取消并返回聊天（不会退出程序）')])
    return _box_frame(
        f'✎ {form.title}',
        rows,
        cols=cols,
        border_style='class:frame.border.active',
        title_style='class:frame.title',
    )


def _render_resume_picker(deck: CardDeckController, cols: int) -> list[FragmentLine]:
    rows: list[FragmentLine] = []
    visible_slice = deck.resume_items[:6]
    start = max(0, deck.resume_index - 5)
    visible_slice = deck.resume_items[start:start + 6]
    for offset, item in enumerate(visible_slice):
        idx = start + offset
        selected = idx == deck.resume_index
        marker = ' ❯ ' if selected else '   '
        title = item.get('title') or '未命名会话'
        status = item.get('status') or 'idle'
        cid = item.get('conversation_id') or ''
        line = clip_cells(f'{title}  ·  {status}  ({cid})', cols - 8)
        style = 'class:surface.selected' if selected else 'class:text.primary'
        rows.append([(style, marker + line)])
    rows.append([('class:text.muted', '  ↑↓ 选择历史会话   ↵ 打开   Esc 取消')])
    return _box_frame(
        f'📂 打开历史会话（共 {len(deck.resume_items)} 个）',
        rows,
        cols=cols,
        border_style='class:frame.border.active',
        title_style='class:frame.title',
    )


def _render_ctrl_c_bar(cols: int, *, has_task: bool) -> list[FragmentLine]:
    actions: FragmentLine = [('class:text.primary', '  ')]
    if has_task:
        actions.append(('class:state.warn', '[ P ] 暂停研究   '))
    actions.append(('class:state.danger', '[ Q / 再按 Ctrl+C ] 安全清理环境并退出   '))
    actions.append(('class:work.active', '[ Esc ] 继续'))
    return _box_frame(
        '⚡ 快捷控制',
        [actions],
        cols=cols,
        border_style='class:frame.border.warn',
        title_style='class:frame.title.card',
    )


def _render_hotkey_help(cols: int) -> list[FragmentLine]:
    rows: list[FragmentLine] = [
        [('class:key.cap', '  Ctrl+T '), ('class:key.desc', '展开/折叠专家动态     '),
         ('class:key.cap', 'Ctrl+O / Ctrl+G '), ('class:key.desc', '打开全屏详细检视台')],
        [('class:key.cap', '  Shift+Tab '), ('class:key.desc', '切到上方待确认卡片  '),
         ('class:key.cap', '空框 ↑ '), ('class:key.desc', '原位修改排队消息 (Ctrl+K 撤回)')],
        [('class:key.cap', '  Esc '), ('class:key.desc', '关闭面板 / 停止本次回复 '),
         ('class:key.cap', 'Ctrl+C '), ('class:key.desc', '暂停研究或安全清理并退出')],
        [('class:key.cap', '  / 命令 '), ('class:key.desc', '/new /resume /goal /inspect /report /config /continue /stop /exit')],
        [('class:text.muted', '  按 Esc 或 ? 关闭提示')],
    ]
    return _box_frame(
        '⌨ 快捷键与核心命令',
        rows,
        cols=cols,
        border_style='class:frame.border.active',
        title_style='class:frame.title',
    )


def _render_cleanup_gate(vm: ResearchViewModel, cols: int) -> list[FragmentLine]:
    total = len(vm.cleanup_items)
    done = sum(1 for item in vm.cleanup_items if item.confirmed)
    title = f'🧹 正在安全停止并清理测试环境（已确认 {done}/{total}）' if total else '🧹 正在安全停止并等待环境清理回执'
    rows: list[FragmentLine] = []
    for item in vm.cleanup_items[:5]:
        if item.confirmed:
            rows.append([
                ('class:work.done', f'  ⛨ {item.operation_id}  '),
                ('class:text.primary', clip_cells(item.label, max(16, cols - 34))),
                ('class:work.done', '  已收到清理回执'),
            ])
        else:
            rows.append([
                ('class:state.warn', f'  {vm.spinner} {item.operation_id}  '),
                ('class:text.primary', clip_cells(item.label, max(16, cols - 34))),
                ('class:state.warn', '  等待确认回执…'),
            ])
    if not rows:
        rows.append([('class:state.warn', f'  {vm.spinner} 正在等待后台任务退出并核验清理回执…')])
    if vm.untracked_remote_unknown:
        rows.append([('class:text.muted', '  ? 其余未登记的远端进程状态未知（如实保留，不会伪装已清理）')])
    rows.append([('class:text.subtle', '  若远端节点失联无响应，再按一次 Ctrl+C 可保留未确认账本并退出本地终端（退出码 1）')])
    return _box_frame(
        title,
        rows,
        cols=cols,
        border_style='class:frame.border.danger',
        title_style='class:frame.title.mode.cleanup',
    )
