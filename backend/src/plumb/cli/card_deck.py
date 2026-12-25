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

from plumb.cli.i18n import tr
from plumb.cli.markdown_ft import FragmentLine, cell_width, clip_cells, pad_cells
from plumb.cli.view_model import ResearchViewModel
from plumb.contracts.card_copy import external_input_form_copy, localize_pending_card
from plumb.contracts.ui_stream import PendingInteractionCard


@dataclass
class InlineFormState:
    kind: str  # 'authorize_path' | 'external_input' | 'goal_input' | 'onboard_model' | 'onboard_check' | 'onboard_scope'
    title: str
    prompt: str
    value: str = ''
    metadata: dict | None = None
    error: str = ''
    status_line: str = ''


def validate_inline_form(form: InlineFormState, raw_text: str) -> str | None:
    """Single shared validation rule for inline form submissions (sync & async paths)."""
    value = (raw_text or '').strip()
    if form.kind == 'external_input' and not value:
        return tr('请填写要补充的内容，或按 Esc 返回聊天。', 'Please supply the requested input, or press Esc.')
    if form.kind == 'goal_input' and not value:
        return tr('研究目标不能为空，或按 Esc 取消。', 'Research goal cannot be empty (or press Esc).')
    if form.kind == 'onboard_model' and not value:
        return tr('请填写模型地址与名称，或按 Esc 取消。', 'Enter <base_url> <model>, or press Esc.')
    return None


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

    def open_config_form(
        self,
        current_roots: tuple[str, ...] | None,
        *,
        action_metadata: dict | None = None,
        fallback_workspace: str | None = None,
    ) -> None:
        if current_roots is None:
            default_text = str(fallback_workspace) if fallback_workspace else str(Path.cwd())
        else:
            default_text = shlex.join(current_roots) if current_roots else ''
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        self.form = InlineFormState(
            kind='authorize_path',
            title=tr('授权读取目录配置', 'Authorized Local Read Directories'),
            prompt=tr('允许读取的本地目录（多个路径空格分隔）', 'Local directories allowed for reading (space-separated)'),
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
            title=tr('设定持续研究目标', 'Set Autonomous Research Goal'),
            prompt=tr('输入要持续推进并验收的目标描述', 'Describe the target & acceptance goal'),
            value='',
            metadata={},
        )
        self.focused = True

    def open_onboard_model_form(self, default_value: str = '') -> None:
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        self.form = InlineFormState(
            kind='onboard_model',
            title=tr('首启向导 [1/3] · 配置模型端点与协议', 'Onboarding [1/3] · Model Endpoint & Protocol'),
            prompt=tr(
                '格式：<base_url> <model_name> [responses|chat_completions|anthropic_messages] [none|env]',
                'Format: <base_url> <model_name> [responses|chat_completions|anthropic_messages] [none|env]',
            ),
            value=default_value or 'https://api.openai.com/v1 gpt-5.3-codex responses',
            metadata={},
        )
        self.focused = True

    def open_onboard_check_form(
        self,
        endpoint_summary: str = '',
        *,
        status_line: str = '',
        fingerprint: tuple | None = None,
        endpoint_spec=None,
    ) -> None:
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        self.form = InlineFormState(
            kind='onboard_check',
            title=tr('首启向导 [2/3] · 模型端点流式推理实测', 'Onboarding [2/3] · Live Streaming Inference Probe'),
            prompt=tr(
                f'目标端点：{endpoint_summary} · 按 ↵ 实测并进入下一步（输入 s 或按 Esc 标记未验证并跳过至第 3 步）',
                f'Target: {endpoint_summary} · Press ↵ to verify & continue (type s or press Esc to skip as unverified)',
            ),
            value='',
            metadata={
                'endpoint': endpoint_summary,
                'fingerprint': fingerprint,
                'endpoint_spec': endpoint_spec,
                'probed': False,
                'ok': False,
                'state': 'idle',
                'active_seq': 0,
                'settled_seq': 0,
                'started_at': None,
                'verification_state': 'unverified',
            },
            status_line=status_line,
        )
        self.focused = True

    def open_onboard_scope_form(self, default_roots: str = '', *, verification_state: str = 'verified') -> None:
        self.resume_items = []
        self.ctrl_c_open = False
        self.help_open = False
        is_unverified = verification_state == 'unverified'
        title = (
            tr(
                '首启向导 [3/3] · 授权目标范围（模型未验证跳过，回车跳过范围）',
                'Onboarding [3/3] · Authorized Target Scope (Model Unverified · Enter to skip)',
            )
            if is_unverified
            else tr(
                '首启向导 [3/3] · 授权目标范围（可选，回车跳过）',
                'Onboarding [3/3] · Authorized Target Scope (Enter to skip)',
            )
        )
        self.form = InlineFormState(
            kind='onboard_scope',
            title=title,
            prompt=tr(
                '输入本地目录、docker://<容器名>[:/product] 或 ssh://user@host[:port]:/product（留空直接开始对话）',
                'Enter local directory, docker://<container>[:/product], or ssh://user@host[:port]:/product (blank to finish)',
            ),
            value=default_roots,
            metadata={'verification_state': verification_state},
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
        """Single-layer deterministic Esc dismissal matching ``active_surface`` Z-order.

        When a top overlay (``ctrl_c_bar`` / ``help``) is dismissed, focus is accurately restored
        to any underlying modal surface (``resume_picker`` / ``form``) instead of stranding it.
        """
        if self.cleanup_gate_active:
            return False  # Cleanup gate cannot be bypassed by Esc (strict redline)
        if self.ctrl_c_open:
            self.ctrl_c_open = False
            self.focused = bool(self.help_open or self.resume_items or self.form is not None)
            return True
        if self.help_open:
            self.help_open = False
            self.focused = bool(self.resume_items or self.form is not None)
            return True
        if self.resume_items:
            self.resume_items = []
            self.resume_index = 0
            self.focused = bool(self.form is not None)
            return True
        if self.form is not None:
            self.form = None
            self.focused = False
            return True
        if self.focused:
            self.focused = False
            return True
        return False


# ---- High-Contrast Tactical Box Renderers (Bilingual ZH / EN) ---------------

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
    raw_card = deck.current_card
    assert raw_card is not None
    card = localize_pending_card(raw_card)
    localized_cards = [localize_pending_card(c) for c in deck.cards[:4]]
    counter = (
        tr(f'({deck.active_index + 1}/{len(deck.cards)} · ◀ ▶ 切换)', f'({deck.active_index + 1}/{len(deck.cards)} · ◀ ▶ switch)')
        if len(deck.cards) > 1
        else ''
    )
    title = tr(
        f'✋ 需要你确认 {counter} · {card.title}'.strip(),
        f'✋ Action Required {counter} · {card.title}'.strip(),
    )
    right_tag = (
        tr('已聚焦 · 按方向键/回车操作', 'Focused · arrows / Enter')
        if deck.focused
        else tr('Shift+Tab 移到此处操作', 'Shift+Tab to focus')
    )
    border_style = 'class:frame.border.warn' if deck.focused else 'class:frame.border'
    title_style = 'class:frame.title.card' if deck.focused else 'class:state.warn'

    rows: list[FragmentLine] = []
    if len(deck.cards) > 1:
        pills: FragmentLine = [('class:text.muted', '  ')]
        for idx, item in enumerate(localized_cards):
            active = idx == deck.active_index
            tag = clip_cells(f'{"●" if active else "○"} {idx + 1}.{item.title}', max(12, (cols - 12) // min(4, len(deck.cards))))
            pills.append(('class:work.active' if active else 'class:text.subtle', f'[{tag}] '))
        rows.append(pills)
    rows.append([('class:text.primary', '  ' + clip_cells(card.summary, cols - 6))])
    for detail in card.detail_lines[:2]:
        rows.append([('class:text.muted', '  ' + clip_cells(detail, cols - 6))])
    action_frags: FragmentLine = [('class:text.muted', tr('  操作：', '  Actions: '))]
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
        action_frags.append(('class:text.subtle', tr('（下方可先继续聊天）', '(chat stays open below)')))
    rows.append(action_frags)
    return _box_frame(title, rows, cols=cols, border_style=border_style, title_style=title_style, right_tag=right_tag)


def _onboard_scope_form_copy(meta: dict) -> tuple[str, str]:
    is_unverified = meta.get('verification_state') == 'unverified'
    title = (
        tr(
            '首启向导 [3/3] · 授权目标范围（模型未验证跳过，回车跳过范围）',
            'Onboarding [3/3] · Authorized Target Scope (Model Unverified · Enter to skip)',
        )
        if is_unverified
        else tr(
            '首启向导 [3/3] · 授权目标范围（可选，回车跳过）',
            'Onboarding [3/3] · Authorized Target Scope (Enter to skip)',
        )
    )
    return (
        title,
        tr(
            '输入本地目录、docker://<容器名>[:/product] 或 ssh://user@host[:port]:/product（留空直接开始对话）',
            'Enter local directory, docker://<container>[:/product], or ssh://user@host[:port]:/product (blank to finish)',
        ),
    )


def _dynamic_form_copy(form: InlineFormState) -> tuple[str, str]:
    """Resolve built-in inline form title & prompt dynamically so ``/lang`` switches take effect immediately."""
    meta = form.metadata or {}
    if form.kind == 'external_input':
        return external_input_form_copy(meta, fallback_title=form.title, fallback_prompt=form.prompt)
    if form.kind == 'authorize_path':
        return (
            tr('授权读取目录配置', 'Authorized Local Read Directories'),
            tr('允许读取的本地目录（多个路径空格分隔）', 'Local directories allowed for reading (space-separated)'),
        )
    if form.kind == 'goal_input':
        return (
            tr('设定持续研究目标', 'Set Autonomous Research Goal'),
            tr('输入要持续推进并验收的目标描述', 'Describe the target & acceptance goal'),
        )
    if form.kind == 'onboard_model':
        return (
            tr('首启向导 [1/3] · 配置模型端点与协议', 'Onboarding [1/3] · Model Endpoint & Protocol'),
            tr(
                '格式：<base_url> <model_name> [responses|chat_completions|anthropic_messages] [none|env]',
                'Format: <base_url> <model_name> [responses|chat_completions|anthropic_messages] [none|env]',
            ),
        )
    if form.kind == 'onboard_check':
        ep = str(meta.get('endpoint') or '')
        return (
            tr('首启向导 [2/3] · 模型端点流式推理实测', 'Onboarding [2/3] · Live Streaming Inference Probe'),
            tr(
                f'目标端点：{ep} · 按 ↵ 实测并进入下一步（输入 s 或按 Esc 标记未验证并跳过至第 3 步）',
                f'Target: {ep} · Press ↵ to verify & continue (type s or press Esc to skip as unverified)',
            ),
        )
    if form.kind == 'onboard_scope':
        return _onboard_scope_form_copy(meta)
    return form.title, form.prompt


def _render_inline_form(form: InlineFormState, cols: int) -> list[FragmentLine]:
    title, prompt = _dynamic_form_copy(form)
    rows: list[FragmentLine] = [
        [('class:text.muted', '  ' + clip_cells(prompt, cols - 6))],
    ]
    if form.status_line:
        rows.append([('class:work.active', '  ' + clip_cells(form.status_line, cols - 6))])
    if form.error:
        rows.append([('class:state.danger', '  ✕ ' + clip_cells(form.error, cols - 8))])
    if form.kind == 'onboard_check':
        hint = tr(
            '  按 ↵ 实测流式推理并进入第 [3/3] 步（120s 超时）；输入 s 或按 Esc 以“未验证”跳过至第 [3/3] 步',
            '  Press ↵ to run live streaming probe (120s timeout); type s or press Esc to skip as unverified',
        )
    else:
        hint = tr(
            '  在下方单行输入框中输入后按 ↵ 保存；按 Esc 取消并返回聊天（不会退出程序）',
            '  Type below and press ↵ to save; press Esc to cancel and return to chat (never quits)',
        )
    rows.append([('class:text.muted', clip_cells(hint, cols - 4))])
    return _box_frame(
        f'✎ {title}',
        rows,
        cols=cols,
        border_style='class:frame.border.active',
        title_style='class:frame.title',
    )


def _render_resume_picker(deck: CardDeckController, cols: int) -> list[FragmentLine]:
    rows: list[FragmentLine] = []
    start = max(0, deck.resume_index - 5)
    visible_slice = deck.resume_items[start:start + 6]
    for offset, item in enumerate(visible_slice):
        idx = start + offset
        selected = idx == deck.resume_index
        marker = ' ❯ ' if selected else '   '
        title = item.get('title') or tr('未命名会话', 'Untitled session')
        status = item.get('status') or 'idle'
        cid = item.get('conversation_id') or ''
        line = clip_cells(f'{title}  ·  {status}  ({cid})', cols - 8)
        style = 'class:surface.selected' if selected else 'class:text.primary'
        rows.append([(style, marker + line)])
    rows.append([('class:text.muted', tr('  ↑↓ 选择历史会话   ↵ 打开   Esc 取消', '  ↑↓ select session   ↵ open   Esc cancel'))])
    return _box_frame(
        tr(f'📂 打开历史会话（共 {len(deck.resume_items)} 个）', f'📂 Resume Conversation ({len(deck.resume_items)} total)'),
        rows,
        cols=cols,
        border_style='class:frame.border.active',
        title_style='class:frame.title',
    )


def _render_ctrl_c_bar(cols: int, *, has_task: bool) -> list[FragmentLine]:
    actions: FragmentLine = [('class:text.primary', '  ')]
    if has_task:
        actions.append(('class:state.warn', tr('[ P ] 暂停研究   ', '[ P ] Pause research   ')))
    actions.append(('class:state.danger', tr('[ Q / 再按 Ctrl+C ] 安全清理环境并退出   ', '[ Q / Ctrl+C ] Verify cleanup & exit   ')))
    actions.append(('class:work.active', tr('[ Esc ] 继续', '[ Esc ] Resume')))
    return _box_frame(
        tr('⚡ 快捷控制', '⚡ Interrupt Control'),
        [actions],
        cols=cols,
        border_style='class:frame.border.warn',
        title_style='class:frame.title.card',
    )


def _render_hotkey_help(cols: int) -> list[FragmentLine]:
    rows: list[FragmentLine] = [
        [('class:key.cap', '  Ctrl+T '), ('class:key.desc', tr('展开/折叠专家动态     ', 'Toggle expert HUD     ')),
         ('class:key.cap', 'Ctrl+O '), ('class:key.desc', tr('打开全屏详细检视台  ', 'Open Inspector      ')),
         ('class:key.cap', 'Ctrl+G '), ('class:key.desc', tr('外部编辑器编写长文本', 'External $EDITOR'))],
        [('class:key.cap', '  Shift+Tab / Ctrl+↑ '), ('class:key.desc', tr('聚焦上方待确认卡片  ', 'Focus top card deck   ')),
         ('class:key.cap', tr('空框 ↑ ', 'Empty ↑ ')), ('class:key.desc', tr('修改排队消息 / 历史输入', 'Edit queued / history'))],
        [('class:key.cap', '  Esc '), ('class:key.desc', tr('关闭面板 / 停止本次回复 ', 'Close overlay / stop  ')),
         ('class:key.cap', 'Ctrl+C '), ('class:key.desc', tr('暂停研究或安全清理并退出', 'Pause or safe cleanup exit'))],
        [('class:key.cap', tr('  / 命令 ', '  / cmds ')), ('class:key.desc', '/new /resume /goal /inspect /report /config /continue /pause /onboard /lang /stop /exit')],
        [('class:text.muted', tr('  提示：发送以 / 开头的普通文本请用 // 转义 · 按 Esc 或 ? 关闭提示',
                                 '  Tip: prefix literal /-messages with // · Press Esc or ? to dismiss'))],
    ]
    return _box_frame(
        tr('⌨ 快捷键与核心命令', '⌨ Keyboard Shortcuts & Slash Commands'),
        rows,
        cols=cols,
        border_style='class:frame.border.active',
        title_style='class:frame.title',
    )


def _render_cleanup_gate(vm: ResearchViewModel, cols: int) -> list[FragmentLine]:
    total = len(vm.cleanup_items)
    done = sum(1 for item in vm.cleanup_items if item.confirmed)
    title = (
        tr(
            f'🧹 正在安全停止并清理测试环境（已确认 {done}/{total}）',
            f'🧹 Stopping Safely & Verifying Lab Cleanup ({done}/{total} confirmed)',
        )
        if total
        else tr(
            '🧹 正在安全停止并等待环境清理回执',
            '🧹 Stopping Safely & Awaiting Cleanup Receipts',
        )
    )
    rows: list[FragmentLine] = []
    for item in vm.cleanup_items[:5]:
        if item.confirmed:
            rows.append([
                ('class:work.done', f'  ⛨ {item.operation_id}  '),
                ('class:text.primary', clip_cells(item.label, max(16, cols - 34))),
                ('class:work.done', tr('  已收到清理回执', '  Cleanup receipt verified')),
            ])
        else:
            rows.append([
                ('class:state.warn', f'  {vm.spinner} {item.operation_id}  '),
                ('class:text.primary', clip_cells(item.label, max(16, cols - 34))),
                ('class:state.warn', tr('  等待确认回执…', '  Awaiting cleanup receipt…')),
            ])
    if not rows:
        rows.append([('class:state.warn', tr(
            f'  {vm.spinner} 正在等待后台任务退出并核验清理回执…',
            f'  {vm.spinner} Waiting for background workers to drain & verify cleanup receipts…',
        ))])
    if vm.untracked_remote_unknown:
        rows.append([('class:text.muted', tr(
            '  ? 其余未登记的远端进程状态未知（如实保留，不会伪装已清理）',
            '  ? Untracked remote applications remain unknown (kept honest; never fabricated)',
        ))])
    rows.append([('class:text.subtle', tr(
        '  若远端节点失联无响应，再按一次 Ctrl+C 可保留未确认账本并退出本地终端（退出码 1）',
        '  If remote host is unreachable, press Ctrl+C again to detach locally with exit code 1 (preserving ledger)',
    ))])
    return _box_frame(
        title,
        rows,
        cols=cols,
        border_style='class:frame.border.danger',
        title_style='class:frame.title.mode.cleanup',
    )
