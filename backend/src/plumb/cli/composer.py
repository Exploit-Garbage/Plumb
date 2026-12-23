"""Unified draft composer shared across Inline mode and the In-Process Inspector Drawer.

Features:
- Fuzzy slash-command completer for the 9 core commands + @expert mention completer.
- In-place queued-message recall on empty-box Up arrow (replaces F2 / /queue / /edit ID).
- Responsive high-contrast titled frame (rounded box on rows >= 28, single top hairline on < 28).
"""

from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.filters import Condition
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.layout import ConditionalContainer, Float, FloatContainer, HSplit, VSplit, Window
from prompt_toolkit.layout.controls import FormattedTextControl
from prompt_toolkit.layout.menus import CompletionsMenu
from prompt_toolkit.widgets import TextArea

from plumb.cli.chat_commands import COMMANDS
from plumb.cli.markdown_ft import cell_width, clip_cells


def command_candidates(document):
    prefix = document.text_before_cursor
    if (document.text_after_cursor or not prefix.startswith('/') or '/' in prefix[1:]
            or any(char.isspace() for char in prefix)):
        return ()
    needle = prefix[1:].casefold()
    exact = [(cmd, desc) for cmd, desc in COMMANDS.items() if cmd.startswith(prefix)]
    fuzzy = [(cmd, desc) for cmd, desc in COMMANDS.items()
             if not cmd.startswith(prefix) and (needle in cmd[1:].casefold() or needle in desc.casefold())]
    return tuple(exact + fuzzy)


def mention_candidates(document, experts_provider):
    text = document.text_before_cursor
    at = text.rfind('@')
    if at < 0 or (at > 0 and not text[at - 1].isspace()):
        return None, ()
    token = text[at + 1:]
    if any(ch.isspace() for ch in token):
        return None, ()
    needle = token.casefold()
    matches = []
    for agent in experts_provider() or ():
        if agent.get('role') == 'lead':
            continue
        label = agent.get('label') or agent.get('expert_id') or ''
        aid = agent.get('agent_id') or ''
        if not needle or needle in label.casefold() or needle in aid.casefold():
            matches.append((f'@{aid}', f'{label} ({agent.get("status", "")})'))
    return -(len(token) + 1), tuple(matches)


class ComposerCompleter(Completer):
    def __init__(self, experts_provider=lambda: ()):
        self.experts_provider = experts_provider

    def get_completions(self, document, complete_event):
        for command, description in command_candidates(document):
            yield Completion(command, start_position=-len(document.text_before_cursor), display_meta=description)
        start_pos, mentions = mention_candidates(document, self.experts_provider)
        if start_pos is not None:
            for token, description in mentions:
                yield Completion(token, start_position=start_pos, display_meta=description)


# Backwards-compatible alias for any callers importing SlashCompleter.
SlashCompleter = ComposerCompleter


def completion_layout(content):
    return FloatContainer(content=content, floats=[
        Float(xcursor=True, ycursor=True, content=CompletionsMenu(max_height=7, scroll_offset=1))])


class Composer:
    def __init__(self, rows, *, experts_provider=lambda: ()):
        self.rows = rows
        self.experts_provider = experts_provider
        self.context, self.drafts = None, {}
        self.edit_id, self.saved_draft = None, ''
        self.csi_u_enabled = False
        self.area = TextArea(
            height=self._height,
            multiline=True,
            wrap_lines=True,
            prompt=self._prompt,
            history=InMemoryHistory(),
            completer=ComposerCompleter(experts_provider),
            complete_while_typing=True,
            focus_on_click=True,
        )

    def _height(self):
        # Long pastes remain a single draft; viewport caps at 5 lines to keep HUD anchored.
        maximum = max(1, min(5, self.rows() // 4))
        return min(maximum, max(1, self.area.text.count('\n') + 1))

    def _prompt(self):
        if self.edit_id:
            return [('class:state.warn', '✎ 修改 ❯ ')]
        return [('class:work.active', '❯ ')]

    @property
    def is_empty(self) -> bool:
        return self.area.text == ''

    def newline_hint(self) -> str:
        return '⇧↵ 换行' if self.csi_u_enabled else '⌃J 换行'

    def framed_container(self, *, get_mode_pill, get_right_pill, get_cols, is_tall, is_focused=lambda: True):
        """Zero-cost O(1) responsive frame: rounded high-contrast box on >=28 rows, hairline on <28."""
        def _top_border():
            cols = max(32, get_cols())
            mode_label, mode_style = get_mode_pill()
            right_label, right_style = get_right_pill()
            if self.edit_id:
                mode_label, mode_style = '✎ 修改排队消息 · ↵保存 · ⌃K撤回 · Esc取消', 'class:frame.title.card'
            border_style = 'class:frame.border.active' if is_focused() else 'class:frame.border'
            t_str = f' {mode_label} '
            r_str = f' {right_label} ' if right_label else ''
            tall = is_tall()
            left_cap = '╭─' if tall else '──'
            right_cap = '╮' if tall else '─'
            used = 2 + cell_width(t_str) + cell_width(r_str) + 1
            if used > cols:
                t_str = clip_cells(t_str, max(8, cols - 4))
                r_str = ''
                used = 2 + cell_width(t_str) + 1
            fill = '─' * max(0, cols - used)
            out = [(border_style, left_cap), (mode_style, t_str), (border_style, fill)]
            if r_str:
                out.append((right_style, r_str))
            out.append((border_style, right_cap))
            return out

        def _bottom_border():
            cols = max(32, get_cols())
            border_style = 'class:frame.border.active' if is_focused() else 'class:frame.border'
            return [(border_style, '╰' + '─' * (cols - 2) + '╯')]

        tall_filter = Condition(is_tall)
        # Use Window(char='│') so multi-line drafts draw vertical borders on EVERY row (not just row 1)
        left_border = ConditionalContainer(
            Window(width=1, char='│', style=lambda: 'class:frame.border.active' if is_focused() else 'class:frame.border'),
            filter=tall_filter,
        )
        right_border = ConditionalContainer(
            Window(width=1, char='│', style=lambda: 'class:frame.border.active' if is_focused() else 'class:frame.border'),
            filter=tall_filter,
        )
        middle = VSplit([left_border, self.area, right_border])
        return HSplit([
            Window(FormattedTextControl(_top_border), height=1),
            middle,
            ConditionalContainer(Window(FormattedTextControl(_bottom_border), height=1), filter=tall_filter),
        ])

    def sync(self, conversation):
        context = conversation['conversation_id'] if conversation else None
        if context == self.context:
            return
        self.cancel_edit()
        self.drafts[self.context] = self.area.text
        self.area.buffer.reset()
        self.area.text = self.drafts.get(context, '')
        self.context = context

    def edit(self, message):
        if self.edit_id is not None:
            if self.edit_id == message['message_id']:
                return
            raise ValueError('当前正在修改另一条排队消息，请先回车保存或按 Esc 取消。')
        self.saved_draft = self.area.text
        self.edit_id = message['message_id']
        self.area.text = message['text']
        self.area.buffer.cursor_position = len(self.area.text)

    def cancel_edit(self):
        if self.edit_id is None:
            return False
        self.edit_id = None
        self.area.buffer.reset()
        self.area.text, self.saved_draft = self.saved_draft, ''
        return True

    def accepted(self):
        self.area.buffer.append_to_history()
        if not self.cancel_edit():
            self.area.buffer.reset()

    def complete(self):
        buffer = self.area.buffer
        has_cmd = bool(command_candidates(buffer.document))
        pos, mentions = mention_candidates(buffer.document, self.experts_provider)
        if not has_cmd and not (pos is not None and mentions):
            return False
        if buffer.complete_state is not None and buffer.complete_state.completions:
            buffer.complete_next()
        else:
            buffer.start_completion(select_first=True)
        return True

    def escape(self):
        if self.area.buffer.complete_state is not None:
            self.area.buffer.cancel_completion()
            return True
        return self.cancel_edit()

    def select_completion(self):
        state = self.area.buffer.complete_state
        if state is None or state.current_completion is None:
            return False
        comp = state.current_completion
        self.area.buffer.apply_completion(comp)
        self.area.buffer.complete_state = None
        stripped = self.area.text.strip()
        if stripped in COMMANDS:
            # Single-Enter execution for completed slash commands (no wasted double-Enter!)
            return False
        if not self.area.text.endswith(' '):
            self.area.buffer.insert_text(' ')
        return True

