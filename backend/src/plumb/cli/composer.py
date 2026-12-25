"""Unified draft composer shared across Inline mode and the In-Process Inspector Drawer.

Features:
- Fuzzy slash-command completer for the 9 core commands + @expert mention completer.
- In-place queued-message recall on empty-box Up arrow (replaces F2 / /queue / /edit ID).
- Responsive high-contrast titled frame (rounded box on rows >= 28, single top hairline on < 28).
"""

try:
    from prompt_toolkit.completion import Completer, Completion
    from prompt_toolkit.filters import Condition
    from prompt_toolkit.history import InMemoryHistory
    from prompt_toolkit.layout import ConditionalContainer, Float, FloatContainer, HSplit, VSplit, Window
    from prompt_toolkit.layout.controls import FormattedTextControl
    from prompt_toolkit.layout.menus import CompletionsMenu
    from prompt_toolkit.widgets import TextArea
except ImportError:  # pragma: no cover - optional [cli] extra absent in headless unit tests
    Completer = object
    Completion = None
    Condition = None
    InMemoryHistory = None
    ConditionalContainer = Float = FloatContainer = HSplit = VSplit = Window = None
    FormattedTextControl = None
    CompletionsMenu = None
    TextArea = None

from plumb.cli.chat_commands import (
    COMMANDS,
    escape_slash_for_edit,
    get_command_spec,
    localized_commands,
)
from plumb.cli.i18n import tr
from plumb.cli.markdown_ft import cell_width, clip_cells


def command_candidates(document):
    prefix = document.text_before_cursor
    if (document.text_after_cursor or not prefix.startswith('/') or '/' in prefix[1:]
            or any(char.isspace() for char in prefix)):
        return ()
    if prefix == '/':
        return tuple(localized_commands(include_extended=False).items())
    # Once >1 char is typed (e.g. /h, /he, /la, /on, /in, /re), include ALL extended commands
    # and match strictly against command names (prefix first, then command-name substring;
    # NEVER match /stop or /quit via English/Chinese description text!).
    table = localized_commands(include_extended=True)
    prefix_cf = prefix.casefold()
    needle = prefix_cf[1:]
    prefix_matches = [(cmd, desc) for cmd, desc in table.items() if cmd.casefold().startswith(prefix_cf)]
    substring_matches = [
        (cmd, desc) for cmd, desc in table.items()
        if not cmd.casefold().startswith(prefix_cf) and needle in cmd[1:].casefold()
    ]
    return tuple(prefix_matches + substring_matches)


def mention_candidates(document, experts_provider):
    from plumb.cli.expert_projection import _localized_member_name
    from plumb.cli.view_model import expert_status_label

    text = document.text_before_cursor
    at = text.rfind('@')
    if at < 0 or (at > 0 and not text[at - 1].isspace()):
        return None, ()
    token = text[at + 1:]
    if any(ch.isspace() for ch in token):
        return None, ()
    needle = token.casefold()
    agents = list(experts_provider() or ())
    matches = []
    for agent in agents:
        if agent.get('role') == 'lead':
            continue
        display_label = _localized_member_name(agent, agents) or agent.get('label') or agent.get('expert_id') or ''
        raw_label = agent.get('label') or ''
        expert_id = agent.get('expert_id') or ''
        aid = agent.get('agent_id') or ''
        status_label = expert_status_label(str(agent.get('status') or ''))
        if (
            not needle
            or needle in display_label.casefold()
            or needle in raw_label.casefold()
            or needle in expert_id.casefold()
            or needle in aid.casefold()
        ):
            matches.append((f'@{aid}', f'{display_label} ({status_label})'))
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
        self.form_active: bool = False
        self.form_title: str = ''
        self._form_saved_draft: str = ''
        self.csi_u_enabled = False
        not_form_filter = Condition(lambda: not self.form_active) if Condition is not None else True
        # prompt_toolkit.widgets.TextArea.__init__ evaluates ``if multiline:`` directly, so it
        # MUST receive a native ``bool`` (passing a ``Filter``/``Condition`` raises ValueError).
        # Dynamic single-line <-> multi-line toggling lives on ``Buffer.multiline`` and
        # ``Window.wrap_lines``, both of which accept ``FilterOrBool`` natively.
        self.area = TextArea(
            height=self._height,
            multiline=True,
            wrap_lines=True,
            prompt=self._prompt,
            history=InMemoryHistory(),
            completer=ComposerCompleter(experts_provider),
            complete_while_typing=not_form_filter,
            focus_on_click=True,
        )
        if Condition is not None:
            buf = getattr(self.area, 'buffer', None)
            if buf is not None:
                buf.multiline = not_form_filter
            win = getattr(self.area, 'window', None)
            if win is not None:
                win.wrap_lines = not_form_filter

    def _height(self):
        if self.form_active:
            return 1
        # Long pastes remain a single draft; viewport caps at 5 lines to keep HUD anchored.
        maximum = max(1, min(5, self.rows() // 4))
        return min(maximum, max(1, self.area.text.count('\n') + 1))

    def _prompt(self):
        if self.form_active:
            return [('class:state.warn', tr('✎ 填写 ❯ ', '✎ Form ❯ '))]
        if self.edit_id:
            return [('class:state.warn', tr('✎ 修改 ❯ ', '✎ Edit ❯ '))]
        return [('class:work.active', '❯ ')]

    @property
    def is_empty(self) -> bool:
        return self.area.text == ''

    def newline_hint(self) -> str:
        return tr('⇧↵ 换行', '⇧↵ newline') if self.csi_u_enabled else tr('⌃J 换行', '⌃J newline')

    def sanitize_form_paste(self, text: str) -> str:
        """Collapse embedded newlines when pasting into single-line inline form mode."""
        if not self.form_active:
            return text
        if '\r' not in text and '\n' not in text:
            return text
        return ' '.join(text.replace('\r\n', '\n').replace('\r', '\n').split('\n'))

    def begin_form(self, title: str, initial_value: str = '') -> None:
        if not self.form_active:
            self._form_saved_draft = self.area.text
        self.form_active = True
        self.form_title = title
        self.area.buffer.reset()
        self.area.text = self.sanitize_form_paste(initial_value)
        self.area.buffer.cursor_position = len(self.area.text)

    def end_form(self) -> None:
        if not self.form_active:
            return
        self.form_active = False
        self.form_title = ''
        self.area.buffer.reset()
        self.area.text, self._form_saved_draft = self._form_saved_draft, ''
        self.area.buffer.cursor_position = len(self.area.text)

    def framed_container(self, *, get_mode_pill, get_right_pill, get_cols, is_tall, is_focused=lambda: True):
        """Zero-cost O(1) responsive frame: rounded high-contrast box on >=28 rows, hairline on <28."""
        def _top_border():
            cols = max(32, get_cols())
            mode_label, mode_style = get_mode_pill()
            right_label, right_style = get_right_pill()
            if self.form_active:
                mode_label = tr(
                    f'✎ {self.form_title} · ↵提交 · Esc取消恢复草稿',
                    f'✎ {self.form_title} · ↵ submit · Esc cancel',
                )
                mode_style = 'class:frame.title.card'
            elif self.edit_id:
                mode_label = tr(
                    '✎ 修改排队消息 · ↵保存 · ⌃K撤回 · Esc取消',
                    '✎ Edit queued message · ↵ save · ⌃K withdraw · Esc cancel',
                )
                mode_style = 'class:frame.title.card'
            border_style = (
                'class:frame.border.warn' if self.form_active
                else ('class:frame.border.active' if is_focused() else 'class:frame.border')
            )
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
            border_style = (
                'class:frame.border.warn' if self.form_active
                else ('class:frame.border.active' if is_focused() else 'class:frame.border')
            )
            return [(border_style, '╰' + '─' * (cols - 2) + '╯')]

        tall_filter = Condition(is_tall)
        # Use Window(char='│') so multi-line drafts draw vertical borders on EVERY row (not just row 1)
        def _vert_style():
            if self.form_active:
                return 'class:frame.border.warn'
            return 'class:frame.border.active' if is_focused() else 'class:frame.border'

        left_border = ConditionalContainer(
            Window(width=1, char='│', style=_vert_style),
            filter=tall_filter,
        )
        right_border = ConditionalContainer(
            Window(width=1, char='│', style=_vert_style),
            filter=tall_filter,
        )
        middle = VSplit([left_border, self.area, right_border])
        return HSplit([
            Window(FormattedTextControl(_top_border), height=1),
            middle,
            ConditionalContainer(Window(FormattedTextControl(_bottom_border), height=1), filter=tall_filter),
        ])

    def sync(self, conversation, *, carry_live_draft: bool = False):
        context = conversation['conversation_id'] if conversation else None
        if context == self.context:
            return
        if (self.context is None and context is not None) or (carry_live_draft and context is not None):
            old_ctx = self.context
            if old_ctx is None:
                self.drafts.pop(None, None)
            elif carry_live_draft:
                self.drafts[old_ctx] = ''
            elif old_ctx not in self.drafts:
                self.drafts[old_ctx] = ''
            existing = self.drafts.get(context, '')
            if self.form_active:
                if existing and self._form_saved_draft and existing != self._form_saved_draft:
                    self._form_saved_draft = f'{existing}\n{self._form_saved_draft}'
                elif existing and not self._form_saved_draft:
                    self._form_saved_draft = existing
                self.context = context
                return
            if self.edit_id is not None:
                self.cancel_edit()
            live_text = self.area.text
            if not existing:
                # Materialize initial empty context -> first conversation in-place without resetting buffer!
                self.context = context
                return
            if not live_text:
                self.area.buffer.reset()
                self.area.text = existing
                self.area.buffer.cursor_position = len(existing)
            elif live_text != existing:
                merged = f'{existing}\n{live_text}'
                self.area.text = merged
                self.area.buffer.cursor_position = len(merged)
            self.context = context
            return
        if self.form_active:
            self.end_form()
        self.cancel_edit()
        self.drafts[self.context] = self.area.text
        self.area.buffer.reset()
        self.area.text = self.drafts.get(context, '')
        self.context = context

    def edit(self, message):
        if self.edit_id is not None:
            if self.edit_id == message['message_id']:
                return
            raise ValueError(tr(
                '当前正在修改另一条排队消息，请先回车保存或按 Esc 取消。',
                'Already editing another queued message; press Enter to save or Esc to cancel first.',
            ))
        self.saved_draft = self.area.text
        self.edit_id = message['message_id']
        self.area.text = escape_slash_for_edit(message['text'])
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
        if self.form_active:
            return False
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
        spec = get_command_spec(stripped)
        if spec is not None:
            if spec.destructive:
                # Destructive commands (/stop) fill into buffer without single-Enter auto-execution!
                return True
            if spec.takes_arg:
                # Argument-taking commands (/lang, /inspect, /trace) fill trailing space for arguments!
                if not self.area.text.endswith(' '):
                    self.area.buffer.insert_text(' ')
                return True
            # Safe zero-arg commands (/help, /onboard, /report, /resume, etc.) execute cleanly
            return False
        if not self.area.text.endswith(' '):
            self.area.buffer.insert_text(' ')
        return True

