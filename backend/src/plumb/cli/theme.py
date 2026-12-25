"""High-contrast btop/Lazygit-inspired adaptive terminal theme with orthogonal epistemic tokens.

Supports TrueColor (Dark/Light), 256-color, ANSI 16-color, and NO_COLOR graceful degradation.
Strict semantic separation:
- Work-order completion uses high-contrast cyan (never emerald green).
- Heavy emerald green is exclusively reserved for independently verified Goal and Formal Report.
"""

from dataclasses import dataclass
import os
from typing import Mapping


DEPTH_TRUECOLOR = 'truecolor'
DEPTH_256 = '256'
DEPTH_16 = '16'
DEPTH_NONE = 'none'

POLARITY_DARK = 'dark'
POLARITY_LIGHT = 'light'


def detect_color_depth(env: Mapping[str, str] | None = None) -> str:
    """Detect terminal color depth from environment variables."""
    source = os.environ if env is None else env
    if source.get('NO_COLOR') is not None and source.get('NO_COLOR') != '':
        return DEPTH_NONE
    if source.get('PLUMB_NO_COLOR') in ('1', 'true', 'yes'):
        return DEPTH_NONE
    forced = (source.get('PLUMB_COLOR_DEPTH') or '').strip().lower()
    if forced in (DEPTH_TRUECOLOR, DEPTH_256, DEPTH_16, DEPTH_NONE):
        return forced
    colorterm = (source.get('COLORTERM') or '').lower()
    if 'truecolor' in colorterm or '24bit' in colorterm:
        return DEPTH_TRUECOLOR
    term = (source.get('TERM') or '').lower()
    if term == 'dumb':
        return DEPTH_NONE
    if '256color' in term or term.startswith(('xterm-kitty', 'xterm-ghostty', 'wezterm')):
        return DEPTH_TRUECOLOR if term.startswith(('xterm-kitty', 'xterm-ghostty', 'wezterm')) else DEPTH_256
    if source.get('WT_SESSION') or source.get('TERM_PROGRAM') in ('iTerm.app', 'WezTerm', 'vscode', 'ghostty'):
        return DEPTH_TRUECOLOR
    return DEPTH_16


def detect_polarity(env: Mapping[str, str] | None = None) -> str:
    """Detect dark vs light terminal background from COLORFGBG or explicit override."""
    source = os.environ if env is None else env
    forced = (source.get('PLUMB_THEME') or '').strip().lower()
    if forced in (POLARITY_DARK, POLARITY_LIGHT):
        return forced
    colorfgbg = (source.get('COLORFGBG') or '').strip()
    if ';' in colorfgbg:
        bg_token = colorfgbg.rsplit(';', 1)[-1].strip()
        if bg_token.isdigit():
            bg = int(bg_token)
            if bg in (7, 15) or bg >= 248:
                return POLARITY_LIGHT
    return POLARITY_DARK


# Exact semantic style tables keyed by (depth, polarity).
_TRUECOLOR_DARK = {
    'text.primary': '',
    'text.muted': '#8b949e',
    'text.subtle': '#6e7681',
    'brand.banner': 'bold #00e5ff',
    'brand.slogan': 'bold #d0f0ff',
    'brand.rule': '#00b8d4',
    'brand.logo.top': 'bold #e6f7ff',
    'brand.logo.mid': 'bold #40c4ff',
    'brand.logo.bot': 'bold #00e5ff',
    'brand.logo.shadow': '#00838f',
    'brand.logo.core': 'bold #b388ff',
    'frame.border': '#3b4b5c',
    'frame.border.active': '#00e5ff',
    'frame.border.warn': '#ffd740',
    'frame.border.danger': '#ff5252',
    'frame.title': 'bold #0b1017 bg:#00e5ff',
    'frame.title.mode.chat': 'bold #0b1017 bg:#b388ff',
    'frame.title.mode.run': 'bold #0b1017 bg:#00e5ff',
    'frame.title.mode.paused': 'bold #0b1017 bg:#ffd740',
    'frame.title.mode.cleanup': 'bold #ffffff bg:#ff5252',
    'frame.title.card': 'bold #0b1017 bg:#ffd740',
    'role.user.pill': 'bold #0b1017 bg:#b388ff',
    'role.lead.pill': 'bold #0b1017 bg:#40c4ff',
    'role.system.pill': 'bold #0b1017 bg:#8b949e',
    'surface.rule': '#3b4b5c',
    'surface.code': 'bg:#161b22',
    'surface.code.header': 'bold #40c4ff',
    'surface.selected': 'bold #ffffff bg:#1f3a52',
    'md.heading': 'bold #40c4ff',
    'md.bold': 'bold',
    'md.italic': 'italic',
    'md.code.inline': '#79c0ff bg:#161b22',
    'md.quote': '#8b949e',
    'md.link': 'underline #58a6ff',
    'md.keyword': 'bold #ff7b72',
    'md.string': '#a5d6ff',
    'md.comment': 'italic #8b949e',
    'md.number': '#79c0ff',
    'md.function': '#d2a8ff',
    'work.active': 'bold #00e5ff',
    'work.done': '#00e5ff',
    'work.wait': '#8b949e',
    'evidence.obs': '#8b949e',
    'evidence.candidate': 'bold #40c4ff',
    'evidence.confirmed': 'bold #ffab40',
    'verdict.ok': 'bold #00e676',
    'verdict.ok.pill': 'bold #0b1017 bg:#00e676',
    'verdict.pending': '#8b949e',
    'verdict.0day': 'bold #ff9100',
    'verdict.0day.pill': 'bold #0b1017 bg:#ff9100',
    'state.warn': 'bold #ffd740',
    'state.warn.pill': 'bold #0b1017 bg:#ffd740',
    'state.danger': 'bold #ff5252',
    'state.danger.pill': 'bold #ffffff bg:#ff5252',
    'causal.queued': '#ffd740',
    'causal.assessing': '#40c4ff',
    'causal.adopted': 'bold #00e5ff',
    'causal.rejected': '#ff5252',
    'milestone.info': '#00e5ff',
    'milestone.recover': 'bold #00e5ff',
    'milestone.warn': 'bold #ffd740',
    'milestone.danger': 'bold #ff5252',
    'key.cap': 'bold #e6edf3',
    'key.desc': '#8b949e',
    'status': 'bold #00e5ff',
    'hint': '#8b949e',
    'cursor': 'bold #00e5ff',
    'heading': 'bold #00e5ff',
    'completion-menu': 'bg:#161b22 #e6edf3',
    'completion-menu.completion.current': 'bold #0b1017 bg:#00e5ff',
    'completion-menu.meta.completion': 'bg:#161b22 #8b949e',
    'completion-menu.meta.completion.current': 'bold #0b1017 bg:#40c4ff',
}

_TRUECOLOR_LIGHT = {
    **_TRUECOLOR_DARK,
    'text.muted': '#57606a',
    'text.subtle': '#6e7781',
    'brand.banner': 'bold #006c84',
    'brand.slogan': 'bold #004d61',
    'brand.rule': '#00838f',
    'brand.logo.top': 'bold #004d61',
    'brand.logo.mid': 'bold #006994',
    'brand.logo.bot': 'bold #00838f',
    'brand.logo.shadow': '#78909c',
    'brand.logo.core': 'bold #6f42c1',
    'frame.border': '#9aa4b2',
    'frame.border.active': '#0077c2',
    'frame.border.warn': '#b26a00',
    'frame.border.danger': '#cf222e',
    'frame.title': 'bold #ffffff bg:#0077c2',
    'frame.title.mode.chat': 'bold #ffffff bg:#6f42c1',
    'frame.title.mode.run': 'bold #ffffff bg:#0077c2',
    'frame.title.mode.paused': 'bold #ffffff bg:#b26a00',
    'frame.title.mode.cleanup': 'bold #ffffff bg:#cf222e',
    'frame.title.card': 'bold #ffffff bg:#b26a00',
    'role.user.pill': 'bold #ffffff bg:#6f42c1',
    'role.lead.pill': 'bold #ffffff bg:#0969da',
    'role.system.pill': 'bold #ffffff bg:#57606a',
    'surface.rule': '#b6c0cc',
    'surface.code': 'bg:#f0f3f6',
    'surface.code.header': 'bold #0969da',
    'surface.selected': 'bold #000000 bg:#cce5ff',
    'md.heading': 'bold #0969da',
    'md.code.inline': '#0550ae bg:#f0f3f6',
    'md.quote': '#57606a',
    'md.link': 'underline #0969da',
    'md.keyword': 'bold #cf222e',
    'md.string': '#0a3069',
    'md.comment': 'italic #57606a',
    'md.number': '#0550ae',
    'md.function': '#8250df',
    'work.active': 'bold #007791',
    'work.done': '#007791',
    'work.wait': '#57606a',
    'evidence.obs': '#57606a',
    'evidence.candidate': 'bold #0969da',
    'evidence.confirmed': 'bold #bc4c00',
    'verdict.ok': 'bold #1a7f37',
    'verdict.ok.pill': 'bold #ffffff bg:#1a7f37',
    'verdict.pending': '#57606a',
    'verdict.0day': 'bold #bc4c00',
    'verdict.0day.pill': 'bold #ffffff bg:#bc4c00',
    'state.warn': 'bold #9a6700',
    'state.warn.pill': 'bold #ffffff bg:#9a6700',
    'state.danger': 'bold #cf222e',
    'state.danger.pill': 'bold #ffffff bg:#cf222e',
    'causal.queued': '#9a6700',
    'causal.assessing': '#0969da',
    'causal.adopted': 'bold #007791',
    'causal.rejected': '#cf222e',
    'milestone.info': '#007791',
    'milestone.recover': 'bold #007791',
    'milestone.warn': 'bold #9a6700',
    'milestone.danger': 'bold #cf222e',
    'key.cap': 'bold #1f2328',
    'key.desc': '#57606a',
    'status': 'bold #007791',
    'hint': '#57606a',
    'cursor': 'bold #007791',
    'heading': 'bold #007791',
    'completion-menu': 'bg:#f0f3f6 #1f2328',
    'completion-menu.completion.current': 'bold #ffffff bg:#0969da',
    'completion-menu.meta.completion': 'bg:#f0f3f6 #57606a',
    'completion-menu.meta.completion.current': 'bold #ffffff bg:#0550ae',
}

_ANSI_256_DARK = {
    **_TRUECOLOR_DARK,
    'text.muted': '#8a8a8a',
    'text.subtle': '#6c6c6c',
    'brand.banner': 'bold #00d7ff',
    'brand.slogan': 'bold #d7ffff',
    'brand.rule': '#00afd7',
    'brand.logo.top': 'bold #ffffff',
    'brand.logo.mid': 'bold #5fafff',
    'brand.logo.bot': 'bold #00d7ff',
    'brand.logo.shadow': '#0087af',
    'brand.logo.core': 'bold #af87ff',
    'frame.border': '#585858',
    'frame.border.active': '#00d7ff',
    'frame.border.warn': '#ffd700',
    'frame.border.danger': '#ff5f5f',
    'frame.title': 'bold #000000 bg:#00d7ff',
    'frame.title.mode.chat': 'bold #000000 bg:#af87ff',
    'frame.title.mode.run': 'bold #000000 bg:#00d7ff',
    'frame.title.mode.paused': 'bold #000000 bg:#ffd700',
    'frame.title.mode.cleanup': 'bold #ffffff bg:#ff0000',
    'frame.title.card': 'bold #000000 bg:#ffd700',
    'role.user.pill': 'bold #000000 bg:#af87ff',
    'role.lead.pill': 'bold #000000 bg:#5fafff',
    'role.system.pill': 'bold #000000 bg:#8a8a8a',
    'surface.rule': '#585858',
    'surface.code': 'bg:#262626',
    'surface.code.header': 'bold #5fafff',
    'surface.selected': 'bold #ffffff bg:#005f87',
    'md.heading': 'bold #5fafff',
    'md.code.inline': '#87d7ff bg:#262626',
    'md.quote': '#8a8a8a',
    'md.link': 'underline #5fafff',
    'md.keyword': 'bold #ff5f5f',
    'md.string': '#afd7ff',
    'md.comment': 'italic #8a8a8a',
    'md.number': '#87d7ff',
    'md.function': '#d7afff',
    'work.active': 'bold #00d7ff',
    'work.done': '#00d7ff',
    'work.wait': '#8a8a8a',
    'evidence.obs': '#8a8a8a',
    'evidence.candidate': 'bold #5fafff',
    'evidence.confirmed': 'bold #ffaf5f',
    'verdict.ok': 'bold #00ff87',
    'verdict.ok.pill': 'bold #000000 bg:#00ff87',
    'verdict.pending': '#8a8a8a',
    'verdict.0day': 'bold #ff8700',
    'verdict.0day.pill': 'bold #000000 bg:#ff8700',
    'state.warn': 'bold #ffd700',
    'state.warn.pill': 'bold #000000 bg:#ffd700',
    'state.danger': 'bold #ff5f5f',
    'state.danger.pill': 'bold #ffffff bg:#ff0000',
    'causal.queued': '#ffd700',
    'causal.assessing': '#5fafff',
    'causal.adopted': 'bold #00d7ff',
    'causal.rejected': '#ff5f5f',
    'milestone.info': '#00d7ff',
    'milestone.recover': 'bold #00d7ff',
    'milestone.warn': 'bold #ffd700',
    'milestone.danger': 'bold #ff5f5f',
    'key.cap': 'bold #eeeeee',
    'key.desc': '#8a8a8a',
    'status': 'bold #00d7ff',
    'hint': '#8a8a8a',
    'cursor': 'bold #00d7ff',
    'heading': 'bold #00d7ff',
    'completion-menu': 'bg:#262626 #eeeeee',
    'completion-menu.completion.current': 'bold #000000 bg:#00d7ff',
    'completion-menu.meta.completion': 'bg:#262626 #8a8a8a',
    'completion-menu.meta.completion.current': 'bold #000000 bg:#5fafff',
}

_ANSI_256_LIGHT = {
    **_ANSI_256_DARK,
    'text.muted': '#626262',
    'text.subtle': '#767676',
    'brand.slogan': 'bold #005f87',
    'brand.logo.top': 'bold #005f87',
    'brand.logo.mid': 'bold #0087af',
    'brand.logo.bot': 'bold #00afd7',
    'brand.logo.shadow': '#8a8a8a',
    'brand.logo.core': 'bold #5f00af',
    'frame.border': '#a8a8a8',
    'surface.rule': '#a8a8a8',
    'surface.code': 'bg:#eeeeee',
    'surface.selected': 'bold #000000 bg:#afd7ff',
    'md.code.inline': '#005faf bg:#eeeeee',
    'work.active': 'bold #0087af',
    'work.done': '#0087af',
    'verdict.ok': 'bold #008700',
    'verdict.ok.pill': 'bold #ffffff bg:#008700',
    'verdict.0day': 'bold #d75f00',
    'verdict.0day.pill': 'bold #ffffff bg:#d75f00',
    'state.warn': 'bold #af8700',
    'state.warn.pill': 'bold #ffffff bg:#af8700',
    'state.danger': 'bold #d70000',
    'state.danger.pill': 'bold #ffffff bg:#d70000',
    'key.cap': 'bold #262626',
    'key.desc': '#626262',
    'completion-menu': 'bg:#eeeeee #262626',
    'completion-menu.completion.current': 'bold #ffffff bg:#005fd7',
    'completion-menu.meta.completion': 'bg:#eeeeee #626262',
    'completion-menu.meta.completion.current': 'bold #ffffff bg:#005faf',
}

_ANSI_16 = {
    'text.primary': '',
    'text.muted': 'fg:ansibrightblack',
    'text.subtle': 'fg:ansibrightblack',
    'brand.banner': 'bold fg:ansicyan',
    'brand.slogan': 'bold fg:ansiwhite',
    'brand.rule': 'fg:ansicyan',
    'brand.logo.top': 'bold fg:ansiwhite',
    'brand.logo.mid': 'bold fg:ansibrightcyan',
    'brand.logo.bot': 'bold fg:ansicyan',
    'brand.logo.shadow': 'fg:ansibrightblack',
    'brand.logo.core': 'bold fg:ansimagenta',
    'frame.border': 'fg:ansibrightblack',
    'frame.border.active': 'bold fg:ansicyan',
    'frame.border.warn': 'bold fg:ansiyellow',
    'frame.border.danger': 'bold fg:ansired',
    'frame.title': 'reverse bold fg:ansicyan',
    'frame.title.mode.chat': 'reverse bold fg:ansimagenta',
    'frame.title.mode.run': 'reverse bold fg:ansicyan',
    'frame.title.mode.paused': 'reverse bold fg:ansiyellow',
    'frame.title.mode.cleanup': 'reverse bold fg:ansired',
    'frame.title.card': 'reverse bold fg:ansiyellow',
    'role.user.pill': 'reverse bold fg:ansimagenta',
    'role.lead.pill': 'reverse bold fg:ansibrightblue',
    'role.system.pill': 'reverse bold fg:ansibrightblack',
    'surface.rule': 'fg:ansibrightblack',
    'surface.code': '',
    'surface.code.header': 'bold fg:ansibrightblue',
    'surface.selected': 'reverse bold',
    'md.heading': 'bold fg:ansibrightblue',
    'md.bold': 'bold',
    'md.italic': 'italic',
    'md.code.inline': 'bold fg:ansicyan',
    'md.quote': 'fg:ansibrightblack',
    'md.link': 'underline fg:ansibrightblue',
    'md.keyword': 'bold fg:ansired',
    'md.string': 'fg:ansicyan',
    'md.comment': 'fg:ansibrightblack',
    'md.number': 'fg:ansibrightblue',
    'md.function': 'fg:ansimagenta',
    'work.active': 'bold fg:ansicyan',
    'work.done': 'fg:ansicyan',
    'work.wait': 'fg:ansibrightblack',
    'evidence.obs': 'fg:ansibrightblack',
    'evidence.candidate': 'bold fg:ansibrightblue',
    'evidence.confirmed': 'bold fg:ansiyellow',
    'verdict.ok': 'bold fg:ansigreen',
    'verdict.ok.pill': 'reverse bold fg:ansigreen',
    'verdict.pending': 'fg:ansibrightblack',
    'verdict.0day': 'bold fg:ansiyellow',
    'verdict.0day.pill': 'reverse bold fg:ansiyellow',
    'state.warn': 'bold fg:ansiyellow',
    'state.warn.pill': 'reverse bold fg:ansiyellow',
    'state.danger': 'bold fg:ansired',
    'state.danger.pill': 'reverse bold fg:ansired',
    'causal.queued': 'fg:ansiyellow',
    'causal.assessing': 'fg:ansibrightblue',
    'causal.adopted': 'bold fg:ansicyan',
    'causal.rejected': 'fg:ansired',
    'milestone.info': 'fg:ansicyan',
    'milestone.recover': 'bold fg:ansicyan',
    'milestone.warn': 'bold fg:ansiyellow',
    'milestone.danger': 'bold fg:ansired',
    'key.cap': 'bold',
    'key.desc': 'fg:ansibrightblack',
    'status': 'bold fg:ansicyan',
    'hint': 'fg:ansibrightblack',
    'cursor': 'bold fg:ansicyan',
    'heading': 'bold fg:ansicyan',
    'completion-menu': 'reverse',
    'completion-menu.completion.current': 'bold fg:ansicyan',
    'completion-menu.meta.completion': 'fg:ansibrightblack',
    'completion-menu.meta.completion.current': 'bold fg:ansibrightblue',
}

_NO_COLOR = {
    key: ('bold' if ('bold' in val or 'pill' in key or 'heading' in key or 'ok' in key or '0day' in key)
          else 'reverse' if key in ('surface.selected', 'completion-menu.completion.current')
          else '')
    for key, val in _ANSI_16.items()
}


@dataclass(frozen=True, slots=True)
class ThemePalette:
    depth: str
    polarity: str
    tokens: Mapping[str, str]

    def style_dict(self) -> dict[str, str]:
        return dict(self.tokens)

    def pt_style(self):
        from prompt_toolkit.styles import Style

        return Style.from_dict(self.style_dict())

    def pt_color_depth(self):
        from prompt_toolkit.output.color_depth import ColorDepth

        mapping = {
            DEPTH_TRUECOLOR: ColorDepth.DEPTH_24_BIT,
            DEPTH_256: ColorDepth.DEPTH_8_BIT,
            DEPTH_16: ColorDepth.DEPTH_4_BIT,
            DEPTH_NONE: ColorDepth.DEPTH_1_BIT,
        }
        return mapping.get(self.depth, ColorDepth.DEPTH_8_BIT)

    def token(self, name: str) -> str:
        return self.tokens.get(name, '')


def build_theme(
    *,
    depth: str | None = None,
    polarity: str | None = None,
    env: Mapping[str, str] | None = None,
) -> ThemePalette:
    resolved_depth = depth or detect_color_depth(env)
    resolved_polarity = polarity or detect_polarity(env)
    if resolved_depth == DEPTH_NONE:
        table = _NO_COLOR
    elif resolved_depth == DEPTH_16:
        table = _ANSI_16
    elif resolved_depth == DEPTH_256:
        table = _ANSI_256_LIGHT if resolved_polarity == POLARITY_LIGHT else _ANSI_256_DARK
    else:
        table = _TRUECOLOR_LIGHT if resolved_polarity == POLARITY_LIGHT else _TRUECOLOR_DARK
    return ThemePalette(depth=resolved_depth, polarity=resolved_polarity, tokens=dict(table))
