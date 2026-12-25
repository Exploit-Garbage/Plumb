"""Core interactive slash commands (zero F-keys, zero UUID transcription).

Single declarative ``COMMAND_SPECS`` source of truth driving completion menus, command
resolution, argument/destructive tab-completion guards, and typo suggestions.
"""

from __future__ import annotations

from dataclasses import dataclass
import difflib
from typing import Literal

from plumb.cli.i18n import tr


@dataclass(frozen=True, slots=True)
class CommandSpec:
    name: str
    zh: str
    en: str
    primary: bool = True
    takes_arg: bool = False
    destructive: bool = False
    aliases: tuple[str, ...] = ()


COMMAND_SPECS: tuple[CommandSpec, ...] = (
    CommandSpec('/new', '开始新会话', 'Start a new conversation'),
    CommandSpec('/resume', '从列表选择并打开历史会话', 'Pick and resume a previous conversation'),
    CommandSpec('/goal', '设定持续推进并验收的研究目标', 'Set a goal and run until independent verification'),
    CommandSpec(
        '/inspect',
        '打开全屏详细检视台（也可按 Ctrl+O）',
        'Open full-screen Inspector Drawer (or Ctrl+O)',
        takes_arg=True,
        aliases=('/agents', '/experts', '/agent'),
    ),
    CommandSpec('/report', '在检视台查看完整结算与研究报告', 'View settlement & research report in Inspector'),
    CommandSpec(
        '/config',
        '打开目录读取授权配置卡片',
        'Configure authorized local read directories',
        aliases=('/configure',),
    ),
    CommandSpec('/continue', '继续已暂停的研究任务', 'Continue a paused or blocked research task'),
    CommandSpec(
        '/stop',
        '彻底停止当前研究任务并清理环境',
        'Stop the active task and clean up lab resources',
        destructive=True,
    ),
    CommandSpec(
        '/exit',
        '安全清理环境并退出',
        'Verify cleanup receipts and exit safely',
        aliases=('/quit',),
    ),
    # Extended local commands (surfaced as soon as >1 slash char is typed; never leaked to LLM)
    CommandSpec('/pause', '暂停当前研究并核对清理回执', 'Pause active research and verify cleanup receipts', primary=False),
    CommandSpec(
        '/trace',
        '查看专家调用链路与耗时（或打开检视台调用链页）',
        'Inspect expert call graph and recorded timings',
        primary=False,
        takes_arg=True,
    ),
    CommandSpec('/status', '在对话流显示当前四维状态摘要', 'Print a concise 4-way status summary', primary=False),
    CommandSpec('/help', '打开快捷键与命令提示卡片', 'Toggle keyboard shortcuts and slash command help', primary=False),
    CommandSpec(
        '/onboard',
        '打开三步首启配置向导（模型端点 / 连通自检 / 目标范围）',
        'Open 3-step onboarding wizard (model / connectivity / target scope)',
        primary=False,
    ),
    CommandSpec(
        '/lang',
        '切换界面语言（/lang en 或 /lang zh）',
        'Switch interface language (/lang en or /lang zh)',
        primary=False,
        takes_arg=True,
    ),
)

COMMAND_SPEC_BY_NAME: dict[str, CommandSpec] = {spec.name: spec for spec in COMMAND_SPECS}

# Exact 9 primary slash commands surfaced in the bare '/' top-level completion menu.
COMMANDS: dict[str, str] = {spec.name: spec.zh for spec in COMMAND_SPECS if spec.primary}
COMMANDS_EN: dict[str, str] = {spec.name: spec.en for spec in COMMAND_SPECS if spec.primary}

EXTENDED_COMMANDS: dict[str, tuple[str, str]] = {
    spec.name: (spec.zh, spec.en) for spec in COMMAND_SPECS if not spec.primary
}

COMMAND_ALIASES: dict[str, str] = {
    alias: spec.name
    for spec in COMMAND_SPECS
    for alias in spec.aliases
}


def get_command_spec(token: str) -> CommandSpec | None:
    canonical = resolve_slash_command(token)
    return COMMAND_SPEC_BY_NAME.get(canonical) if canonical else None


def localized_commands(*, lang: str | None = None, include_extended: bool = False) -> dict[str, str]:
    use_en = tr('zh', 'en', lang=lang) == 'en'
    return {
        spec.name: (spec.en if use_en else spec.zh)
        for spec in COMMAND_SPECS
        if include_extended or spec.primary
    }


def known_command(text: str) -> bool:
    words = text.split(maxsplit=1)
    return bool(words and words[0] in COMMANDS)


def is_bare_double_slash(text: str) -> bool:
    """Return True when input is bare ``//`` with no message payload after it."""
    return isinstance(text, str) and text.strip() == '//'


def is_slash_input(text: str) -> bool:
    """Return True for any single-``/``-prefixed input so typos/unknown commands NEVER leak to LLM.

    Prefixing with ``//`` escapes a literal leading slash into a normal chat message.
    """
    if not isinstance(text, str):
        return False
    stripped = text.lstrip()
    return stripped.startswith('/') and not stripped.startswith('//')


def escape_slash_for_edit(text: str) -> str:
    """Re-escape a stored leading-``/`` user message as ``//...`` when loading into Composer edit."""
    if isinstance(text, str) and text.startswith('/'):
        return '/' + text
    return text or ''


def unescape_slash_message(text: str) -> str:
    """Unescape leading ``//...`` to ``/...`` before posting an intentional slash-leading message."""
    if not isinstance(text, str):
        return ''
    stripped = text.strip()
    if stripped == '//':
        return ''
    if stripped.startswith('//'):
        return stripped[1:]
    return stripped


def resolve_slash_command(token: str) -> str | None:
    if token in COMMAND_SPEC_BY_NAME:
        return token
    return COMMAND_ALIASES.get(token)


def suggest_slash_command(token: str) -> str | None:
    catalog = list(COMMAND_SPEC_BY_NAME) + list(COMMAND_ALIASES)
    matches = difflib.get_close_matches(token.lower(), catalog, n=1, cutoff=0.55)
    if matches:
        target = matches[0]
        canonical = COMMAND_ALIASES.get(target, target)
        return canonical if canonical == target else f'{target} -> {canonical}'
    return None


class SlashInputError(ValueError):
    """Raised when operator input contains an invalid, unknown, or disallowed slash command."""


@dataclass(frozen=True, slots=True)
class ParsedOperatorInput:
    """Normalized operator input shared across TUI submit, queued edits, and one-shot CLI."""

    kind: Literal['empty', 'command', 'message']
    text: str = ''
    command: str = ''
    raw_command: str = ''
    argument: str = ''


def parse_operator_input(
    raw_text: str,
    *,
    mode: Literal['interactive_submit', 'edit_queued', 'oneshot_cli'] = 'interactive_submit',
) -> ParsedOperatorInput:
    """Single source of truth normalizing slash commands & ``//`` escapes across all CLI entrypoints."""
    text = raw_text if isinstance(raw_text, str) else ''
    stripped = text.strip()
    if not stripped:
        if mode == 'edit_queued':
            raise SlashInputError(tr('编辑内容不能为空。', 'Edited message cannot be empty.'))
        return ParsedOperatorInput(kind='empty', text='')

    if is_bare_double_slash(stripped):
        if mode == 'edit_queued':
            raise SlashInputError(tr(
                '转义消息内容不能为空（示例：//api/v1/login）。',
                'Escaped /-message cannot be empty (example: //api/v1/login).',
            ))
        raise SlashInputError(tr(
            '提示：// 用于转义以 / 开头的普通消息（例如 //api/v1/login）。',
            'Tip: prefix with // to send a literal /-message (e.g. //api/v1/login).',
        ))

    if stripped.startswith('//'):
        return ParsedOperatorInput(kind='message', text=unescape_slash_message(stripped))

    if is_slash_input(stripped):
        if mode == 'edit_queued':
            raise SlashInputError(tr(
                '排队消息编辑不支持斜杠命令；如需发送以 / 开头的普通文本，请使用 // 前缀（例如 //api/v1/login），'
                '或按 Esc 退出编辑后再执行命令。',
                'Queued message editing does not accept slash commands; prefix with // for a literal leading slash '
                '(e.g. //api/v1/login), or press Esc to leave edit mode first.',
            ))
        words = stripped.split(maxsplit=1)
        raw_cmd = words[0]
        argument = words[1].strip() if len(words) > 1 else ''
        canonical = resolve_slash_command(raw_cmd)
        if canonical is None:
            hint = suggest_slash_command(raw_cmd)
            suggestion = tr(f'（你是否想输入 {hint} ？）', f' (did you mean {hint}?)') if hint else ''
            raise SlashInputError(tr(
                f'未知命令 {raw_cmd}{suggestion}；输入 / 查看可用命令，或使用 // 前缀发送以 / 开头的普通消息。',
                f'Unknown command {raw_cmd}{suggestion}; type / to browse commands, or prefix with // to send a literal /-message.',
            ))
        return ParsedOperatorInput(
            kind='command',
            text=stripped,
            command=canonical,
            raw_command=raw_cmd,
            argument=argument,
        )

    return ParsedOperatorInput(kind='message', text=stripped)
