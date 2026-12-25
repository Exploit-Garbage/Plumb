"""A single prompt uses the same message understanding and action path as chat."""

import time

from plumb.cli.chat_commands import SlashInputError, parse_operator_input
from plumb.cli.i18n import tr
from plumb.cli.scrollback import ScrollbackTranscript
from plumb.cli.terminal_chat import ChatController


def run_conversation_prompt(terminal, prompt, criteria=(), *, already_normalized: bool = False):
    if not already_normalized:
        try:
            parsed = parse_operator_input(prompt, mode='oneshot_cli')
        except SlashInputError as error:
            raise ValueError(str(error)) from None
        if parsed.kind == 'command':
            raise ValueError(tr(
                f'命令 {parsed.command} 仅可在交互终端中使用（如需发送以 / 开头的普通消息，请使用 // 前缀）。',
                f'Command {parsed.command} is only available inside interactive mode (prefix with // for literal /-messages).',
            ))
        if parsed.kind == 'empty':
            raise ValueError(tr('Prompt 不能为空。', 'Prompt must not be empty.'))
        prompt = parsed.text
    chat, transcript = ChatController(terminal), ScrollbackTranscript()
    try:
        chat.post(prompt, criteria)
        while True:
            chat.poll()
            _configuration(chat, terminal)
            text = transcript.render(chat.transcript.visible(),
                                     flush=not (chat.working or chat.dialogue.working))
            if text:
                print(text, file=terminal.out, end='', flush=True)
            if _finished(chat):
                failed = chat.conversation.get('response_status') == 'failed'
                return 1 if failed or chat.run_error or chat.action_error or chat.exit_code or chat.authorization_action else 0
            time.sleep(0.1)
    finally:
        terminal.task_id = chat.task_id
        if chat.working or chat.dialogue.working:
            chat.exit(source='terminal_return')
            while not chat.ready_to_exit:
                chat.poll()
                time.sleep(0.05)
        if chat.exit_code:
            print(chat.exit_message, file=terminal.out, flush=True)


def _configuration(chat, terminal):
    if chat.authorization_action and chat.pending is None:
        if not terminal.interactive:
            raise ValueError(tr(
                '执行请求已保存。开始研究前请运行 plumb --configure，或通过 --contract 提供授权配置。',
                'Execution request saved. Run `plumb --configure` or provide `--contract` before starting research.',
            ))
        chat.request_configuration()
    if chat.pending is None:
        return
    if not terminal.interactive:
        raise ValueError(tr(
            '执行请求已保存。开始研究前请运行 plumb --configure，或通过 --contract 提供授权配置。',
            'Execution request saved. Run `plumb --configure` or provide `--contract` before starting research.',
        ))
    chat._configure(terminal.ask(tr('授权读取路径（直接回车使用当前目录）：', 'Authorized read paths (Enter for current directory): ')))


def _finished(chat):
    if chat.working or chat.dialogue.working or chat.requested_run or chat.pending is not None:
        return False
    view = chat.conversation
    failed = chat.dialogue.retry_required and not chat.dialogue.has_fresh_input(view)
    return (failed or view.get('response_status') in ('failed', 'needs_clarification')
            or not view.get('pending_reply'))
