"""Prompt and REPL entrypoints over the existing service, with reusable operator settings."""

import argparse
from dataclasses import replace
import os
from pathlib import Path
import sys
import threading
import time

from plumb.cli.chat_commands import SlashInputError, parse_operator_input
from plumb.cli.i18n import (
    BRAND_SLOGAN,
    configure_cli_lang,
    configure_tty_locale,
    configure_workspace_lang,
    current_lang,
    normalize_lang,
    restore_lang_state,
    set_lang,
    snapshot_lang_state,
    tr,
)
from plumb.cli.terminal_settings import configure, load_settings
from plumb.contracts.workflow_profiles import WORKFLOW_PROFILE_CHOICES, normalize_workflow_profile
from plumb.runtime_env import scoped_runtime_env

_PREFIX_VALUE_OPTIONS = frozenset({
    '--workspace',
    '--product',
    '--lang',
    '--profile',
    '--workflow-profile',
    '--expert',
    '--transport',
    '--from-task',
    '--from-expert',
})


def _find_first_positional(argv: list[str]) -> str | None:
    """Locate the first non-option token before subcommand-specific flags are inspected.

    Skipping only known leading global options prevents ``argparse.parse_known_args`` from
    consuming subcommand flags such as ``executor check --profile all``.
    """
    idx = 0
    total = len(argv)
    while idx < total:
        token = argv[idx]
        if token == '--':
            return argv[idx + 1] if idx + 1 < total else None
        if token.startswith('-'):
            flag, sep, _val = token.partition('=')
            if flag in _PREFIX_VALUE_OPTIONS:
                idx += 1 if sep else 2
                continue
            return None
        return token
    return None


def prompt_arguments(argv, commands, *, input_stream):
    first_pos = _find_first_positional(argv)
    if first_pos is not None and first_pos in commands and first_pos != 'chat':
        # Never pre-parse subcommand-owned options (e.g. ``executor check --profile all``).
        return None
    prefix = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    prefix.add_argument('--workspace')
    prefix.add_argument('--product')
    prefix.add_argument('--lang', choices=('en', 'zh'))
    prefix.add_argument('--profile', '--workflow-profile', dest='workflow_profile', choices=WORKFLOW_PROFILE_CHOICES)
    prefix.add_argument('--expert')
    prefix.add_argument('--transport', choices=('exec', 'app-server'))
    prefix.add_argument('--from-task')
    prefix.add_argument('--from-expert')
    known, remaining = prefix.parse_known_args(argv)
    global_args = [
        part
        for key, flag in (
            ('workspace', '--workspace'),
            ('product', '--product'),
            ('lang', '--lang'),
            ('workflow_profile', '--profile'),
            ('expert', '--expert'),
            ('transport', '--transport'),
            ('from_task', '--from-task'),
            ('from_expert', '--from-expert'),
        )
        if getattr(known, key) is not None
        for part in (flag, getattr(known, key))
    ]
    if not remaining:
        # Preserve an incomplete single-expert invocation for the terminal parser so it can
        # report the actionable ``--expert needs prompt`` error in non-interactive shells.
        return global_args if input_stream.isatty() or known.expert is not None else None
    first = remaining[0]
    if first in ('remote-nodes', 'register-remote-node', 'revoke-remote-node'):
        if known.lang is not None or known.workspace is not None:
            configure_cli_lang(
                explicit_lang=known.lang,
                workspace=known.workspace,
                is_tty=bool(snapshot_lang_state()[2]),
            )
        prefix.error(tr(
            f'{first} 已移除；请在 plumb.json 中配置 compute 节点，由本地 Plumb 通过 SSH 执行研究。',
            f'{first} has been removed; configure compute nodes in plumb.json for local Plumb SSH execution.',
        ))
    if first == 'chat':
        return [*global_args, *remaining[1:]]
    if first == 'debug' and len(remaining) > 1 and remaining[1] == 'expert':
        return [*global_args, *remaining[2:]]
    if first.partition('=')[0] in ('--prompt', '--contract', '--configure', '--goal', '--acceptance'):
        return [*global_args, *remaining]
    if not first.startswith('-') and first not in commands:
        return [*global_args, *remaining]
    return None


def _parser():
    parser = argparse.ArgumentParser(
        prog='plumb',
        description=f'Plumb interactive workbench — {BRAND_SLOGAN}',
    )
    parser.add_argument('--workspace', default=os.environ.get('PLUMB_WORKSPACE'))
    parser.add_argument('--product', default=os.environ.get('PLUMB_PRODUCT', 'default'))
    parser.add_argument('--lang', choices=('en', 'zh'), default=None,
                        help='Interface language (en or zh; overrides $PLUMB_LANG).')
    parser.add_argument('--profile', '--workflow-profile', dest='workflow_profile',
                        choices=WORKFLOW_PROFILE_CHOICES, default=None,
                        help='Workflow profile for new research tasks.')
    parser.add_argument('--expert', help='Run one selected expert without the Conductor.')
    parser.add_argument('--transport', choices=('exec', 'app-server'), default=None,
                        help='Codex transport for this invocation.')
    parser.add_argument('--from-task', help='Import one accepted delivery from an existing task.')
    parser.add_argument('--from-expert', help='Source expert whose accepted delivery is imported.')
    parser.add_argument('--contract', help='Existing terminal task config JSON (ignores embedded credentials).')
    parser.add_argument('--configure', action='store_true', help='Configure authorized target scope for new tasks.')
    parser.add_argument('--prompt', dest='explicit_prompt', help='Send a single conversation prompt.')
    parser.add_argument('--goal', nargs='?', const='', help='Drive an objective until independent Goal verification.')
    parser.add_argument('--acceptance', action='append', default=[], help='Explicit Goal acceptance criterion (repeatable).')
    parser.add_argument('prompt', nargs='*', help='Initial prompt; omit to launch the interactive TUI.')
    return parser


def _reader(input_stream, out):
    def ask(label):
        if input_stream is sys.stdin and out is sys.stdout:
            return input(label)
        print(label, end='', file=out, flush=True)
        line = input_stream.readline()
        if not line:
            raise EOFError
        return line.rstrip('\r\n')
    return ask


@scoped_runtime_env()
def terminal_main(argv, *, service_factory, out, input_stream):
    prev_lang_state = snapshot_lang_state()
    try:
        args = _parser().parse_args(argv)
        if getattr(args, 'workflow_profile', None):
            args.workflow_profile = normalize_workflow_profile(args.workflow_profile)
        resolved_ws = str(Path(args.workspace or Path.cwd() / '.plumb').expanduser().resolve())
        configure_cli_lang(
            explicit_lang=getattr(args, 'lang', None),
            workspace=resolved_ws,
            is_tty=bool(getattr(out, 'isatty', lambda: False)()),
        )
        try:
            if args.explicit_prompt is not None and args.prompt:
                raise ValueError(tr('请只提供一个 prompt。', 'Please provide only one prompt.'))
            args.workspace = resolved_ws
            args.executor_transport = args.transport or 'exec'
            terminal = Terminal(args, service_factory, out, input_stream)
            try:
                return _terminal_command(args, terminal)
            finally:
                wait_shutdown = not getattr(terminal, '_force_detached_exit', False)
                terminal.shutdown_service(wait=wait_shutdown)
        except (EOFError, KeyboardInterrupt):
            print(tr('\n终端调用已中断。', '\nTerminal invocation interrupted.'), file=out, flush=True)
            return 130
        except Exception as error:  # The terminal boundary keeps failures visible without a traceback.
            print(tr(f'错误：{error}', f'Error: {error}'), file=out, flush=True)
            return 1
    finally:
        restore_lang_state(prev_lang_state)


def _handle_oneshot_slash_command(parsed, args, terminal) -> int:
    if parsed.command == '/goal':
        if args.expert:
            raise ValueError(tr('--expert 不能与 /goal 混用。', '--expert cannot be combined with /goal.'))
        goal_text = parsed.argument
        if goal_text:
            goal_parsed = parse_operator_input(goal_text, mode='edit_queued')
            goal_text = goal_parsed.text
        return terminal.goal(goal_text, acceptance=args.acceptance, already_normalized=True)
    if args.acceptance:
        raise ValueError(tr('--acceptance 只能与 /goal 或 --goal 一起使用。', '--acceptance can only be used with /goal or --goal.'))
    if parsed.command == '/help':
        from plumb.cli.terminal_chat import help_text

        print(help_text(), file=terminal.out, flush=True)
        return 0
    if parsed.command == '/exit':
        return 0
    if parsed.command == '/lang':
        arg = parsed.argument.strip()
        if not arg:
            active = current_lang()
            print(tr(
                f'当前界面语言：{active}（输入 --lang en 或 --lang zh 切换）。',
                f'Current interface language: {active} (use --lang en or --lang zh to switch).',
            ), file=terminal.out, flush=True)
            return 0
        norm = normalize_lang(arg)
        if norm not in ('en', 'zh'):
            raise ValueError(tr('语言仅支持 en 或 zh。', 'Supported languages are en or zh.'))
        set_lang(norm)
        print(tr('界面语言已切换为简体中文（zh）。', 'Interface language switched to English (en).'),
              file=terminal.out, flush=True)
        return 0
    if parsed.command == '/status':
        if parsed.argument:
            from plumb.cli.terminal_render import status_text

            print(status_text(terminal._service().status(parsed.argument)), file=terminal.out, flush=True)
            return 0
        print(tr(
            '单次命令行模式未绑定会话；请使用 `plumb status <task_id>` 或直接运行 `plumb` 进入交互终端。',
            'One-shot CLI has no bound session; use `plumb status <task_id>` or run `plumb` for interactive mode.',
        ), file=terminal.out, flush=True)
        return 0
    raise ValueError(tr(
        f'命令 {parsed.command} 仅可在交互终端中使用；请直接运行 plumb 进入交互模式（如需发送以 / 开头的普通消息，请使用 // 前缀）。',
        f'Command {parsed.command} is only available inside interactive mode; run `plumb` directly (or prefix with // to send a literal /-message).',
    ))


def _terminal_command(args, terminal):
    if args.configure:
        terminal.configure()
    if args.goal is not None:
        if args.expert:
            raise ValueError(tr('--expert 只能用于单专家调试 prompt。', '--expert can only be used with a single-expert debug prompt.'))
        if args.explicit_prompt is not None or args.prompt:
            raise ValueError(tr('请只提供一个目标。', 'Please provide only one goal.'))
        goal_arg = args.goal
        if goal_arg.strip():
            try:
                parsed_goal = parse_operator_input(goal_arg, mode='oneshot_cli')
            except SlashInputError as error:
                raise ValueError(str(error)) from None
            if parsed_goal.kind == 'command':
                raise ValueError(tr(
                    f'--goal 参数不接受斜杠命令 {parsed_goal.raw_command}；如需以 / 开头的目标文本，请使用 // 前缀。',
                    f'--goal does not accept slash command {parsed_goal.raw_command}; prefix with // for a literal leading slash.',
                ))
            goal_arg = parsed_goal.text
        return terminal.goal(goal_arg, acceptance=args.acceptance, already_normalized=True)
    prompt = args.explicit_prompt if args.explicit_prompt is not None else ' '.join(args.prompt)
    if prompt.strip():
        try:
            parsed = parse_operator_input(prompt, mode='oneshot_cli')
        except SlashInputError as error:
            raise ValueError(str(error)) from None
        if parsed.kind == 'command':
            return _handle_oneshot_slash_command(parsed, args, terminal)
        prompt = parsed.text
        if args.acceptance:
            raise ValueError(tr('--acceptance 只能与 /goal 或 --goal 一起使用。', '--acceptance can only be used with /goal or --goal.'))
        if args.expert:
            return terminal.run_debug(args.expert, prompt,
                                      from_task=args.from_task, from_expert=args.from_expert)
        return terminal.run(prompt, already_normalized=True)
    if args.acceptance:
        raise ValueError(tr('--acceptance 只能与 /goal 或 --goal 一起使用。', '--acceptance can only be used with /goal or --goal.'))
    if args.expert:
        raise ValueError(tr('--expert 需要同时提供 prompt。', '--expert requires a prompt.'))
    if args.explicit_prompt is not None or args.prompt:
        raise ValueError(tr('Prompt 不能为空。', 'Prompt must not be empty.'))
    return 0 if args.configure else terminal.interact()


class Terminal:
    def __init__(self, args, factory, out, input_stream):
        self.args, self.factory, self.out = args, factory, out
        self.ask = _reader(input_stream, out)
        self.input_stream = input_stream
        self.interactive = input_stream.isatty()
        self.profile = Path(args.workspace) / 'terminal.json'
        selected = Path(args.contract).expanduser() if args.contract else self.profile
        self.settings = load_settings(selected) if args.contract or selected.exists() else None
        if not args.contract:
            from plumb.runtime_boot import terminal_defaults

            self.settings = terminal_defaults(args.workspace) or self.settings
        self._service_lock = threading.RLock()
        explicit_wp = self.effective_workflow_profile(
            self.settings.workflow_profile if self.settings is not None else '',
        )
        if explicit_wp and self.settings is not None and self.settings.workflow_profile != explicit_wp:
            self.settings = replace(self.settings, workflow_profile=explicit_wp)
        self.service = None
        self.task_id = None
        self._logo_printed = False

    def effective_workflow_profile(self, current_wp: str = '') -> str:
        """Resolve effective workflow profile: explicit CLI ``--profile`` > existing setting > env."""
        raw_cli = (getattr(self.args, 'workflow_profile', None) or '').strip()
        if raw_cli:
            return normalize_workflow_profile(raw_cli)
        cleaned_current = (current_wp or '').strip()
        if cleaned_current:
            return normalize_workflow_profile(cleaned_current)
        raw_env = (os.environ.get('PLUMB_WORKFLOW_PROFILE') or '').strip()
        if raw_env:
            return normalize_workflow_profile(raw_env)
        return ''

    def _print_tty_logo_once(self):
        if self._logo_printed or not getattr(self.out, 'isatty', lambda: False)():
            return
        self._logo_printed = True
        import shutil
        from plumb.cli.sync_renderer import format_ansi_startup_logo

        cols = shutil.get_terminal_size((80, 24)).columns
        print(
            format_ansi_startup_logo(width=cols, include_sqlite_advisory=True),
            file=self.out,
            flush=True,
        )

    def configure(self, *, goal_mode=False):
        if not self.interactive:
            raise ValueError(tr(
                '首次使用请在终端运行 plumb --configure，或通过 --contract 提供配置。',
                'For first-time setup, run `plumb --configure` in a TTY or pass `--contract`.',
            ))
        self._print_tty_logo_once()
        default_wp = self.effective_workflow_profile(
            self.settings.workflow_profile if self.settings is not None else '',
        )
        self.settings = configure(
            self.profile,
            ask=self.ask,
            out=self.out,
            current=self.settings,
            goal_mode=goal_mode,
            default_workflow_profile=default_wp,
        )

    def _service(self):
        svc = self.service
        if svc is not None:
            return svc
        with self._service_lock:
            if self.service is None:
                Path(self.args.workspace).mkdir(parents=True, exist_ok=True)
                self.service = self.factory(self.args)
            return self.service

    def reset_service_if_idle(self) -> None:
        with self._service_lock:
            svc = self.service
            self.service = None
        if svc is not None:
            try:
                svc.shutdown_worker()
            except Exception:
                pass

    def shutdown_service(self, *, wait: bool = True) -> None:
        with self._service_lock:
            svc = self.service
        if svc is not None:
            svc.shutdown_worker(wait=wait)

    def run(self, prompt, *, goal_criteria=(), already_normalized: bool = False):
        from plumb.cli.conversation_runner import run_conversation_prompt

        if not prompt.strip():
            raise ValueError(tr('Prompt 不能为空。', 'Prompt must not be empty.'))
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
            prompt = parsed.text
        self._print_tty_logo_once()
        print(tr(
            f'工作区：{self.args.workspace} | 产品：{self.args.product}',
            f'Workspace: {self.args.workspace} | Product: {self.args.product}',
        ), file=self.out, flush=True)
        return run_conversation_prompt(self, prompt, goal_criteria, already_normalized=True)

    def run_debug(self, expert_id, prompt, *, from_task=None, from_expert=None):
        if not expert_id.strip():
            raise ValueError(tr('--expert 不能为空。', '--expert must not be empty.'))
        if not prompt.strip():
            raise ValueError(tr('单专家调试 prompt 不能为空。', 'Single-expert debug prompt must not be empty.'))
        self._print_tty_logo_once()
        if self.settings is None:
            self.configure()
        print(tr(
            f'单专家调试：{expert_id} | 工作区：{self.args.workspace} | 产品：{self.args.product}',
            f'Single-expert debug: {expert_id} | Workspace: {self.args.workspace} | Product: {self.args.product}',
        ), file=self.out, flush=True)
        from plumb.cli.terminal_runner import run_debug_prompt

        result = run_debug_prompt(self._service(), expert_id, prompt, self.settings,
                                  out=self.out,
                                  report_dir=Path(self.args.workspace) / 'terminal-reports',
                                  from_task=from_task, from_expert=from_expert)
        self.task_id = result['task_id']
        return result['exit_code']

    def goal(self, prompt, *, acceptance=(), already_normalized: bool = False):
        self._print_tty_logo_once()
        if not prompt.strip():
            if not self.interactive:
                raise ValueError(tr('请提供 /goal 的目标。', 'Please provide a goal for /goal.'))
            prompt = self.ask(tr('目标与期望结果：', 'Goal & expected outcome: ')).strip()
            already_normalized = False
        if not prompt:
            raise ValueError(tr('目标不能为空。', 'Goal must not be empty.'))
        if not already_normalized:
            try:
                parsed = parse_operator_input(prompt, mode='oneshot_cli')
            except SlashInputError as error:
                raise ValueError(str(error)) from None
            if parsed.kind == 'command':
                raise ValueError(tr(
                    f'/goal 参数不接受斜杠命令 {parsed.raw_command}；请使用 // 前缀输入以 / 开头的目标文本。',
                    f'/goal does not accept slash command {parsed.raw_command}; prefix with // for a literal leading slash.',
                ))
            prompt = parsed.text
        criteria = tuple(acceptance) or (prompt,)
        print(
            tr(
                'Goal 模式：持续推进直到验收；单次调用 Ctrl-C 暂停清理后返回。验收标准：',
                'Goal mode: runs until independent Goal verification; Ctrl-C pauses and verifies cleanup. Criteria:',
            ),
            file=self.out, flush=True,
        )
        for item in criteria:
            print(f'  - {item}', file=self.out, flush=True)
        return self.run(prompt, goal_criteria=criteria, already_normalized=True)

    def interact(self):
        from plumb.cli.scrollback import display_text
        from plumb.cli.terminal_diagnostics import TerminalDiagnostics

        diagnostics = TerminalDiagnostics(self.args.workspace)
        try:
            with diagnostics:
                return self._interact(diagnostics)
        finally:
            for notice in diagnostics.take_notices():
                print(display_text(notice), file=self.out, flush=True)

    def _interact(self, diagnostics):
        from plumb.cli.terminal_chat import ChatController

        controller = ChatController(self, diagnostics=diagnostics)
        exit_source, error_type = 'terminal_return', None
        try:
            if self.input_stream is sys.stdin and self.out.isatty():
                self.args.executor_transport = 'app-server'
                if os.environ.get('PLUMB_CODEX_TRANSPORT') == 'exec':
                    controller.notice(tr(
                        '已按 PLUMB_CODEX_TRANSPORT=exec 运行；每段回复完成后显示。',
                        'Running with PLUMB_CODEX_TRANSPORT=exec; replies display once each turn finishes.',
                    ))
                result = _full_screen_chat(controller)
            else:
                self._print_tty_logo_once()
                result = _line_chat(controller, self.ask, self.out)
        except (EOFError, KeyboardInterrupt) as error:
            exit_source = 'terminal_eof' if isinstance(error, EOFError) else 'keyboard_interrupt'
            raise
        except Exception as error:
            exit_source, error_type = 'terminal_error', type(error).__name__
            raise
        finally:
            # The renderer has returned; preserve later notices for the safe exit output.
            controller.diagnostics = None
            if not getattr(controller, 'force_detached_exit', False):
                controller.exit(source=exit_source, error_type=error_type)
                exit_deadline = time.monotonic() + 30.0
                while not controller.ready_to_exit:
                    if time.monotonic() >= exit_deadline:
                        controller.detach_local_exit()
                        break
                    controller.poll()
                    time.sleep(0.25)
            if getattr(controller, 'force_detached_exit', False):
                self._force_detached_exit = True
            if controller.exit_code:
                # Keep the unresolved cleanup visible after the input renderer has stopped.
                print(controller.exit_message, file=self.out, flush=True)
        return controller.exit_code or result


def _full_screen_chat(controller):
    try:
        from plumb.cli.chat_ui import ChatUI
    except ImportError as error:
        raise ValueError(tr(
            '交互终端需要 CLI 依赖，请安装：pip install -e "./backend[cli]"',
            'Interactive TUI requires CLI extras: pip install -e "./backend[cli]"',
        )) from error
    return ChatUI(controller).run()


def _line_chat(controller, ask, out):
    from plumb.cli.line_chat import LineChat

    return LineChat(controller, ask, out, _line_details).run()


def _line_details(controller, out, viewed):
    from plumb.cli.expert_content import timeline_blocks
    from plumb.cli.research_members import member_name, member_status
    from plumb.cli.scrollback import display_text

    selected = controller.selected_agent
    request, controller.details_request = controller.details_request, None
    if request in ('members', 'inspect:experts'):
        experts = [agent for agent in controller.agents if agent['role'] != 'lead']
        rows = [f'{member_name(agent, experts)} · {member_status(agent)} · /inspect {agent["agent_id"]}'
                for agent in experts]
        print(display_text('\n'.join(rows) or tr('还没有已派发的专家。', 'No specialists dispatched yet.')), file=out, flush=True)
    elif request == 'inspect:report':
        controller.report()
    elif request == 'inspect:trace':
        controller.trace()
    elif request == 'inspect:artifacts':
        print(display_text(tr(
            '非交互模式下可使用 /report 查看已落盘的阶段产物与证据路径。',
            'Use /report in line mode to list persisted stage artifacts & evidence paths.',
        )), file=out, flush=True)
    elif request == 'help':
        from plumb.cli.terminal_chat import help_text

        print(display_text(help_text()), file=out, flush=True)
    elif request == 'onboard':
        print(display_text(tr(
            '非交互模式下请复制 plumb.example.json 到 <workspace>/plumb.json 配置模型与实验节点，或在 TTY 终端运行 /onboard。',
            'In non-TTY line mode, configure <workspace>/plumb.json or run /onboard inside an interactive TTY.',
        )), file=out, flush=True)
    elif request == 'resume':
        untitled = tr('未命名会话', 'Untitled conversation')
        rows = [f'{row["conversation_id"]} · {row.get("title") or untitled} · {row.get("status", "")}'
                for row in controller.resume_candidates]
        print(display_text(tr(
            '可用 /resume <ID> 打开以下会话：\n',
            'Open a conversation with /resume <ID>:\n',
        ) + '\n'.join(rows)), file=out, flush=True)
    elif request == 'goal':
        print(tr('请直接输入 /goal <研究目标> 启动持续研究。', 'Type /goal <objective> to start continuous goal-driven research.'),
              file=out, flush=True)
    elif request == 'config':
        roots = controller.terminal.settings.read_roots if controller.terminal.settings else ()
        sep = tr('、', ', ')
        print(display_text(tr(
            '非交互模式下请使用 plumb --configure 或 --contract 配置读取目录。当前：',
            'Use `plumb --configure` or `--contract` in line mode to set read_roots. Current: ',
        ) + (sep.join(roots) if roots else tr('未配置', 'not configured'))), file=out, flush=True)
    if selected and (viewed != controller.agent_id or request == 'timeline'):
        entries = controller.transcript.visible(controller.agent_id, details=True)
        blocks = timeline_blocks(selected, entries, expanded={entry.key for entry in entries})
        print(display_text('\n\n'.join(block['markdown'] for block in blocks)), file=out, flush=True)
    return controller.agent_id
