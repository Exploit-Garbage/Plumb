"""Prompt and REPL entrypoints over the existing service, with reusable operator settings."""

import argparse
import os
from pathlib import Path
import sys
import time

from plumb.cli.terminal_settings import configure, load_settings


def prompt_arguments(argv, commands, *, input_stream):
    prefix = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    prefix.add_argument('--workspace')
    prefix.add_argument('--product')
    prefix.add_argument('--expert')
    prefix.add_argument('--transport', choices=('exec', 'app-server'))
    prefix.add_argument('--from-task')
    prefix.add_argument('--from-expert')
    known, remaining = prefix.parse_known_args(argv)
    global_args = [part for key in ('workspace', 'product', 'expert', 'transport', 'from_task', 'from_expert')
                   if getattr(known, key) is not None
                   for part in (f'--{key.replace("_", "-")}', getattr(known, key))]
    if not remaining:
        # Preserve an incomplete single-expert invocation for the terminal parser so it can
        # report the actionable ``--expert needs prompt`` error in non-interactive shells.
        return global_args if input_stream.isatty() or known.expert is not None else None
    first = remaining[0]
    if first in ('remote-nodes', 'register-remote-node', 'revoke-remote-node'):
        prefix.error(f'{first} 已移除；请在 plumb.json 中配置 compute 节点，由本地 Plumb 通过 SSH 执行研究。')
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
    parser = argparse.ArgumentParser(prog='plumb', description='与 Plumb 讨论，明确请求后调度专家研究。')
    parser.add_argument('--workspace', default=os.environ.get('PLUMB_WORKSPACE'))
    parser.add_argument('--product', default=os.environ.get('PLUMB_PRODUCT', 'default'))
    parser.add_argument('--expert', help='Run one selected expert without the Conductor.')
    parser.add_argument('--transport', choices=('exec', 'app-server'), default=None,
                        help='Codex transport for this invocation.')
    parser.add_argument('--from-task', help='Import one accepted delivery from an existing task.')
    parser.add_argument('--from-expert', help='Source expert whose accepted delivery is imported.')
    parser.add_argument('--contract', help='已有终端任务配置 JSON；不读取其中的模型凭据。')
    parser.add_argument('--configure', action='store_true', help='设置每个新任务的授权范围。')
    parser.add_argument('--prompt', dest='explicit_prompt', help='发送一条消息，亦可避免与旧子命令重名。')
    parser.add_argument('--goal', nargs='?', const='', help='持续推进目标，直到独立验收。')
    parser.add_argument('--acceptance', action='append', default=[], help='目标验收标准；可重复。')
    parser.add_argument('prompt', nargs='*', help='对话消息；省略时进入交互终端。')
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


def terminal_main(argv, *, service_factory, out, input_stream):
    args = _parser().parse_args(argv)
    try:
        if args.explicit_prompt is not None and args.prompt:
            raise ValueError('请只提供一个 prompt。')
        args.workspace = str(Path(args.workspace or Path.cwd() / '.plumb').expanduser().resolve())
        args.executor_transport = args.transport or 'exec'
        terminal = Terminal(args, service_factory, out, input_stream)
        try:
            return _terminal_command(args, terminal)
        finally:
            if terminal.service is not None:
                wait_shutdown = not getattr(terminal, '_force_detached_exit', False)
                terminal.service.shutdown_worker(wait=wait_shutdown)
    except (EOFError, KeyboardInterrupt):
        print('\n终端调用已中断。', file=out, flush=True)
        return 130
    except Exception as error:  # The terminal boundary keeps failures visible without a traceback.
        print(f'错误：{error}', file=out, flush=True)
        return 1


def _terminal_command(args, terminal):
    if args.configure:
        terminal.configure()
    if args.goal is not None:
        if args.expert:
            raise ValueError('--expert 只能用于单专家调试 prompt。')
        if args.explicit_prompt is not None or args.prompt:
            raise ValueError('请只提供一个目标。')
        return terminal.goal(args.goal, acceptance=args.acceptance)
    prompt = args.explicit_prompt if args.explicit_prompt is not None else ' '.join(args.prompt)
    if prompt == '/goal' or prompt.startswith('/goal '):
        if args.expert:
            raise ValueError('--expert 不能与 /goal 混用。')
        return terminal.goal(prompt[5:].strip(), acceptance=args.acceptance)
    if args.acceptance:
        raise ValueError('--acceptance 只能与 /goal 或 --goal 一起使用。')
    if args.expert:
        if not prompt:
            raise ValueError('--expert 需要同时提供 prompt。')
        return terminal.run_debug(args.expert, prompt,
                                  from_task=args.from_task, from_expert=args.from_expert)
    if prompt:
        return terminal.run(prompt)
    if args.explicit_prompt is not None or args.prompt:
        raise ValueError('Prompt 不能为空。')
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
        self.service = None
        self.task_id = None
        self._logo_printed = False

    def _print_tty_logo_once(self):
        if self._logo_printed or not getattr(self.out, 'isatty', lambda: False)():
            return
        self._logo_printed = True
        import shutil
        from plumb.cli.sync_renderer import format_ansi_startup_logo

        cols = shutil.get_terminal_size((80, 24)).columns
        print(format_ansi_startup_logo(width=cols), file=self.out, flush=True)

    def configure(self, *, goal_mode=False):
        if not self.interactive:
            raise ValueError('首次使用请在终端运行 plumb --configure，或通过 --contract 提供配置。')
        self._print_tty_logo_once()
        self.settings = configure(self.profile, ask=self.ask, out=self.out, current=self.settings,
                                  goal_mode=goal_mode)

    def _service(self):
        if self.service is None:
            Path(self.args.workspace).mkdir(parents=True, exist_ok=True)
            self.service = self.factory(self.args)
        return self.service

    def run(self, prompt, *, goal_criteria=()):
        from plumb.cli.conversation_runner import run_conversation_prompt

        if not prompt.strip():
            raise ValueError('Prompt 不能为空。')
        self._print_tty_logo_once()
        print(f'工作区：{self.args.workspace} | 产品：{self.args.product}', file=self.out, flush=True)
        return run_conversation_prompt(self, prompt, goal_criteria)

    def run_debug(self, expert_id, prompt, *, from_task=None, from_expert=None):
        if not expert_id.strip():
            raise ValueError('--expert 不能为空。')
        if not prompt.strip():
            raise ValueError('单专家调试 prompt 不能为空。')
        self._print_tty_logo_once()
        if self.settings is None:
            self.configure()
        print(f'单专家调试：{expert_id} | 工作区：{self.args.workspace} | 产品：{self.args.product}',
              file=self.out, flush=True)
        from plumb.cli.terminal_runner import run_debug_prompt

        result = run_debug_prompt(self._service(), expert_id, prompt, self.settings,
                                  out=self.out,
                                  report_dir=Path(self.args.workspace) / 'terminal-reports',
                                  from_task=from_task, from_expert=from_expert)
        self.task_id = result['task_id']
        return result['exit_code']

    def goal(self, prompt, *, acceptance=()):
        if not prompt.strip():
            if not self.interactive:
                raise ValueError('请提供 /goal 的目标。')
            prompt = self.ask('目标与期望结果：').strip()
        if not prompt:
            raise ValueError('目标不能为空。')
        criteria = tuple(acceptance) or (prompt,)
        print('Goal 模式：持续推进直到验收；单次调用 Ctrl-C 暂停清理后返回。验收标准：',
              file=self.out, flush=True)
        for item in criteria:
            print(f'  - {item}', file=self.out, flush=True)
        return self.run(prompt, goal_criteria=criteria)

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
                    controller.notice('已按 PLUMB_CODEX_TRANSPORT=exec 运行；每段回复完成后显示。')
                result = _full_screen_chat(controller)
            else:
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
        raise ValueError('交互终端需要 CLI 依赖，请安装：pip install -e "./backend[cli]"') from error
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
        print(display_text('\n'.join(rows) or '还没有已派发的专家。'), file=out, flush=True)
    elif request == 'inspect:report':
        controller.report()
    elif request == 'resume':
        rows = [f'{row["conversation_id"]} · {row.get("title") or "未命名会话"} · {row.get("status", "")}'
                for row in controller.resume_candidates]
        print(display_text('可用 /resume <ID> 打开以下会话：\n' + '\n'.join(rows)), file=out, flush=True)
    elif request == 'goal':
        print('请直接输入 /goal <研究目标> 启动持续研究。', file=out, flush=True)
    elif request == 'config':
        roots = controller.terminal.settings.read_roots if controller.terminal.settings else ()
        print(display_text('非交互模式下请使用 plumb --configure 或 --contract 配置读取目录。当前：'
                           + ('、'.join(roots) if roots else '未配置')), file=out, flush=True)
    if selected and (viewed != controller.agent_id or request == 'timeline'):
        entries = controller.transcript.visible(controller.agent_id, details=True)
        blocks = timeline_blocks(selected, entries, expanded={entry.key for entry in entries})
        print(display_text('\n\n'.join(block['markdown'] for block in blocks)), file=out, flush=True)
    return controller.agent_id
