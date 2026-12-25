"""``plumb`` CLI — prompts and JSON commands over one ``PlumbService`` (docs/06 §4 P3).

Nine subcommands map one-to-one onto the service operations:

    start / run / status / plan / approve / reject / stop / inject-note / report

``start`` originates a task under an authorization contract and prints its
minted ``task_id``; ``run`` drives that task to convergence autonomously. The other seven read or steer
a task that already exists. Each parses its arguments, calls the matching ``PlumbService`` method, and
prints the returned dict as JSON on stdout. There is no orchestration here — the control-plane behavior
(manual-first approval, operator-note routing, convergence) lives in ``plumb.service`` so the CLI and
the API share it (DRY).

A process-backed run resolves the backing stores from the environment: ``$PLUMB_WORKSPACE`` is the
mount root (docs/04 §9 G2), the kernel db and evidence live under it, and ``$PLUMB_PRODUCT`` (or
``--product``) names the product to mount. The real executor is ``CodexExecutor`` (docs/03 §2). The
``service_factory`` seam is injected by the test so the same argv path runs against a controlled
executor — the CLI code under test is identical, only the executor differs (docs/06 §6).
"""

import argparse
import json
import os
import sys
from pathlib import Path

from plumb.config import resolve_workspace
from plumb.runtime_env import scoped_runtime_env
from plumb.contracts.workflow_profiles import WORKFLOW_PROFILE_CHOICES, normalize_workflow_profile
from plumb.cli.research import COMMANDS, add_research_parsers, dispatch_research, read_payload
from plumb.cli.workspace import COMMANDS as WORKSPACE_COMMANDS, add_workspace_parsers, dispatch_workspace
from plumb.cli.i18n import (
    BRAND_SLOGAN,
    configure_cli_lang,
    configure_tty_locale,
    configure_workspace_lang,
    restore_lang_state,
    set_lang,
    snapshot_lang_state,
)
from plumb.cli.knowledge_supply import add_knowledge_supply_parser, run_knowledge_supply

PRODUCT_ENV = 'PLUMB_PRODUCT'

# Where the kernel db and evidence live under the workspace root (one tree per deployment).
DB_FILENAME = 'plumb.db'
EVIDENCE_DIRNAME = 'evidence'


@scoped_runtime_env()
def main(argv=None, *, service_factory=None, out=None, input_stream=None) -> int:
    """Route terminal prompts or the existing JSON subcommands to the shared service."""
    out = out or sys.stdout
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    from plumb.cli.terminal import prompt_arguments, terminal_main

    is_tty = bool(getattr(out, 'isatty', lambda: False)())
    prev_lang_state = snapshot_lang_state()
    try:
        configure_cli_lang(
            explicit_lang=None,
            workspace=os.environ.get('PLUMB_WORKSPACE'),
            is_tty=is_tty,
        )
        terminal_args = prompt_arguments(argv, parser.command_names,
                                         input_stream=input_stream or sys.stdin)
        if terminal_args is not None:
            return terminal_main(terminal_args, service_factory=service_factory or _default_service_factory,
                                 out=out, input_stream=input_stream or sys.stdin)
        args = parser.parse_args(argv)
        configure_cli_lang(
            explicit_lang=getattr(args, 'lang', None),
            workspace=getattr(args, 'workspace', None) or os.environ.get('PLUMB_WORKSPACE'),
            is_tty=is_tty,
        )
        if args.command is None:
            parser.print_help(out)
            return 2

        return _run_json_command(args, service_factory, out)
    finally:
        restore_lang_state(prev_lang_state)


def _run_json_command(args, service_factory, out) -> int:
    factory = service_factory or _default_service_factory
    try:
        if args.command == 'executor':
            return _executor_command(args, out)
        if args.command == 'knowledge-supply':
            return run_knowledge_supply(args, out)
        if args.command == 'verify-delivery':
            return _verify_delivery_command(args, out)
        if args.command == 'trace' and service_factory is None:
            from plumb.cli.trace import run_trace

            result = run_trace(args)
        else:
            service = factory(args)
            try:
                result = _dispatch(service, args)
            finally:
                service.shutdown_worker()
    except Exception as error:  # noqa: BLE001 — the CLI boundary turns any failure into a clean code.
        json.dump({'ok': False, 'error': str(error)}, out)
        out.write('\n')
        return 1

    json.dump({'ok': True, 'data': result}, out, indent=2, sort_keys=True)
    out.write('\n')
    return 0


def _verify_delivery_command(args, out) -> int:
    from plumb.verifier import verify_delivery_directory

    result = verify_delivery_directory(
        args.expert,
        args.directory,
        delivery_json=args.delivery_json,
        kb_root=args.kb_root,
    )
    json.dump({'ok': bool(result['passed']), 'data': result}, out, indent=2, sort_keys=True)
    out.write('\n')
    return 0 if result['passed'] else 1


def _executor_command(args, out):
    from plumb.executor.native_goal_probe_cli import run_goal_probe, run_goal_status
    from plumb.executor.native_goal_runtime_cli import run_goal_check
    from plumb.executor.capability_cli import run_checks
    from plumb.executor.capability_status import run_status

    goal_actions = {'goal-probe': run_goal_probe, 'goal-status': run_goal_status,
                    'goal-check': run_goal_check}
    if args.executor_action in goal_actions:
        return goal_actions[args.executor_action](args, out=out)
    action = run_status if args.executor_action == 'status' else run_checks
    return action(args, out=out, default_transport='app-server')


def _dispatch(service, args) -> dict:
    # One switch, one service call. The command name is the service method (with '-' → '_').
    if args.command in WORKSPACE_COMMANDS:
        return dispatch_workspace(service, args)
    if args.command in COMMANDS:
        return dispatch_research(service, args)
    if args.command == 'start':
        raw_workflow_profile = getattr(args, 'workflow_profile', None)
        if not raw_workflow_profile and (getattr(args, 'workspace', None) or os.environ.get('PLUMB_WORKSPACE')):
            from plumb.runtime_config import load_runtime_config

            try:
                cfg = load_runtime_config(resolve_workspace(getattr(args, 'workspace', None)))
                raw_workflow_profile = cfg.research.get('workflow_profile') or None
            except Exception:
                raw_workflow_profile = None
        if not raw_workflow_profile:
            raw_workflow_profile = (os.environ.get('PLUMB_WORKFLOW_PROFILE') or '').strip() or None
        workflow_profile = normalize_workflow_profile(raw_workflow_profile) if raw_workflow_profile else None
        effective_workflow = args.workflow
        if effective_workflow is None:
            has_fixed_recipe = bool(args.artifact or args.source_receipt or args.deployment or args.authorize_execution)
            effective_workflow = 'research' if has_fixed_recipe else ('dag' if workflow_profile else 'adaptive')
        if effective_workflow in ('research', 'dag') or workflow_profile:
            return service.start_research(
                scope=args.scope, goal=args.goal, rounds=args.rounds,
                tokens=args.tokens, wall_clock_s=args.wall, cost_usd=args.cost,
                read_roots=tuple(args.read_root),
                artifacts=[{'path': path, 'artifact_type': kind, 'version': version}
                           for path, kind, version in args.artifact],
                source_receipts=args.source_receipt,
                regime='DAG', max_cycles=1,
                deployment=read_payload(args.deployment) if args.deployment else None,
                authorize_execution=args.authorize_execution,
                **({'workflow_profile': workflow_profile} if workflow_profile else {}),
            )
        return service.start(
            scope=args.scope, goal=args.goal, rounds=args.rounds,
            tokens=args.tokens, wall_clock_s=args.wall, cost_usd=args.cost,
            read_roots=tuple(args.read_root),
            workflow=effective_workflow,
        )
    if args.command == 'publish-verified-vulnerabilities':
        return service.rebuild_validated_vulnerability_registry(args.task_id)
    if args.command == 'debug-expert':
        return _debug_expert(service, args)
    if args.command == 'run':
        return service.run(args.task_id)
    if args.command == 'continue':
        continued = service.continue_task(args.task_id)
        if getattr(args, 'async_mode', False):
            invocation = service.enqueue(args.task_id)
            return {**continued, 'invocation': invocation}
        report = service.run(args.task_id)
        return {**report, 'continuation': continued}
    if args.command in ('status', 'trace'):
        return getattr(service, args.command)(args.task_id)
    if args.command == 'plan':
        return service.plan(args.task_id)
    if args.command == 'approve':
        return service.approve(args.task_id)
    if args.command == 'reject':
        return service.reject(args.task_id)
    if args.command == 'stop':
        return service.stop(args.task_id)
    if args.command == 'inject-note':
        return service.inject_note(args.task_id, args.note)
    if args.command == 'report':
        return service.report(args.task_id)
    raise ValueError(f'Unknown command: {args.command}')


def _debug_expert(service, args):
    started = service.start_debug_expert(
        expert_id=args.expert, prompt=args.prompt, scope=args.scope,
        read_roots=tuple(args.read_root), from_task=args.from_task, from_expert=args.from_expert,
        assigned_baselines=tuple(args.assigned_baseline), delivery_repair=args.delivery_repair,
    )
    return service.run_debug_expert(started['task_id'])


def _build_parser() -> argparse.ArgumentParser:
    workspace_common = argparse.ArgumentParser(add_help=False)
    workspace_common.add_argument('--product', default=argparse.SUPPRESS,
                                  help=f'Product id to mount (default: ${PRODUCT_ENV}).')
    workspace_common.add_argument('--workspace', default=argparse.SUPPRESS,
                                  help='Workspace root (default: $PLUMB_WORKSPACE).')
    workspace_common.add_argument('--lang', choices=('en', 'zh'), default=argparse.SUPPRESS,
                                  help='Interface language (en or zh).')

    common = argparse.ArgumentParser(add_help=False, parents=[workspace_common])
    common.add_argument('--profile', '--workflow-profile', dest='workflow_profile',
                        choices=WORKFLOW_PROFILE_CHOICES, default=argparse.SUPPRESS,
                        help='Workflow profile for research task execution.')

    parser = argparse.ArgumentParser(
        prog='plumb', description=f'Plumb control plane — {BRAND_SLOGAN}',
        epilog='Terminal: plumb enters interactive mode; plumb "your prompt" sends one conversation message. '
               'plumb --goal "objective" continues until independent acceptance. '
               'Use plumb chat --help for terminal settings.',
    )
    parser.add_argument('--product', help=f'Product id to mount (default: ${PRODUCT_ENV}).')
    parser.add_argument('--workspace', help='Workspace root (default: $PLUMB_WORKSPACE).')
    parser.add_argument('--lang', choices=('en', 'zh'), help='Interface language (en or zh).')
    parser.add_argument('--profile', '--workflow-profile', dest='workflow_profile',
                        choices=WORKFLOW_PROFILE_CHOICES,
                        help='Workflow profile for research task execution.')
    parser.add_argument('--transport', dest='executor_transport', choices=('exec', 'app-server'),
                        help='Codex transport for this invocation; may precede or follow subcommands.')
    sub = parser.add_subparsers(dest='command')

    # Scope remains explicit; old budget flags are accepted only for command compatibility.
    start = sub.add_parser('start', parents=[common])
    start.add_argument('--workflow', choices=('research', 'adaptive', 'dag'), default=None,
                       help='Workflow mode (defaults to adaptive, or research when --artifact/--deployment is supplied).')
    start.add_argument('--transport', dest='executor_transport', choices=('exec', 'app-server'),
                       default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    start.add_argument('--scope', required=True, help='Authorized target scope (the contract).')
    start.add_argument('--goal', required=True, help='The research goal for the task.')
    for name, kind in (('rounds', int), ('tokens', int), ('wall', float), ('cost', float)):
        start.add_argument(f'--{name}', type=kind, help=argparse.SUPPRESS)
    start.add_argument('--read-root', action='append', default=[],
                       help='Authorized absolute local path; repeat to allow multiple paths.')
    start.add_argument('--artifact', nargs=3, action='append', default=[],
                       metavar=('PATH', 'TYPE', 'VERSION'),
                       help='Repeat; TYPE is source, jar or elf. Required by the default research pipeline.')
    start.add_argument('--source-receipt', action='append', default=[],
                       help='Import an explicitly acquired source receipt; repeat for multiple receipts.')
    start.add_argument('--deployment', help='JSON file containing the exact deployment contract.')
    start.add_argument('--authorize-execution', action='store_true',
                       help='Authorize only the supplied deployment and probe contract.')

    _add_registry_parser(sub)
    _add_debug_parser(sub)

    # Seven commands take just a task id; inject-note also takes the note text.
    for name in ('run', 'status', 'plan', 'approve', 'reject', 'stop', 'report'):
        p = sub.add_parser(name, parents=[common])
        p.add_argument('--transport', dest='executor_transport', choices=('exec', 'app-server'),
                       default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        p.add_argument('task_id')
    cont = sub.add_parser('continue', parents=[common], help='Recover and drive continuation of a paused or blocked task.')
    cont.add_argument('--transport', dest='executor_transport', choices=('exec', 'app-server'),
                      default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    cont.add_argument('task_id')
    cont.add_argument('--async', dest='async_mode', action='store_true',
                      help='Enqueue continuation on the background scheduler instead of blocking.')
    tr_p = sub.add_parser('trace', parents=[common], help='Read expert calls, dependencies and recorded durations as JSON.')
    tr_p.add_argument('--transport', dest='executor_transport', choices=('exec', 'app-server'),
                      default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    tr_p.add_argument('task_id')
    note = sub.add_parser('inject-note')
    note.add_argument('task_id')
    note.add_argument('note')
    add_research_parsers(sub)
    add_workspace_parsers(sub)
    _add_executor_parser(sub, workspace_common=workspace_common)
    add_knowledge_supply_parser(sub)
    _add_verify_delivery_parser(sub)
    sub.add_parser('chat', help='Enter the interactive prompt terminal.')
    parser.command_names = frozenset(sub.choices)
    return parser


def _add_verify_delivery_parser(sub):
    verify = sub.add_parser(
        'verify-delivery',
        help='Validate an expert output directory offline against L0 Typed Port gates (zero SQLite).',
    )
    verify.add_argument('--expert', required=True, help='Registered expert_id, e.g. extractor or dynamic_prober.')
    verify.add_argument('--dir', dest='directory', required=True, help='Directory containing submitted artifacts.')
    verify.add_argument('--delivery-json', default=None, help='Optional path to Delivery JSON envelope.')
    verify.add_argument('--kb-root', default=None, help='Optional knowledge content root override.')


def _add_registry_parser(sub):
    publish_registry = sub.add_parser(
        'publish-verified-vulnerabilities',
        help='Rebuild the host-owned validated-vulnerability registry from accepted dynamic proofs.')
    publish_registry.add_argument('task_id')


def _add_executor_parser(sub, *, workspace_common=None):
    from plumb.executor.capability_cli import add_probe_arguments
    from plumb.executor.native_goal_probe_cli import add_goal_probe_parsers

    parent_list = [workspace_common] if workspace_common is not None else []
    executor = sub.add_parser(
        'executor',
        parents=parent_list,
        help='Explicit executor self-check; does not start a research task.',
    )
    commands = executor.add_subparsers(dest='executor_action', required=True)
    add_goal_probe_parsers(commands)
    check = commands.add_parser(
        'check',
        parents=parent_list,
        help='Call the configured model with a target-free probe and save evidence.',
    )
    add_probe_arguments(check, all_profiles=True)
    status = commands.add_parser(
        'status',
        parents=parent_list,
        help='Read current capability receipts without calling a model or creating tasks.',
    )
    add_probe_arguments(status, all_profiles=True, output=False)


def _add_debug_parser(sub):
    debug = sub.add_parser('debug-expert', help='Run one selected expert without the Conductor.')
    debug.add_argument('--expert', required=True, help='Mounted expert id, for example deployment_engineer.')
    debug.add_argument('--prompt', required=True, help='One explicit expert instruction.')
    debug.add_argument('--scope', required=True, help='Authorized target scope (the contract).')
    debug.add_argument('--read-root', action='append', default=[],
                       help='Authorized absolute local path; repeat to allow multiple paths.')
    debug.add_argument('--from-task', help='Import one accepted delivery from an existing task.')
    debug.add_argument('--from-expert', help='Source expert whose accepted delivery is imported.')
    debug.add_argument('--assigned-baseline', action='append', default=[],
                      help='Restrict the static-audit denominator to a materials identity; repeat allowed.')
    debug.add_argument('--delivery-repair', action='store_true',
                       help='Accept only the bounded r1-r3 delivery-repair contract.')
    debug.add_argument('--transport', choices=('exec', 'app-server'), default='exec',
                       help='Codex transport for this invocation.')


def _default_service_factory(args):
    # Lazy imports keep offline subcommands (verify-delivery / knowledge-supply) zero-sqlite3.
    from plumb.executor.factory import configured_executor
    from plumb.runtime_boot import configure_runtime
    from plumb.service.facade import build_service

    # Resolve the real backing stores from the workspace + product, wired to the Codex executor.
    raw_ws = getattr(args, 'workspace', None)
    if not raw_ws and not os.environ.get('PLUMB_WORKSPACE') and (Path.cwd() / '.plumb' / DB_FILENAME).is_file():
        raw_ws = str(Path.cwd() / '.plumb')
    workspace = resolve_workspace(raw_ws)
    transport_name = getattr(args, 'executor_transport', None) or getattr(args, 'transport', 'exec')
    runtime_config, transport = configure_runtime(workspace, transport_name)
    product_id = getattr(args, 'product', None) or os.environ.get(PRODUCT_ENV) or (
        'default' if (workspace / DB_FILENAME).is_file() else None
    )
    if not product_id:
        raise ValueError(f'Set --product or ${PRODUCT_ENV}.')
    return build_service(
        db_path=workspace / DB_FILENAME,
        evidence_root=workspace / EVIDENCE_DIRNAME,
        executor=configured_executor(default=transport),
        product_id=product_id,
        mount=_workspace_mount(workspace),
        runtime_config=runtime_config,
    )


def _workspace_mount(workspace: Path):
    from plumb.adapters.knowledge_supply import KnowledgeSupply

    return KnowledgeSupply(workspace)


if __name__ == '__main__':  # pragma: no cover — module-exec entry, exercised via main(argv=...).
    raise SystemExit(main())
