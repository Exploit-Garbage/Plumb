"""Source acquisition and workspace maintenance through the shared service."""

from plumb.cli.research import read_payload


COMMANDS = frozenset({'sources', 'operations', 'holds'})


def add_workspace_parsers(sub):
    sources = sub.add_parser('sources').add_subparsers(dest='source_action', required=True)
    sources.add_parser('list')
    authorize = sources.add_parser('authorize')
    authorize.add_argument('spec', help='JSON file containing the exact source permit.')
    authorize.add_argument('--authorize-source', action='store_true')
    sources.add_parser('revoke').add_argument('permit_id')
    sources.add_parser('recover').add_argument('request_id')
    download = sources.add_parser('download')
    download.add_argument('permit_id')
    download.add_argument('request_id', help='Stable request id for this explicit acquisition.')
    operations = sub.add_parser('operations').add_subparsers(dest='operation', required=True)
    operations.add_parser('doctor')
    operations.add_parser('backup')
    restore = operations.add_parser('restore')
    restore.add_argument('backup_id')
    restore.add_argument('destination', help='New absolute directory; existing paths are rejected.')
    prune = operations.add_parser('prune-runtime')
    prune.add_argument('--apply', action='store_true',
                       help='Execute deletion (dry-run preview by default).')
    prune.add_argument('--state-only', action='store_true',
                       help='Only clear rebuildable SQLite/log caches, keeping isolated session rollouts.')
    prune.add_argument('--include-blocked', action='store_true',
                       help='Also prune isolated agent runtimes for BLOCKED tasks (disables thread resume).')
    prune.add_argument('--include-session-scratch', action='store_true',
                       help='Also clear tmp/ and work-* scratch contents in plumb.sessions/ for irrevocably terminal tasks.')
    holds = sub.add_parser('holds').add_subparsers(dest='hold_action', required=True)
    holds_list = holds.add_parser('list')
    holds_list.add_argument('--task-id', default=None, help='Filter active holds by owner task id.')
    holds_release = holds.add_parser('release')
    holds_release.add_argument('hold_id')
    holds_release.add_argument('--reason', default='operator_released')
    holds_release.add_argument('--force', action='store_true')


def dispatch_workspace(service, args):
    if args.command == 'operations':
        if args.operation == 'restore':
            return service.restore(args.backup_id, args.destination)
        if args.operation == 'prune-runtime':
            return service.prune_runtime(
                apply=args.apply,
                state_only=args.state_only,
                include_blocked=args.include_blocked,
                include_session_scratch=args.include_session_scratch,
            )
        return getattr(service, args.operation)()
    if args.command == 'holds':
        if args.hold_action == 'list':
            return {'holds': service.list_holds(task_id=args.task_id)}
        return service.release_hold(args.hold_id, reason=args.reason, force=args.force)
    if args.source_action == 'list':
        return service.source_catalog()
    if args.source_action == 'authorize':
        return service.authorize_source(read_payload(args.spec), authorize_source=args.authorize_source)
    if args.source_action == 'revoke':
        return service.revoke_source(args.permit_id)
    if args.source_action == 'recover':
        return service.recover_source(args.request_id)
    return service.download_source(args.permit_id, args.request_id)
