"""Explicit self-check uses the same workspace model and tool configuration as Plumb."""

import argparse
import json
import os
from pathlib import Path
import sys
import time

from plumb.config import resolve_workspace
from plumb.runtime_env import apply_env_updates
from plumb.contracts.callable_compat import supports_kwarg
from plumb.executor.factory import configured_executor
from plumb.executor.capability_observation import (
    FAST_HANDSHAKE_SECONDS,
    FULL_MATRIX_SECONDS,
    positive_seconds,
)
from plumb.executor.tool_profiles import capability_path
from plumb.executor.capability_receipts import save_receipt
from plumb.executor.capability_selection import selected_tools
from plumb.executor.request_context import host_constraint_fields


def configured_probe_options(args, *, default_transport='exec'):
    return _configured_options(args, default_transport)[1]


def _configured_options(args, default_transport):
    from plumb.runtime_boot import configure_runtime

    observation = bool(getattr(args, 'lab_observation', False))
    if observation:
        _validate_observation_args(args)
    workspace = resolve_workspace(args.workspace)
    explicit_transport = getattr(args, 'transport', None) or getattr(args, 'executor_transport', None)
    if explicit_transport:
        apply_env_updates({'PLUMB_CODEX_TRANSPORT': explicit_transport})
    config, default_transport = configure_runtime(workspace, default_transport)
    # Bind only this command's environment. No workspace or Codex configuration is edited.
    apply_env_updates({'PLUMB_WORKSPACE': str(workspace)})
    executor = configured_executor(default=default_transport)
    transport = explicit_transport or os.environ.get('PLUMB_CODEX_TRANSPORT', default_transport)
    tools = json.loads(args.dynamic_tools.read_text()) if args.dynamic_tools else ()
    if observation:
        from plumb.executor.observation_probe import probe_specs

        tools = probe_specs() if args.profile == 'structured' else ()
    elif args.profile in ('structured', 'all') and not args.dynamic_tools:
        tools = configured_host_specs(config)
    if args.profile == 'dialogue':
        from plumb.contracts.dialogue import dialogue_tool

        if args.dynamic_tools or args.documentation_search or getattr(args, 'subagents', False):
            raise ValueError('Dialogue self-check uses only its fixed local assessment tool.')
        tools = (dialogue_tool(),)
    workflow = getattr(args, 'workflow', 'adaptive')
    if not observation:
        tools = selected_tools(args.profile, tools, workflow=workflow)
    network_access = not observation and not bool(getattr(args, 'no_network_access', False))
    return config, {'executable': args.executable or executor.executable, 'model': args.model or executor.model,
            'provider': executor.provider, 'profile': args.profile, 'dynamic_tools': tools,
            'transport': transport, 'workflow': workflow, 'documentation_search': args.documentation_search,
            'network_access': network_access,
            **({'lab_observation_mode': True} if observation else {}),
            'native_subagents': bool(getattr(args, 'subagents', False)),
            'workspace': workspace, **host_constraint_fields(config),
            **({'observe_seconds': args.observe_seconds}
               if getattr(args, 'observe_seconds', None) is not None else {})}


def _validate_observation_args(args):
    from plumb.executor.observation_probe import validate_selection

    if args.dynamic_tools:
        raise ValueError('Lab observation self-check cannot override its tool declarations.')
    validate_selection(args.profile, args.transport, documentation_search=args.documentation_search,
                       native_subagents=bool(getattr(args, 'subagents', False)))


def configured_host_specs(config):
    from plumb.contracts.host_tools import tool_specs
    from plumb.contracts.deployment_policy import policy_from_config
    from plumb.kernel.artifact_staging import artifact_batch_submit_spec, artifact_submit_spec

    node = config.compute_node_public()
    node = node if node and node['dedicated'] and node['authorized'] else None
    grant = {'node': node, 'services': config.research.get('external_services', []),
             'environment_workflow': bool(node), 'documentation_search': True, 'network_access': True}
    if node:
        grant['deployment_policy'] = policy_from_config(config.research.get('deployment'))
    # Register the configured union; the probe permits only assigned reads and isolated staging.
    # Production roles keep their narrower task-specific registration and authorization.
    return (*tool_specs(grant), artifact_submit_spec(), artifact_batch_submit_spec())


def add_probe_arguments(parser, *, all_profiles=False, output=True):
    parser.add_argument('--executable', help='Override the configured Codex executable.')
    parser.add_argument('--model', help='Override the configured model for this self-check.')
    profiles = ('structured', 'native_read', 'lead', 'format_repair', 'dialogue')
    parser.add_argument('--profile', choices=(*profiles, 'all') if all_profiles else profiles,
                        default='all' if all_profiles else None, required=not all_profiles,
                        help='Default: selected ordinary profiles; Goal and optional dialogue are checked separately.' if all_profiles
                        else 'Tool permission profile to verify.')
    parser.add_argument('--dynamic-tools', type=Path, help='Override the configured host tool declarations.')
    parser.add_argument('--transport', choices=('exec', 'app-server'))
    parser.add_argument('--workflow', choices=('adaptive', 'fixed'), default='adaptive',
                        help='Capability contract only: adaptive Lead requires app-server; fixed selects existing non-reform workflows.')
    parser.add_argument('--documentation-search', action='store_true')
    parser.add_argument('--no-network-access', action='store_true',
                        help='Verify capability profile with command networking disabled.')
    parser.add_argument('--lab-observation', action='store_true',
                        help='Verify a target-free fixed observation profile; requires explicit app-server/profile.')
    parser.add_argument('--subagents', action='store_true',
                        help='Verify Codex app-server native subagent tools.')
    if output:
        parser.add_argument(
            '--observe-seconds',
            type=positive_seconds,
            default=None,
            help='Total self-check window including observer/executor startup '
                 '(default: 8s for fast handshake, 90s for --full-matrix or single profile).',
        )
        parser.add_argument('--full-matrix', action='store_true',
                            help='Run live LLM round-trips across all 5 profiles instead of 1 live handshake + deterministic contract matrix.')
        parser.add_argument('--output', type=Path, help='Write this file; runtime readiness still uses its configured receipt.')


def configured_probe_plan(args, *, default_transport='exec'):
    config, options = _configured_options(args, default_transport)
    if args.profile != 'all':
        return [options]
    app_server = options['transport'] == 'app-server'
    base = {**options, 'dynamic_tools': (), 'documentation_search': False}
    reader = {**base, 'profile': 'structured' if app_server else 'native_read',
              'dynamic_tools': options['dynamic_tools'] if app_server else ()}
    lead = {**base, 'profile': 'lead',
            'dynamic_tools': selected_tools('lead', workflow=options['workflow'])}
    plan = [{**base, 'profile': 'format_repair'}, reader, lead]
    plan.append({**reader, 'documentation_search': True})
    if app_server and not options.get('native_subagents'):
        from plumb.contracts.dialogue import dialogue_tool

        plan.append({**base, 'profile': 'dialogue', 'dynamic_tools': (dialogue_tool(),)})
    return plan


def run_checks(args, *, out, default_transport='exec'):
    started_monotonic = time.monotonic()
    plan = configured_probe_plan(args, default_transport=default_transport)
    full_matrix = bool(getattr(args, 'full_matrix', False)) or getattr(args, 'profile', None) != 'all'
    return _run_plan(
        plan,
        args.output or capability_path(),
        out,
        full_matrix=full_matrix,
        started_monotonic=started_monotonic,
    )


def _normalized_provider_id(provider) -> str:
    return provider.provider_id if provider is not None else 'default'


def _deterministic_profile_receipt(options):
    from plumb.executor.base import ExecutorError
    from plumb.executor.capability_config import receipt_config_identity
    from plumb.executor.capability_status import _status_request
    from plumb.executor.tool_profiles import binary_identity, config_identity, require_capability

    req = _status_request(options)
    provider = options.get('provider')
    try:
        contract = require_capability(
            req,
            options['executable'],
            options['model'],
            provider,
            options['transport'],
        )
    except ExecutorError as error:
        return {
            'profile': options['profile'],
            'transport': options['transport'],
            'workflow': options.get('workflow', 'adaptive'),
            'documentation_search': bool(options.get('documentation_search')),
            'status': 'unsupported',
            'probe_source': 'deterministic_contract',
            'reason': str(error),
            'failure_code': error.diagnostics.get('probe_failure_code', 'invalid_contract'),
            'cleanup_confirmed': True,
            'provider_id': _normalized_provider_id(provider),
            'provider_base_url': provider.base_url if provider else None,
            'process_started': False,
        }
    return {
        **contract,
        'binary': binary_identity(options['executable']),
        'provider_id': _normalized_provider_id(provider),
        'provider_base_url': provider.base_url if provider else None,
        'workflow': options.get('workflow', 'adaptive'),
        'config_identity': receipt_config_identity(
            config_identity(secret_env_names=options.get('secret_env_names', ())),
            options['transport'],
        ),
        'process_started': False,
    }


def _select_fast_handshake_probe(plan: list[dict]) -> tuple[int | None, dict]:
    """Choose a lightweight 1-turn handshake probe (<8s) for fast connectivity + gateway verification."""
    for idx, item in enumerate(plan):
        if item.get('profile') == 'format_repair':
            return idx, item
    for idx, item in enumerate(plan):
        if item.get('profile') == 'structured' and not item.get('documentation_search'):
            return idx, item
    for idx, item in enumerate(plan):
        if item.get('profile') == 'structured':
            return idx, item
    base = plan[0]
    return None, {
        **base,
        'profile': 'format_repair',
        'dynamic_tools': (),
        'documentation_search': False,
        'native_subagents': False,
    }


def _prune_stale_receipts_after_fast_handshake(output: Path, verified_receipt: dict) -> None:
    """Remove synthetic or outdated-binary sibling entries so deterministic fallback stays clean."""
    from plumb.executor.capability_config import config_identity_matches
    from plumb.executor.capability_receipts import _receipt_lock, _replace_receipt

    if not output.is_file():
        return
    with _receipt_lock(output):
        if not output.is_file():
            return
        try:
            body = json.loads(output.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return
        rows = body.get('profiles')
        if not isinstance(rows, list):
            return
        kept = []
        for row in rows:
            if not isinstance(row, dict) or row.get('probe_source') not in (
                'observed_provider_request',
                'observed_runtime_handshake',
            ):
                continue
            same_target = (
                row.get('provider_id') == verified_receipt.get('provider_id')
                and row.get('model') == verified_receipt.get('model')
                and row.get('transport') == verified_receipt.get('transport')
            )
            if same_target and (
                row.get('binary') != verified_receipt.get('binary')
                or row.get('provider_catalog') != verified_receipt.get('provider_catalog')
                or not config_identity_matches(
                    row.get('config_identity'),
                    verified_receipt.get('config_identity'),
                    verified_receipt.get('transport'),
                )
            ):
                continue
            kept.append(row)
        if len(kept) != len(rows):
            _replace_receipt(output, {'profiles': kept})


def _emit_check_summary(options, result, output, out, *, plan, is_last: bool) -> tuple[bool, bool]:
    from plumb.executor.capability_diagnostics import receipt_diagnostics
    from plumb.executor.capability_status import plan_status, receipt_status

    runtime = receipt_status(options)
    summary = {name: result[name] for name in (
        'profile', 'transport', 'workflow', 'documentation_search', 'lab_observation_mode',
        'status', 'reason', 'failure_code', 'cleanup_confirmed', 'recorded_at',
        'process_started', 'observation_window', 'executor_result', 'provider_metrics',
    ) if name in result}
    ready = result['status'] == 'verified' and runtime['state'] == 'verified'
    summary.update(
        receipt=str(output),
        runtime_receipt=runtime['runtime_receipt'],
        runtime_state=runtime['state'],
        runtime_ready=ready,
        self_check_started=result.get('process_started') is True,
        **receipt_diagnostics(result),
    )
    if runtime.get('reason'):
        summary['runtime_reason'] = runtime['reason']
    stopped = not result.get('cleanup_confirmed') or result.get('failure_code') == 'capability_observer_unavailable'
    if is_last or stopped:
        batch = plan_status(plan)
        summary.update(
            batch_runtime_ready=batch['runtime_ready'],
            batch_status=batch,
            runtime_ready=ready and batch['runtime_ready'],
        )
        ready = ready and batch['runtime_ready']
    print(json.dumps(summary, ensure_ascii=False), file=out, flush=True)
    return ready, stopped


_PERSISTABLE_PROBE_SOURCES = frozenset({'observed_provider_request', 'observed_runtime_handshake'})


def _run_plan(plan, output, out, *, full_matrix=True, started_monotonic: float | None = None):
    from plumb.executor.capability_probe import probe_capabilities

    accepts_started = supports_kwarg(probe_capabilities, 'started_monotonic')
    output = output.expanduser().resolve()
    if not full_matrix:
        hs_idx, hs_opts = _select_fast_handshake_probe(plan)
        probe_opts = {k: v for k, v in hs_opts.items() if k != 'full_matrix'}
        if probe_opts.get('observe_seconds') is None:
            probe_opts['observe_seconds'] = FAST_HANDSHAKE_SECONDS
        if started_monotonic is not None and accepts_started:
            probe_opts['started_monotonic'] = started_monotonic
        hs_raw = probe_capabilities(**probe_opts)
        hs_result = (
            save_receipt(output, hs_raw)
            if hs_raw.get('probe_source') in _PERSISTABLE_PROBE_SOURCES
            else hs_raw
        )
        if hs_result.get('status') != 'verified' or not hs_result.get('cleanup_confirmed'):
            _emit_check_summary(hs_opts, hs_result, output, out, plan=plan, is_last=True)
            return 1
        _prune_stale_receipts_after_fast_handshake(output, hs_result)
        passed = True
        for index, options in enumerate(plan):
            if index == hs_idx:
                result = hs_result
            else:
                result = _deterministic_profile_receipt({k: v for k, v in options.items() if k != 'full_matrix'})
            ready, stopped = _emit_check_summary(
                options, result, output, out, plan=plan, is_last=(index == len(plan) - 1),
            )
            passed = passed and ready
            if stopped:
                break
        return 0 if passed else 1

    passed = True
    for index, options in enumerate(plan):
        probe_opts = {k: v for k, v in options.items() if k != 'full_matrix'}
        if probe_opts.get('observe_seconds') is None:
            probe_opts['observe_seconds'] = FULL_MATRIX_SECONDS
        if index == 0 and started_monotonic is not None and accepts_started:
            probe_opts['started_monotonic'] = started_monotonic
        raw_res = probe_capabilities(**probe_opts)
        result = (
            save_receipt(output, raw_res)
            if raw_res.get('probe_source') in _PERSISTABLE_PROBE_SOURCES
            else raw_res
        )
        ready, stopped = _emit_check_summary(
            options, result, output, out, plan=plan, is_last=(index == len(plan) - 1),
        )
        passed = passed and ready
        if stopped:
            break
    return 0 if passed else 1


def main():
    started_monotonic = time.monotonic()
    parser = argparse.ArgumentParser(description='Explicit target-free configured executor capability probe')
    parser.add_argument('--workspace', help='Workspace root (default: $PLUMB_WORKSPACE).')
    add_probe_arguments(parser)
    args = parser.parse_args()
    return _run_plan(
        [configured_probe_options(args)],
        args.output or capability_path(),
        sys.stdout,
        started_monotonic=started_monotonic,
    )
