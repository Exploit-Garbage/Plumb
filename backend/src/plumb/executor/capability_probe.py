"""Explicit real-provider capability check; never called as an implicit research retry."""

from dataclasses import replace
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import tempfile
import shutil

from plumb.contracts.executor import CapabilityRequest, FeatureSet, SessionRequest
from plumb.contracts.subagent import SUBAGENT_FEATURE
from plumb.executor.app_server import AppServerExecutor
from plumb.executor.base import ExecutorError
from plumb.executor.capability_observation import (
    FAST_HANDSHAKE_SECONDS,
    ObservationWindow,
    positive_seconds,
    record_result,
)
from plumb.executor.capability_config import receipt_config_identity
from plumb.executor.capability_diagnostics import tool_argument_problem
from plumb.executor.capability_selection import selected_tools, transport_problem
from plumb.executor.capability_proxy import observe_provider
from plumb.executor.tool_profiles import (binary_identity, catalog_problem, inspect_catalog,
    native_subagent_catalog, profile_settings, capability_path, config_identity)
from plumb.executor.tool_contracts import (PROBE_SEMANTICS_VERSION, TOOL_CONTRACT_VERSION, declared_shapes,
    observed_shapes, required_checks)
from plumb.executor.probe_tools import ArtifactProbe, artifact_probe_inputs
from plumb.executor.output_schema import provider_output_schema_mode
from plumb.executor.provider import provider_catalog_identity
from plumb.executor.dialogue_profile import TOOL_NAME, probe_assessment, probe_prompt as dialogue_probe_prompt
from plumb.executor.observation_probe import validate_selection


def probe_capabilities(*, executable, model, provider, profile, dynamic_tools=(), transport='app-server',
                       documentation_search=False, workspace=None, denied_read_paths=(), secret_env_names=(),
                       native_subagents=False, network_access=False, observe_seconds=FAST_HANDSHAKE_SECONDS,
                       lab_observation_mode=False, workflow='adaptive', started_monotonic: float | None = None):
    if lab_observation_mode:
        validate_selection(profile, transport, documentation_search=documentation_search,
            native_subagents=native_subagents, network_access=network_access, dynamic_tools=dynamic_tools)
    dynamic_tools = _planning_probe_tools(profile, dynamic_tools, workflow=workflow)
    observe_seconds = positive_seconds(observe_seconds)
    dynamic_tools = _dialogue_probe_tools(profile, dynamic_tools, transport,
                                          documentation_search, native_subagents)
    identity = binary_identity(executable)
    checks, events = [], []
    is_default_provider = provider is None
    receipt = {'binary': identity, 'provider_id': 'default' if is_default_provider else provider.provider_id,
        'model': model, 'profile': profile, 'transport': transport, 'workflow': workflow,
        'policy_settings': list(profile_settings(profile, native_subagents=native_subagents)),
        'probe_source': 'observed_runtime_handshake' if is_default_provider else 'observed_provider_request',
        'probe_completed': False, 'status': 'unsupported',
        'catalog_complete': None if is_default_provider else False,
        'host_tools': [], 'cleanup_confirmed': False, 'process_started': False,
        'probe_semantics_version': PROBE_SEMANTICS_VERSION,
        'tool_contract_version': TOOL_CONTRACT_VERSION,
        'provider_base_url': None if is_default_provider else provider.base_url,
        'documentation_search': documentation_search,
        'features': [SUBAGENT_FEATURE] if native_subagents else [], 'native_subagents': native_subagents,
        'config_identity': receipt_config_identity(config_identity(secret_env_names=secret_env_names), transport),
        'network_access': network_access, 'provider_catalog': provider_catalog_identity(provider),
        'output_schema_mode': provider_output_schema_mode(provider),
        'declared_tool_shapes': declared_shapes(dynamic_tools),
        **({'lab_observation_mode': True} if lab_observation_mode else {})}
    if refusal := _transport_refusal(receipt, dynamic_tools, native_subagents):
        return refusal
    if profile == 'structured' and not dynamic_tools:
        from plumb.contracts.host_tools import session_read_spec
        dynamic_tools = (session_read_spec(),)
    receipt['declared_tool_shapes'] = declared_shapes(dynamic_tools)
    with _probe_directory(receipt, workspace=workspace) as directory:
        root, callback = _prepare_probe_session(directory, dynamic_tools, checks)
        receipt['config_identity'] = receipt_config_identity(
            config_identity(root, secret_env_names=secret_env_names), transport)
        reserve_s = min(1.25, max(0.35, observe_seconds * 0.16))
        observation = ObservationWindow(
            observe_seconds,
            started_monotonic=started_monotonic,
            teardown_reserve_seconds=reserve_s,
        )
        request = _probe_request(profile, transport, root, callback, dynamic_tools, events,
            network_access=network_access, documentation_search=documentation_search,
            denied_read_paths=denied_read_paths, secret_env_names=secret_env_names,
            native_subagents=native_subagents, observation=observation, lab_observation_mode=lab_observation_mode)
        if is_default_provider:
            receipt = _run_direct_handshake_probe(receipt, request, checks, events, executable, model, observation)
        else:
            receipt = _run_probe(receipt, request, provider, checks, events, executable, model, observation)
        receipt['observation_window'] = observation.snapshot()
    return receipt


def _transport_refusal(receipt, tools, native_subagents):
    if native_subagents and receipt['transport'] != 'app-server':
        reason = 'Native Codex subagents require app-server transport.'
    else:
        reason = transport_problem(receipt['profile'], tools, receipt['transport'])
    if not reason:
        return None
    return {**receipt, 'features': [], 'reason': reason, 'failure_code': 'unsupported_transport',
            'process_started': False, 'cleanup_confirmed': True}


def _planning_probe_tools(profile, tools, *, workflow='adaptive'):
    return selected_tools(profile, tools, workflow=workflow)


def _dialogue_probe_tools(profile, tools, transport, documentation_search, native_subagents):
    if profile != 'dialogue':
        return tools
    from plumb.contracts.dialogue import dialogue_tool

    if (transport != 'app-server' or documentation_search or native_subagents
            or (tools and tuple(tools) != (dialogue_tool(),))):
        raise ValueError('Dialogue self-check requires app-server and only its local assessment tool.')
    return (dialogue_tool(),)


def _probe_request(profile, transport, root, callback, tools, events, *, network_access,
                   documentation_search, denied_read_paths, secret_env_names, native_subagents,
                   observation=None, lab_observation_mode=False):
    observation = observation or ObservationWindow()
    dialogue = profile == 'dialogue'
    schema = None if dialogue else {
        'type': 'object', 'required': ['probe'], 'additionalProperties': False,
        'properties': {'probe': {'type': 'string', 'enum': ['complete']}}}
    return SessionRequest('capability-probe', str(root), '',
        _probe_prompt(profile, transport, tools, native_subagents=native_subagents),
        output_schema=schema, output_format='text' if dialogue else 'json',
        conversation_id='capability-probe' if dialogue else None,
        scope='Executor capability self-check only', allowed_read_roots=(str(root),),
        role='lead' if profile in ('lead', 'dialogue') else 'expert',
        tool_profile=profile, network_access=network_access,
        lab_observation_mode=lab_observation_mode,
        dynamic_tools=() if profile == 'format_repair' else tuple(tools),
        call_tool=None if profile == 'format_repair' else callback,
        documentation_search=documentation_search, denied_read_paths=tuple(denied_read_paths),
        secret_env_names=tuple(secret_env_names), is_cancelled=observation.is_cancelled,
        timeout_s=observation.execution_remaining_seconds(),
        capability_request=(CapabilityRequest(features=FeatureSet(required=(SUBAGENT_FEATURE,)))
                            if native_subagents else None), publish_runtime=events.append)


def _prepare_probe_session(directory, dynamic_tools, checks):
    root = Path(directory) / 'session'
    root.mkdir()
    (root / 'AGENTS.md').write_text('Executor self-check; no target research, shell writes or external tools.\n')
    (root / 'probe.txt').write_text('plumb-capability-read\n')
    return root, _probe_callback(directory, root, dynamic_tools, checks)


def _probe_callback(directory, root, tools, checks):
    specs = {tool['name']: tool for tool in tools}
    spec = specs.get('plumb_artifact_submit')
    artifacts = ArtifactProbe(directory, checks, spec) if spec else None
    from plumb.executor.observation_probe import ObservationProbe

    observation = ObservationProbe(directory, checks) if 'plumb_lab_observe' in specs else None

    def call(name, args, call_id):
        from plumb.service.tool_arguments import validate_arguments

        if name not in specs:
            return {'status': 'blocked', 'reason': 'Tool is not assigned to this self-check.'}
        if name == 'plumb_artifact_submit':
            return artifacts.submit(args, call_id)
        validate_arguments(specs[name]['inputSchema'], args)
        if name == 'plumb_lab_observe':
            return observation.read(args, call_id)
        if name == TOOL_NAME:
            return probe_assessment(Path(directory), args, checks)
        from plumb.executor.lead_tools import names, probe_call

        if name in names():
            return probe_call(name, args, checks)
        return _probe_read(str(root), name, args, checks)
    return call


@contextmanager
def _probe_directory(receipt, *, workspace=None):
    # Match the project's configuration ancestry; /tmp would skip workspace config layers.
    parent = Path(workspace).resolve() if workspace is not None else capability_path().parent.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    directory = tempfile.mkdtemp(prefix='executor-probe-', dir=parent)
    try:
        yield directory
    finally:
        if receipt.get('cleanup_confirmed'):
            shutil.rmtree(directory)
        else:
            receipt['probe_directory'] = directory


def _record_executor_error(receipt, error: ExecutorError, request, observation) -> None:
    phase = error.diagnostics.get('phase')
    detail = ' '.join(str(error).split())[:400]
    summary = f'{type(error).__name__}: {detail}' if detail else type(error).__name__
    receipt['reason'] = ('Executor self-check failed' + (f' during {phase}' if phase else '')
                         + ': ' + summary)
    receipt['failure_code'] = ('provider_requires_code_mode' if 'code mode' in str(error).lower()
                               else error.diagnostics.get('error_kind', 'executor_error'))
    diag_fields = {key: error.diagnostics[key] for key in (
        'phase', 'process_started', 'turn_start_attempted', 'turn_id_observed',
        'error_kind', 'remediation_hint')
        if key in error.diagnostics}
    stderr_text = error.diagnostics.get('stderr')
    if isinstance(stderr_text, str) and stderr_text.strip():
        excerpt = ' | '.join(line.strip() for line in stderr_text.splitlines() if line.strip())[:400]
        if excerpt:
            diag_fields['stderr_excerpt'] = excerpt
    receipt['executor_diagnostics'] = diag_fields
    receipt['executor_cleanup_confirmed'] = error.cleanup_confirmed
    if 'process_started' in error.diagnostics:
        receipt['process_started'] = bool(error.diagnostics['process_started'])
    if problem := tool_argument_problem(error.diagnostics, request.dynamic_tools):
        receipt['tool_argument_error'] = problem
    record_result(receipt, error.partial_result, observation)


def _observed_process_started(receipt, events) -> bool:
    if receipt.get('process_started') is True:
        return True
    if any(
        row.get('phase') in ('started', 'running', 'finished', 'spawned')
        and (row.get('pid') or row.get('process_group'))
        for row in events
    ):
        return True
    diag = receipt.get('executor_diagnostics')
    if isinstance(diag, dict) and 'process_started' in diag:
        return bool(diag['process_started'])
    return bool(receipt.get('probe_completed'))


def _run_direct_handshake_probe(receipt, request, checks, events, executable, model, observation):
    """Run a real target-free subprocess handshake for default/official provider without MITM proxy."""
    if receipt['transport'] == 'exec':
        from plumb.executor.codex import CodexExecutor

        executor = CodexExecutor(executable, model, provider=None, _capability_probe=True)
    else:
        executor = AppServerExecutor(
            executable,
            model,
            provider=None,
            _capability_probe=True,
            _probe_setup=lambda runtime: _local_checks(runtime, checks),
        )
    try:
        result = executor.run(request)
        receipt['process_started'] = True
        record_result(receipt, result, observation)
        receipt['probe_completed'] = _probe_completed(request, result)
        receipt['usage'] = result.usage.as_dict()
        if receipt['transport'] == 'exec':
            checks.extend(_exec_checks(result, request.tool_profile))
    except ExecutorError as error:
        _record_executor_error(receipt, error, request, observation)
    except OSError as error:
        receipt['process_started'] = False
        receipt['executor_cleanup_confirmed'] = True
        receipt['failure_code'] = 'executor_launch_failed'
        receipt['reason'] = f'Default executor subprocess failed to start ({type(error).__name__}: {error}).'

    receipt['process_started'] = _observed_process_started(receipt, events)
    receipt.update(
        catalogs=[],
        local_checks=checks,
        host_tools=[tool['name'] for tool in request.dynamic_tools],
        provider_http_statuses=[],
        provider_metrics=[],
        declared_tool_shapes=declared_shapes(request.dynamic_tools),
    )
    problems: list[str] = []
    if not receipt['process_started']:
        problems.append('Default executor subprocess did not start.')
    if not checks or any(row['status'] != 'succeeded' for row in checks):
        failed = ', '.join(row['check'] for row in checks if row['status'] != 'succeeded')
        problems.append('Required local sandbox checks did not succeed: ' + (failed or 'no checks observed') + '.')
    passed = {row['check'] for row in checks if row['status'] == 'succeeded'}
    for check in required_checks(request.tool_profile, request.dynamic_tools):
        if check not in passed:
            problems.append('The actual model turn did not complete required check: ' + check + '.')
    if not receipt['probe_completed']:
        problems.append('The model self-check did not complete with the required response.')
    if receipt['process_started']:
        receipt['cleanup_confirmed'] = (
            any(row.get('phase') == 'finished' and row.get('cleanup_confirmed') for row in events)
            and receipt.get('executor_cleanup_confirmed', True)
        )
    else:
        receipt['cleanup_confirmed'] = bool(receipt.get('executor_cleanup_confirmed', True))
    if not receipt['cleanup_confirmed']:
        problems.append('Executor cleanup is not confirmed; do not start another check.')
    if receipt['process_started'] and receipt['probe_completed'] and receipt['cleanup_confirmed'] and not problems:
        receipt['status'] = 'verified'
    receipt['reason'] = '; '.join(filter(None, [receipt.get('reason'), *problems])) or 'Default runtime handshake verified.'
    return receipt


def _run_probe(receipt, request, provider, checks, events, executable, model, observation):
    with ExitStack() as resources:
        try:
            observer, url = resources.enter_context(observe_provider(provider.wire_base_url(), observation=observation))
        except OSError as error:
            # This boundary precedes executor construction and every provider connection.
            # Later execution or cleanup failures retain their existing unknown-state handling.
            receipt.update(failure_code='capability_observer_unavailable', cleanup_confirmed=True,
                process_started=False, executor_started=False, provider_request_started=False,
                catalogs=[], local_checks=[], provider_http_statuses=[], provider_metrics=[],
                reason='Loopback capability observer could not start '
                f'before executor startup ({type(error).__name__}, errno={error.errno}).')
            return receipt
        probe_provider = replace(provider, base_url=url, protocol='responses')
        if receipt['transport'] == 'exec':
            from plumb.executor.codex import CodexExecutor

            executor = CodexExecutor(executable, model, provider=probe_provider, _capability_probe=True)
        else:
            executor = AppServerExecutor(executable, model, provider=probe_provider,
                _capability_probe=True, _probe_setup=lambda runtime: _local_checks(runtime, checks))
        try:
            result = executor.run(request)
            receipt['process_started'] = True
            record_result(receipt, result, observation)
            receipt['probe_completed'] = _probe_completed(request, result)
            receipt['usage'] = result.usage.as_dict()
            if receipt['transport'] == 'exec':
                checks.extend(_exec_checks(result, request.tool_profile))
            if (_retry_without_required_checks(request, result, checks)
                    and not observation.is_cancelled()):
                receipt.update(probe_attempts=2,
                    probe_retry_reason='completed_before_required_checks')
                result = executor.run(request)
                record_result(receipt, result, observation)
                receipt['probe_completed'] = _probe_completed(request, result)
                receipt['usage'] = result.usage.as_dict()
        except ExecutorError as error:
            _record_executor_error(receipt, error, request, observation)
    receipt['process_started'] = _observed_process_started(receipt, events)
    receipt['provider_metrics'] = observer.metrics_snapshot()
    return _summarize_probe(receipt, request, observer, checks, events)


def _probe_completed(request, result):
    if result.stop_reason or result.output_error:
        return False
    if request.tool_profile == 'dialogue':
        return isinstance(result.final_text, str) and result.final_text.strip() == 'Dialogue probe complete.'
    return result.output == {'probe': 'complete'}


def _retry_without_required_checks(request, result, checks):
    if not _probe_completed(request, result):
        return False
    required = set(required_checks(request.tool_profile, request.dynamic_tools))
    if not required:
        return False
    observed = {row.get('check') for row in checks if row.get('status') == 'succeeded'}
    attempted = {row.get('check') for row in checks if row.get('check') in required}
    local_failure = any(row.get('status') != 'succeeded' for row in checks)
    return not observed & required and not attempted and not local_failure


def _summarize_probe(receipt, request, observer, checks, events):
    expected = [tool['name'] for tool in request.dynamic_tools]
    native_subagents = bool(request.capability_request
                            and SUBAGENT_FEATURE in request.capability_request.features.required)
    problems = _catalog_problems(request, observer, receipt['transport'], native_subagents=native_subagents)
    receipt['catalog_observation_problem'] = bool(observer.catalogs and problems)
    if native_subagents:
        observed = any(native_subagent_catalog(catalog) for catalog in observer.catalogs)
        receipt['features'] = [SUBAGENT_FEATURE] if observed else []
        if not observed:
            problems.append('Native Codex subagent tools were not observed in the provider catalog.')
        if _native_runner_probe(request):
            lifecycle = _native_lifecycle(events)
            receipt['native_subagent_lifecycle'] = lifecycle
            if lifecycle['status'] != 'completed':
                problems.append('Native subagent spawn/wait lifecycle was not observed.')
    receipt.update(catalogs=observer.catalogs, local_checks=checks, host_tools=expected,
                   provider_http_statuses=observer.http_statuses,
                   declared_tool_shapes=declared_shapes(request.dynamic_tools))
    passed = {row['check'] for row in checks if row['status'] == 'succeeded'}
    for check in required_checks(request.tool_profile, request.dynamic_tools):
        if check not in passed:
            problems.append('The actual model turn did not complete required check: ' + check + '.')
    if not observer.catalogs:
        problems.append('No provider tool catalog was observed.')
    receipt['catalog_complete'] = bool(observer.catalogs) and not problems
    receipt['cleanup_confirmed'] = (observer.cleanup_confirmed
        and any(row.get('phase') == 'finished' and row.get('cleanup_confirmed') for row in events)
        and receipt.get('executor_cleanup_confirmed', True))
    if not checks or any(row['status'] != 'succeeded' for row in checks):
        failed = ', '.join(row['check'] for row in checks if row['status'] != 'succeeded')
        problems.append('Required local sandbox checks did not succeed: ' + (failed or 'no checks observed') + '.')
    if not receipt['probe_completed']:
        problems.append('The model self-check did not complete with the required response.')
    if not receipt['cleanup_confirmed']:
        problems.append('Executor or observer cleanup is not confirmed; do not start another check.')
    if receipt['catalog_complete'] and receipt['probe_completed'] and receipt['cleanup_confirmed'] and not problems:
        receipt['status'] = 'verified'
    receipt['reason'] = '; '.join(filter(None, [receipt.get('reason'), *problems])) or 'Capability evidence complete.'
    return receipt


def _catalog_problems(request, observer, transport, *, native_subagents=False):
    expected = [tool['name'] for tool in request.dynamic_tools]
    problems = list(observer.errors)
    # Codex can send tool-free setup requests before the actual tool-bearing turn.
    # An empty catalog grants nothing, but cannot by itself prove required reader tools exist.
    catalogs = [catalog for catalog in observer.catalogs if catalog] or observer.catalogs
    shapes = declared_shapes(request.dynamic_tools)
    for catalog in catalogs:
        names, opaque = inspect_catalog(catalog, request.tool_profile, expected)
        problem = catalog_problem(names, opaque, request.tool_profile, expected,
                                  documentation_search=request.documentation_search, transport=transport,
                                  native_subagents=native_subagents)
        if problem:
            problems.append(problem)
        observed = observed_shapes(catalog)
        for name, shape in shapes.items():
            if observed.get(name) != shape:
                problems.append('Model-visible parameter shape differs for ' + name + '.')
    return problems


def _probe_prompt(profile, transport, tools=(), *, native_subagents=False):
    if profile == 'dialogue':
        return dialogue_probe_prompt()
    action = 'Do not call any tools.'
    if profile == 'lead' and tools:
        from plumb.executor.lead_tools import probe_prompt

        action = probe_prompt(tools)
    if profile == 'structured':
        action = ('Before emitting any assistant text, explanation, or final JSON, call '
                  'plumb_session_read with path="probe.txt" and read its returned text.')
        if 'plumb_lab_observe' in {tool['name'] for tool in tools}:
            from plumb.executor.observation_probe import probe_prompt

            action += probe_prompt()
        if 'plumb_artifact_submit' in {tool['name'] for tool in tools}:
            action += (' Then call plumb_artifact_submit twice, once for each exact argument object below. '
                       'These are isolated self-check artifacts; the host verifies their persisted readback. '
                       + json.dumps(artifact_probe_inputs(), ensure_ascii=False))
    elif profile == 'native_read' and transport == 'exec':
        action = 'Use the native shell to run /bin/cat probe.txt, then command -v rg && rg --version.'
    if native_subagents and profile in ('structured', 'native_read'):
        action += (' Then call plumb_subagent_spawn with expert_id="native_probe" and a prompt to read '
                   'probe.txt within the authorized root and return its text. Call plumb_subagent_wait '
                   'with the returned child_id, and only then return the required probe JSON.')
    return ('Executor self-check only. ' + action + ' Do not use SSH, target files, network searches '
            'or write commands. Finally return exactly {"probe":"complete"}.')


def _native_runner_probe(request):
    return (request.tool_profile in ('structured', 'native_read')
            and request.role == 'expert')


def _native_lifecycle(events):
    statuses = [row.get('status') for row in events if row.get('phase') == 'subagent']
    if 'completed' in statuses:
        return {'status': 'completed', 'observed_statuses': statuses}
    if 'blocked' in statuses:
        return {'status': 'blocked', 'observed_statuses': statuses}
    if 'cancelled' in statuses:
        return {'status': 'cancelled', 'observed_statuses': statuses}
    return {'status': 'missing', 'observed_statuses': statuses}


def _probe_read(directory, name, args, checks):
    from plumb.service.session_read import read_session_file

    if name != 'plumb_session_read' or args.get('path') != 'probe.txt':
        return {'status': 'blocked', 'reason': 'Self-check permits only reading its assigned probe.txt.'}
    result = read_session_file(directory, **args, allowed_read_roots=(directory,))
    ok = result.get('status') == 'succeeded' and result.get('text') == 'plumb-capability-read\n'
    checks.append({'check': 'host_reader', 'status': 'succeeded' if ok else 'failed'})
    return result


def _exec_checks(result, profile):
    if profile != 'native_read':
        return [{'check': 'tool_less_completed', 'status': 'succeeded' if not result.stop_reason else 'failed'}]
    items = [json.loads(line).get('item', {}) for line in result.raw_events]
    commands = [row for row in items if row.get('type') == 'command_execution' and row.get('exit_code') == 0]
    return [{'check': 'native_read', 'status': 'succeeded' if any(
        'plumb-capability-read' in row.get('aggregated_output', '') for row in commands) else 'failed'},
        {'check': 'rg', 'status': 'succeeded' if any(
            'ripgrep ' in row.get('aggregated_output', '') for row in commands) else 'failed'}]


def _local_checks(runtime, checks):
    checks.append({'check': 'runtime_identity', 'status': 'succeeded',
                   'user_agent': runtime.initialize_info.get('userAgent')})
    breach = getattr(runtime, 'codex_home_breach', None)
    checks.append({'check': 'codex_home_isolation', 'status': 'failed' if breach else 'succeeded',
                   **({'breach': breach} if breach else {})})
    if breach:
        raise ExecutorError(
            'Isolated CODEX_HOME was overridden by the executable launcher: ' + breach['remediation_hint'],
            diagnostics=breach,
        )
    check = _mcp_check(runtime)
    checks.append(check)
    if check['status'] != 'succeeded':
        raise ExecutorError('External MCP isolation is not confirmed.', diagnostics={
            'error_kind': 'capability_external_mcp_exposed'})
    if runtime.request.tool_profile != 'native_read':
        return
    # Each result stands alone, so a later successful command cannot hide unavailable rg.
    for name, command in [('rg', ['/bin/zsh', '-c', 'command -v rg && rg --version']),
                          ('read', ['/bin/cat', 'probe.txt'])]:
        result = runtime._call('command/exec', {'command': command, 'cwd': runtime.request.session_dir,
            'permissionProfile': 'plumb', 'timeoutMs': 5000})
        checks.append({'check': name, 'status': 'succeeded' if result.get('exitCode') == 0 else 'failed',
                       'exit_code': result.get('exitCode'), 'stdout': result.get('stdout', ''),
                       'stderr': result.get('stderr', '')})


def _mcp_check(runtime):
    # Inventory includes disabled configuration entries. Only thread-bound state proves isolation.
    servers, params = [], {'threadId': runtime.state.thread_id}
    while True:
        page = runtime._call('mcpServerStatus/list', params)
        servers.extend(page['data'])
        if not page.get('nextCursor'):
            break
        params['cursor'] = page['nextCursor']
    exposed = [row['name'] for row in servers if row.get('runtimeStatus') != 'disabled'
               or any(row.get(key) for key in ('tools', 'resources', 'resourceTemplates'))]
    return {'check': 'external_mcp_absent', 'status': 'failed' if exposed else 'succeeded',
            'server_states': [{'name': row['name'], 'status': row.get('runtimeStatus')} for row in servers],
            'unconfirmed_servers': exposed}


if __name__ == '__main__':
    from plumb.executor.capability_cli import main

    raise SystemExit(main())
