"""Explicit tool contracts. A configured switch is not an observed capability."""

import json
import os
from pathlib import Path
import re
import shutil
import tomllib

from plumb.executor.base import ExecutorError
from plumb.executor.capability_contract import negotiate
from plumb.executor.capability_config import SYSTEM_CONFIG_PATH, config_identity_matches, ignored_user_layer
from plumb.executor.codex_environment import configuration_home
from plumb.executor.output_schema import provider_output_schema_mode
from plumb.executor.provider import provider_catalog_identity
from plumb.executor.capability_diagnostics import receipt_diagnostics, saved_receipt_description
from plumb.executor.capability_commands import executor_command
from plumb.executor.capability_receipts import identity_value, read_snapshot
from plumb.executor.tool_contracts import (TOOL_CONTRACT_VERSION, declared_shapes,
                                         semantic_receipt_problem, required_checks)
from plumb.contracts.subagent import SUBAGENT_TOOLS

PROFILES = ('structured', 'native_read', 'lead', 'format_repair', 'dialogue')
CAPABILITY_FILE_ENV = 'PLUMB_CODEX_CAPABILITIES'


def profile_for(request):
    if request.tool_profile != 'legacy':
        return request.tool_profile
    if request.role == 'lead':
        return 'lead'
    if request.lab_observation_mode:
        return 'structured'
    return 'structured' if request.dynamic_tools else 'native_read'


def tool_contract(request):
    contract = {'version': request.tool_contract_version, 'semantics_version': TOOL_CONTRACT_VERSION,
            'profile': profile_for(request),
            'dynamic_tools': list(request.dynamic_tools),
            'documentation_search': request.documentation_search,
            'capability_request': (request.capability_request.as_dict()
                                   if request.capability_request else None)}
    # Keep a legacy paused thread's exact contract; an enabled grant must start a new binding.
    if request.network_access:
        contract['network_access'] = True
    if request.lab_observation_mode:
        contract['lab_observation_mode'] = True
    if request.tool_result_projection != 'full':
        contract['tool_result_projection'] = request.tool_result_projection
    return contract


def compatible_tool_contracts(prior, current):
    """Compare structural execution contracts while tolerating prose description edits."""
    if not isinstance(prior, dict) or not isinstance(current, dict):
        return False
    if (prior.get('profile') != current.get('profile')
            or bool(prior.get('network_access')) != bool(current.get('network_access'))
            or bool(prior.get('lab_observation_mode')) != bool(current.get('lab_observation_mode'))
            or bool(prior.get('documentation_search')) != bool(current.get('documentation_search'))
            or prior.get('tool_result_projection', 'full') != current.get('tool_result_projection', 'full')
            or prior.get('capability_request') != current.get('capability_request')):
        return False
    try:
        return (declared_shapes(prior.get('dynamic_tools') or ())
                == declared_shapes(current.get('dynamic_tools') or ()))
    except (KeyError, TypeError, ValueError):
        return False


def profile_settings(profile, *, native_subagents=False):
    if profile not in PROFILES:
        raise capability_error('Unknown tool profile: ' + profile)
    if profile == 'dialogue' and native_subagents:
        raise capability_error('Dialogue cannot enable native subagents.')
    excluded = ['collaboration', 'clock', 'node_repl']
    if profile in ('lead', 'format_repair'):
        excluded.append('functions')
    settings = (f'features.shell_tool={str(profile == "native_read").lower()}',
                'features.code_mode_host=false',
                'features.enable_request_compression=false',
                'features.code_mode.excluded_tool_namespaces=' + json.dumps(excluded))
    return settings


def workspace_for(request=None):
    # A Session already binds the explicit CLI/API workspace; ambient defaults must not redirect it.
    if request is not None:
        for parent in Path(request.session_dir).parents:
            if parent.name.endswith('.sessions'):
                return parent.parent.resolve()
    return Path(os.environ.get('PLUMB_WORKSPACE', '.plumb')).expanduser().resolve()


def capability_path(request=None):
    location = os.environ.get(CAPABILITY_FILE_ENV)
    return (Path(location).expanduser().resolve() if location
            else workspace_for(request) / 'executor-capabilities.json')


def config_paths(cwd=None, *, include_requirements=True, include_user=True, secret_env_names=()):
    return _config_paths(cwd, configuration_home(secret_env_names),
                         include_requirements=include_requirements, include_user=include_user)


def _default_user_home() -> Path | None:
    try:
        return Path.home().resolve()
    except (RuntimeError, OSError):
        return None


def _project_config_parents(directory: Path) -> list[Path]:
    """Walk project ancestor directories up to the enclosing git root, excluding $HOME."""
    user_home = _default_user_home()
    parents: list[Path] = []
    for parent in (directory, *directory.parents):
        if user_home is not None and parent == user_home:
            # $HOME/.codex/config.toml belongs to the default user-home layer, not a project layer.
            break
        parents.append(parent)
        if (parent / '.git').exists():
            break
    return parents


def _config_paths(cwd, codex_home, *, include_requirements=True, include_user=True):
    paths = [codex_home / 'config.toml', SYSTEM_CONFIG_PATH, Path('/etc/codex/managed_config.toml')]
    if include_requirements:
        paths.append(Path('/etc/codex/requirements.toml'))
    directory = Path(cwd).resolve() if cwd else Path.cwd()
    paths.extend(parent / '.codex/config.toml' for parent in _project_config_parents(directory))
    return [path for path in dict.fromkeys(paths) if path.is_file()
            and (include_user or not ignored_user_layer(path, codex_home))]


def config_identity(cwd=None, *, secret_env_names=()):
    home = configuration_home(secret_env_names)
    identity = {'version': 2, 'home_contract': 'plumb_host_cwd/v1', 'scope': 'all_config_files',
                'codex_home': str(home), 'files': []}
    for path in _config_paths(cwd, home):
        observed = path.stat()
        identity['files'].append({'path': str(path), 'mtime_ns': observed.st_mtime_ns, 'size': observed.st_size})
    return identity


def _disabled_mcp_entry(config) -> str:
    """Build a transport-matched disabled MCP override valid under Codex --strict-config.

    Codex >= 0.166 validates each ``mcp_servers.<name>`` table both when merged with an
    inherited layer (where mixing ``command`` and ``url`` fails with ``url is not supported
    for stdio``) and when standalone (where ``{enabled=false}`` without a transport fails
    with ``invalid transport``). Matching the entry's transport kind satisfies both cases
    while ``enabled=false`` still prevents connection and tool exposure.
    """
    if isinstance(config, dict) and isinstance(config.get('url'), str) and config['url'].strip():
        return '{url="https://disabled.invalid",enabled=false}'
    return '{command="/bin/true",enabled=false}'


def disabled_mcp_settings(cwd=None, *, ignore_user_config=False, secret_env_names=()):
    paths = config_paths(cwd, include_requirements=False, include_user=not ignore_user_config,
                         secret_env_names=secret_env_names)
    servers = {}
    for path in paths:
        raw_servers = tomllib.loads(path.read_text()).get('mcp_servers', {})
        if isinstance(raw_servers, dict):
            for name, config in raw_servers.items():
                servers[name] = config
    if not servers:
        return ()
    entries = ','.join(
        f'{json.dumps(name)}={_disabled_mcp_entry(servers[name])}' for name in sorted(servers)
    )
    return ('mcp_servers={' + entries + '}',)


def binary_identity(executable):
    path = Path(shutil.which(executable) or executable).expanduser().resolve()
    with path.open('rb') as stream:
        prefix = stream.read(4096)
    if prefix.startswith(b'#!'):
        # The installed dispatcher chooses a different engine for configured providers.
        # Arbitrary wrappers cannot be identified safely by guessing their shell behavior.
        text = prefix.decode('utf-8', errors='replace')
        match = re.search(r'^ENGINE="\$HOME/([^"\n]+)"$', text, re.MULTILINE)
        if match and 'PLUMB_CODEX_PROVIDER' in text and os.environ.get('PLUMB_CODEX_PROVIDER'):
            path = Path.home() / match.group(1)
        elif 'exec /usr/local/bin/codex "$@"' in text and not os.environ.get('PLUMB_CODEX_PROVIDER'):
            path = Path('/usr/local/bin/codex').resolve()
        else:
            raise capability_error('Executable wrapper identity is unobservable; select its actual binary.')
    stat = path.stat()
    return {'path': str(path), 'size': stat.st_size, 'mtime_ns': stat.st_mtime_ns}


def capability_error(reason, *, state='unsupported', failure_code=None, receipt=None):
    return ExecutorError('executor_capability_unsupported: ' + reason, diagnostics={
        'error_kind': 'executor_capability_unsupported', 'process_started': False,
        'turn_start_attempted': False, 'retryable_startup': False,
        'capability_state': state, 'probe_failure_code': failure_code,
        'receipt_recorded_at': receipt.get('recorded_at') if receipt else None,
        **({'capability_check': 'saved_receipt', 'self_check_started': False,
            **receipt_diagnostics(receipt)} if receipt else {})})


def probe_command(request, transport):
    arguments = ['--transport', transport]
    if request.lab_observation_mode:
        arguments.extend(['--lab-observation', '--profile', profile_for(request)])
    else:
        arguments.extend(['--profile', profile_for(request)])
        if request.documentation_search:
            arguments.append('--documentation-search')
        if request.capability_request and 'subagents' in request.capability_request.features.required:
            arguments.append('--subagents')
    if profile_for(request) == 'lead' and not request.dynamic_tools:
        arguments.extend(['--workflow', 'fixed'])
    environment = ((f'{CAPABILITY_FILE_ENV}={capability_path(request)}',)
                   if os.environ.get(CAPABILITY_FILE_ENV) else ())
    return executor_command(workspace_for(request), 'check', arguments, environment=environment)


def _identity_mismatch(request, expected, receipt, guidance):
    recorded = receipt or {}
    fields = _identity_fields(recorded, expected)
    reason = '能力回执与当前执行器不匹配；失配字段：' + ', '.join(fields) + '。'
    if 'binary' in fields:
        before = recorded.get('binary') or {}
        after = expected['binary']
        reason += f' 当前二进制：{after["path"]}；回执二进制：{before.get("path", "未记录")}。'
        changed = [key for key in ('size', 'mtime_ns') if before.get(key) != after[key]]
        if changed:
            reason += ' 二进制元数据差异：' + ', '.join(changed) + '。'
    reason += f' 回执时间：{recorded.get("recorded_at", "未记录")}；回执文件：{capability_path(request)}。'
    error = capability_error(reason + guidance, state='mismatch', receipt=receipt)
    # Diagnostic values stay restricted to local binary identity; provider URLs and config
    # contents do not belong in reports. Field names identify all other mismatches.
    error.diagnostics.update(mismatched_fields=fields, expected_binary=expected['binary'],
                             receipt_binary=recorded.get('binary'))
    return error


def _identity_fields(receipt, expected):
    fields = []
    for key, value in expected.items():
        matches = identity_value(receipt, key) == value
        if key == 'config_identity':
            matches = config_identity_matches(receipt.get(key), value, expected['transport'])
        if not matches:
            fields.append(key)
    return fields


def _load_receipt(request, expected, guidance, *, snapshot=None):
    snapshot = snapshot if snapshot is not None else read_snapshot(capability_path(request))
    location = snapshot.path
    if snapshot.state == 'missing':
        raise capability_error('执行器尚未完成首次自检，缺少能力回执：' + str(location) + guidance,
                               state='missing')
    if snapshot.state:
        raise capability_error('能力回执无法读取：' + str(location) + guidance, state='unreadable')
    body = snapshot.body
    native = bool(request.capability_request
                  and 'subagents' in request.capability_request.features.required)
    rows = [row for row in body.get('profiles', [])
            if row.get('native_subagents', 'subagents' in row.get('features', ())) == native]
    matching = [row for row in reversed(rows) if not _identity_fields(row, expected)]
    # A wider catalog must not hide the latest check of this exact contract, including
    # a failed or stale check. Identity filtering still precedes contract preference.
    if matching:
        return _contract_receipt(matching, request)
    identity = {key: value for key, value in expected.items()
                if key not in ('binary', 'config_identity', 'provider_catalog')}
    prior = next((row for row in reversed(rows) if all(identity_value(row, key) == value
                                           for key, value in identity.items())), None)
    if prior is None:
        variant = expected['profile'] + (' + subagents' if native else '')
        raise capability_error('当前配置尚无 ' + variant + ' 能力回执：' + str(location) + guidance,
                               state='missing_profile')
    return prior


def _contract_receipt(matching, request):
    shapes = declared_shapes(request.dynamic_tools)
    exact = next((row for row in matching if row.get('declared_tool_shapes') == shapes), None)
    if exact is not None:
        return exact
    return next((row for row in matching if not semantic_receipt_problem(row, request)), matching[0])


def _validate_executable_contract(executable):
    if not isinstance(executable, str) or not executable.strip():
        raise capability_error('Executor executable must be non-empty text.',
                               state='unreadable', failure_code='capability_identity_unreadable')
    explicit = (os.path.sep in executable
                or (os.path.altsep is not None and os.path.altsep in executable)
                or Path(executable).is_absolute())
    if explicit:
        path = Path(executable).expanduser()
        if not (path.is_file() and os.access(path, os.X_OK)):
            raise capability_error(
                f'Configured Codex executable is missing or not executable: {executable}',
                state='unreadable', failure_code='capability_identity_unreadable')


def _validate_provider_contract(provider, model):
    try:
        provider_output_schema_mode(provider)
    except ValueError as error:
        raise capability_error(str(error), state='unsupported',
                               failure_code='invalid_provider_config') from error
    if provider is None:
        return None
    try:
        provider.validate_for_run(model)
    except ValueError as error:
        raise capability_error(str(error), state='unsupported',
                               failure_code='invalid_provider_config') from error
    try:
        return provider_catalog_identity(provider)
    except (OSError, ValueError) as error:
        raise capability_error('Provider model catalog is unreadable: ' + str(error),
                               state='unreadable', failure_code='capability_identity_unreadable') from error


def _validate_tool_declarations(tools):
    seen = set()
    for spec in tools:
        if (not isinstance(spec, dict)
                or spec.get('type') not in (None, 'function')
                or not isinstance(spec.get('name'), str) or not spec['name'].strip()
                or not isinstance(spec.get('inputSchema'), dict)):
            raise capability_error('Host tool declaration is malformed.',
                                   state='unsupported', failure_code='invalid_tool_schema')
        if spec['name'] in seen:
            raise capability_error(f'Duplicate host tool declaration: {spec["name"]}',
                                   state='unsupported', failure_code='invalid_tool_schema')
        seen.add(spec['name'])
    try:
        return declared_shapes(tools)
    except (KeyError, TypeError, ValueError) as error:
        raise capability_error('Host tool inputSchema is invalid: ' + str(error),
                               state='unsupported', failure_code='invalid_tool_schema') from error


def require_capability(request, executable, model, provider, transport):
    from plumb.executor.capability_selection import transport_problem
    from plumb.executor.dialogue_profile import request_problem
    from plumb.executor.observation_policy import validate_request
    from plumb.executor.native_goal_capability import (
        native_goal_requested, require_native_goal, validate_native_goal,
    )

    validate_request(request, transport)
    profile = profile_for(request)
    if profile not in PROFILES:
        raise capability_error('Unknown tool profile: ' + str(profile))
    if reason := transport_problem(profile, request.dynamic_tools, transport):
        raise capability_error(reason, failure_code='unsupported_transport')
    if problem := request_problem(request, transport):
        raise capability_error(problem)
    if profile == 'format_repair' and (request.thread_id or request.dynamic_tools or request.call_tool):
        raise capability_error('Format repair must start an isolated thread without research tools.')

    _validate_executable_contract(executable)
    catalog_id = _validate_provider_contract(provider, model)
    shapes = _validate_tool_declarations(request.dynamic_tools)

    is_native_goal = native_goal_requested(request)
    if is_native_goal:
        validate_native_goal(request, transport)
    native_subagents = bool(request.capability_request
                            and 'subagents' in request.capability_request.features.required)
    policy = list(profile_settings(profile, native_subagents=native_subagents))

    available_features = []
    available_parameters = []
    if transport == 'app-server':
        available_features.append('images')
        if profile in ('structured', 'native_read') and not request.lab_observation_mode and not is_native_goal:
            available_features.append('subagents')
        if profile == 'structured' and request.role == 'expert' and not native_subagents:
            available_features.append('native_goal')
            available_parameters.append('native_goal_objective')

    receipt = {
        'status': 'verified',
        'probe_source': 'deterministic_contract',
        'probe_completed': True,
        'catalog_complete': True,
        'cleanup_confirmed': True,
        'profile': profile,
        'transport': transport,
        'model': model,
        'provider_id': provider.provider_id if provider else 'default',
        'provider_catalog': catalog_id,
        'output_schema_mode': provider_output_schema_mode(provider),
        'features': available_features,
        'parameters': available_parameters,
        'native_subagents': native_subagents,
        'documentation_search': request.documentation_search,
        'network_access': request.network_access,
        'lab_observation_mode': request.lab_observation_mode,
        'host_tools': [tool['name'] for tool in request.dynamic_tools],
        'declared_tool_shapes': shapes,
        'policy_settings': policy,
    }
    if request.capability_request:
        negotiation = negotiate(request.capability_request, receipt)
        if not negotiation.supported:
            error = capability_error(
                'Requested executor capabilities are not supported by the selected transport or profile.',
                state='unsupported')
            error.diagnostics.update(negotiation.diagnostics(),
                                     requested_capabilities=request.capability_request.as_dict())
            raise error
    if is_native_goal:
        receipt['native_goal_runtime'] = require_native_goal(request, executable, model, provider)
    return receipt


def _require_ordinary_capability(request, executable, model, provider, transport):
    return require_capability(request, executable, model, provider, transport)


def capability_identity(request, executable, model, provider, transport):
    from plumb.executor.dialogue_profile import request_problem

    if problem := request_problem(request, transport):
        raise capability_error(problem)
    if profile_for(request) == 'format_repair' and (request.thread_id or request.dynamic_tools or request.call_tool):
        raise capability_error('Format repair must start an isolated thread without research tools.')
    try:
        schema_mode = provider_output_schema_mode(provider)
    except ValueError as error:
        raise capability_error(str(error), state='unsupported',
                               failure_code='invalid_provider_config') from error
    return {'binary': binary_identity(executable), 'profile': profile_for(request), 'model': model,
            'provider_id': provider.provider_id if provider else 'default', 'transport': transport,
            'provider_base_url': provider.base_url if provider else None,
            'provider_catalog': provider_catalog_identity(provider),
            'output_schema_mode': schema_mode,
            'documentation_search': request.documentation_search, 'network_access': request.network_access,
            'lab_observation_mode': request.lab_observation_mode,
            'config_identity': config_identity(request.session_dir, secret_env_names=request.secret_env_names)}


def require_ordinary_receipt(request, expected, *, snapshot=None):
    profile, transport = expected['profile'], expected['transport']
    native_subagents = bool(request.capability_request
                            and 'subagents' in request.capability_request.features.required)
    guidance = '；请在系统终端运行自检（不在 Plumb 对话输入框执行、不恢复研究任务）：' + probe_command(request, transport)
    receipt = request.capability_receipt
    if receipt is None:
        receipt = _load_receipt(request, expected, guidance, snapshot=snapshot)
    if not receipt or _identity_fields(receipt, expected):
        raise _identity_mismatch(request, expected, receipt, guidance)
    if request.capability_request:
        negotiation = negotiate(request.capability_request, receipt)
        if not negotiation.supported:
            error = capability_error('请求的执行器能力未在已观测回执中满足。' + guidance,
                                     state='unsupported', receipt=receipt)
            error.diagnostics.update(negotiation.diagnostics(),
                                     requested_capabilities=request.capability_request.as_dict())
            raise error
    if receipt.get('policy_settings') != list(profile_settings(profile, native_subagents=native_subagents)):
        raise capability_error('能力回执已过期：工具策略已更新，当前配置尚未完成自检；'
                               '本次未启动执行器。回执：' + str(capability_path(request)) + guidance,
                               state='stale', receipt=receipt)
    if problem := semantic_receipt_problem(receipt, request):
        raise capability_error(problem + guidance, state='stale', receipt=receipt)
    return _require_observed_receipt(request, receipt, profile, native_subagents, guidance)


def _require_observed_receipt(request, receipt, profile, native_subagents, guidance):
    probe_source = receipt.get('probe_source')
    if probe_source == 'observed_runtime_handshake':
        if (receipt.get('status') != 'verified'
                or receipt.get('provider_id') != 'default'
                or receipt.get('process_started') is not True
                or not receipt.get('probe_completed')
                or not receipt.get('cleanup_confirmed')):
            reason = receipt.get('reason', 'Default runtime handshake evidence is incomplete.')
            code = receipt.get('failure_code')
            raise capability_error(saved_receipt_description(receipt) + (f' [{code}]' if code else '')
                                   + '：' + reason + guidance,
                                   state='unverified', failure_code=code, receipt=receipt)
        passed = {row['check'] for row in receipt.get('local_checks', []) if row['status'] == 'succeeded'}
        if not set(required_checks(profile, request.dynamic_tools)) <= passed:
            raise capability_error('Required tool roundtrips were not observed.' + guidance, state='unverified')
        return receipt
    if (receipt.get('status') != 'verified' or receipt.get('catalog_complete') is not True
            or probe_source != 'observed_provider_request'
            or not receipt.get('probe_completed') or not receipt.get('cleanup_confirmed')):
        reason = receipt.get('reason', 'Actual tool catalog or required execution/cleanup evidence is incomplete.')
        code = receipt.get('failure_code')
        raise capability_error(saved_receipt_description(receipt) + (f' [{code}]' if code else '')
                               + '：' + reason + guidance,
                               state='unverified', failure_code=code, receipt=receipt)
    if (native_subagents and profile in ('structured', 'native_read')
            and receipt.get('native_subagent_lifecycle', {}).get('status') != 'completed'):
        raise capability_error('Native subagent spawn/wait evidence is missing from the verified probe.'
                               + guidance, state='unverified', receipt=receipt)
    required = {tool['name'] for tool in request.dynamic_tools}
    if not required.issubset(set(receipt.get('host_tools', []))):
        raise capability_error('Required hosted tools were not observed in the verified catalog.' + guidance)
    passed = {row['check'] for row in receipt.get('local_checks', []) if row['status'] == 'succeeded'}
    if not set(required_checks(profile, request.dynamic_tools)) <= passed:
        raise capability_error('Required tool roundtrips were not observed.' + guidance, state='unverified')
    return receipt


def inspect_catalog(tools, profile, expected_host_tools):
    """Accept only explicit tool declarations; opaque executor namespaces stay unverified."""
    names, opaque = [], []
    for row in tools:
        kind = row.get('type')
        if kind == 'namespace':
            nested, incomplete = inspect_catalog(row.get('tools', []), profile, expected_host_tools)
            names.extend(nested)
            opaque.extend(incomplete)
        elif kind == 'function':
            name = row.get('name') or row.get('function', {}).get('name', '')
            names.append(name)
            if name in ('exec', 'code_mode', 'tool_search'):
                opaque.append(name)
        else:
            name = row.get('name') or kind
            names.append(name)
            if name in ('exec', 'code_mode', 'functions', 'tool_search'):
                opaque.append(name)
    return names, opaque


def native_subagent_catalog(catalog):
    """Return true when the observed catalog exposes Plumb's subagent bridge without raw collaboration."""
    names, opaque = inspect_catalog(catalog, 'structured', SUBAGENT_TOOLS)
    if opaque:
        return False
    raw_collaboration = {'collaboration', 'spawn_agent', 'wait', 'wait_agent', 'close_agent',
                         'send_input', 'resume_agent', 'send_message', 'followup_task',
                         'interrupt_agent', 'list_agents'}
    return set(SUBAGENT_TOOLS).issubset(names) and not raw_collaboration.intersection(names)


def catalog_problem(names, opaque, profile, expected, *, documentation_search=False, transport='exec',
                    native_subagents=False):
    if profile == 'dialogue':
        from plumb.executor.dialogue_profile import TOOL_NAME

        if (transport != 'app-server' or set(expected) != {TOOL_NAME}
                or documentation_search or native_subagents):
            return 'Dialogue catalog may expose only its local assessment capability.'
    if opaque:
        return 'Nested tool catalog is not observable: ' + ', '.join(opaque)
    native = {'exec_command', 'write_stdin', 'shell', 'shell_command'} if profile == 'native_read' else set()
    bridge = set(SUBAGENT_TOOLS) if native_subagents else set()
    hosted = {'web_search', 'web_search_preview'} if documentation_search else set()
    # app-server answers this control request with empty answers; it grants no research access.
    controls = {'request_user_input'} if transport == 'app-server' else set()
    unknown = set(names) - set(expected) - native - hosted - controls - bridge
    if unknown:
        return 'Tools outside the declared profile remain exposed: ' + ', '.join(sorted(unknown))
    if not set(expected).issubset(names):
        return 'Required hosted tools are absent from the actual provider request.'
    if documentation_search and not set(names).intersection(hosted):
        return 'Authorized documentation search is missing from the actual provider request.'
    if profile == 'native_read' and not set(names).intersection(native):
        return 'Native command tool is required but absent from the actual provider request.'
    if native_subagents and not bridge.issubset(names):
        return 'Subagent bridge tools are absent from the actual provider request.'
    return None
