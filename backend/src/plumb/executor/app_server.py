"""Persistent Codex threads and live text over the local app-server stdio protocol.

The Kernel owns Agent identity, authorization and delivery acceptance. This adapter owns one
process for one attempt and resumes only the explicit thread supplied by that Kernel.
"""

import inspect
import json
import math
import os
import time
from dataclasses import replace
from pathlib import Path

from plumb.contracts import SessionRequest, SessionResult
from plumb.contracts.app_server import AppServerPolicy
from plumb.contracts.callable_compat import supports_kwarg
from plumb.context.accounting import provider_input_precheck
from plumb.executor.base import Executor, ExecutorError
from plumb.executor.host_calls import answer_tool
from plumb.executor.codex import (
    MODEL_ENV, CodexError, _parse_events, _policy_config, _preflight_reason,
    _prepare_prompt, _unstarted_result, _web_search_mode,
)
from plumb.executor.codex_environment import auth_denied_paths, prepare_isolated_codex_home
from plumb.executor.output_schema import provider_output_schema_mode, resolve_wire_output_schema
from plumb.executor.provider import CodexProvider
from plumb.executor.app_server_protocol import Notification
from plumb.executor.app_server_state import TurnState
from plumb.executor.app_server_transport import AppServerTransport, RpcError
from plumb.executor.app_server_startup import STARTING_SLOTS, StartupCancelled
from plumb.executor.app_server_steering import Steering
from plumb.executor.observation_policy import validate_request
from plumb.executor.session_lease import maybe_extend_session_lease


INTERRUPT_TIMEOUT_SECONDS = 3.0
STEER_POLL_INTERVAL_SECONDS = 0.25
MAX_POLL_BATCH_MESSAGES = 64
MAX_POLL_BATCH_SECONDS = 0.015
TIMELY_COMPLETION_DRAIN_SECONDS = 5.0


class _Cancelled(Exception):
    pass


class _TimedOut(Exception):
    pass


class ProtocolTimeout(CodexError):
    def __init__(self, method, seconds):
        super().__init__(f'Codex app-server {method} did not acknowledge within '
                         f'protocol deadline ({seconds:g}s)', diagnostics={'error_kind': 'protocol_timeout'})


def _supports_watch_response(transport):
    if isinstance(transport, AppServerTransport):
        return True
    send = getattr(transport, 'send', None)
    if send is None:
        return False
    try:
        parameters = inspect.signature(send).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(param.kind == inspect.Parameter.VAR_KEYWORD or param.name == 'watch_response'
               for param in parameters)


def _native_subagents_requested(request):
    capability = request.capability_request
    return bool(capability and 'subagents' in capability.features.required)


def _without_subagents_capability(request):
    from plumb.contracts.executor import FeatureSet

    capability = request.capability_request
    if capability is None:
        return request
    remaining_required = tuple(name for name in capability.features.required if name != 'subagents')
    remaining_optional = tuple(name for name in capability.features.optional if name != 'subagents')
    if not (remaining_required or remaining_optional or capability.features.parameters):
        if capability.profile is None:
            return replace(request, capability_request=None)
        return replace(
            request,
            capability_request=replace(capability, features=FeatureSet()),
        )
    return replace(
        request,
        capability_request=replace(
            capability,
            features=FeatureSet(
                required=remaining_required,
                optional=remaining_optional,
                parameters=capability.features.parameters,
            ),
        ),
    )


def _native_goal_requested(request):
    capability = request.capability_request
    return bool(capability and 'native_goal' in capability.features.required)


def _rollout_missing(error):
    message = error.body.get('message', error.body)
    return 'no rollout found for thread id' in str(message).lower()


def _looks_like_strict_config_error(message: str, stderr: str) -> bool:
    combined = f'{message or ""}\n{stderr or ""}'.lower()
    markers = (
        'unknown field',
        'config.toml',
        '--strict-config',
        'failed to parse config',
        'error loading config',
        'invalid configuration',
        'invalid config',
        'invalid transport',
        'url is not supported for stdio',
        'mcp_servers',
    )
    return any(marker in combined for marker in markers)


def _extract_stderr_error_detail(stderr: str) -> str | None:
    lines = (stderr or '').splitlines()
    for index, line in enumerate(lines):
        if line.startswith('Error: '):
            detail = line.removeprefix('Error: ').strip()
            if index + 1 < len(lines):
                context = lines[index + 1].strip()
                if context.startswith('in `'):
                    detail = f'{detail} ({context})'
            return detail
    return None


def _native_goal_active(request):
    return _native_goal_requested(request) and not getattr(request, 'finalization_only', False)


def _native_subagents_active(request):
    return _native_subagents_requested(request) and not getattr(request, 'finalization_only', False)


def _runtime_type(request):
    if _native_goal_active(request):
        from plumb.executor.native_goal_runtime import NativeGoalRuntime

        return NativeGoalRuntime
    return _Runtime


def _build_args(executable, roots, role, provider, *, runtime_dir=None, denied_paths=(),
                documentation_search=False, tool_profile='legacy', cwd=None,
                native_subagents=False, native_goal=False, network_access=False, secret_env_names=()):
    # app-server 0.163 has no --ignore-user-config. Every execution boundary is overlaid;
    # account credentials stay in the normal Codex home; runtime databases stay with this agent.
    args = [executable, 'app-server', '--strict-config', '--listen', 'stdio://']
    settings = _policy_config(roots, role, denied_paths=denied_paths,
                              documentation_search=documentation_search, tool_profile=tool_profile, cwd=cwd,
                              native_subagents=native_subagents, network_access=network_access,
                              secret_env_names=secret_env_names)
    if native_goal:
        settings += ('features.goals=true',)
    if runtime_dir is not None:
        settings += (f'sqlite_home={json.dumps(str(runtime_dir / "state"))}',
                     f'log_dir={json.dumps(str(runtime_dir / "logs"))}')
    if provider is not None:
        settings += provider.config_overrides()
    for setting in settings:
        args.extend(('-c', setting))
    return tuple(args)


class AppServerExecutor(Executor):
    runtime_protocol = 'codex-handshake/v1'
    supports_host_tools = True

    def __init__(self, executable='codex', model=None, *, provider=None, policy=None,
                 _capability_probe=False, _probe_setup=None):
        self.executable = executable
        self.model = model if model is not None else os.environ.get(MODEL_ENV)
        self.provider = provider if provider is not None else CodexProvider.from_env()
        self.policy = policy if policy is not None else AppServerPolicy.from_env()
        self._capability_probe, self._probe_setup = _capability_probe, _probe_setup

    def preflight(self, request):
        from plumb.executor.preflight import require_preflight

        return require_preflight(self, request, 'app-server')

    def prepare_dialogue(self, request):
        """Select the optional dialogue capability using existing observations only."""
        from plumb.executor.tool_profiles import require_capability

        try:
            receipt = require_capability(request, self.executable, request.model or self.model,
                                         self.provider, 'app-server')
        except ExecutorError as error:
            if error.diagnostics.get('error_kind') != 'executor_capability_unsupported':
                raise
            return None
        return replace(request, capability_receipt=receipt)

    def run(self, request: SessionRequest) -> SessionResult:
        validate_request(request, 'app-server')
        reason = _preflight_reason(request)
        if reason is not None:
            return _unstarted_result(request.task_id, reason)
        model = request.model or self.model
        from plumb.executor.tool_profiles import require_capability, profile_for

        request = replace(request, tool_profile=profile_for(request))
        native_probe = self._capability_probe and _native_subagents_requested(request)
        if not self._capability_probe:
            try:
                receipt = require_capability(request, self.executable, model, self.provider, 'app-server')
            except ExecutorError as error:
                if (
                    _native_subagents_requested(request)
                    and request.role == 'expert'
                    and request.tool_profile in ('structured', 'native_read')
                    and not request.lab_observation_mode
                    and error.diagnostics.get('error_kind') == 'executor_capability_unsupported'
                    and (
                        error.diagnostics.get('capability_state') in ('missing_profile', 'unverified')
                        or 'subagents' in (error.diagnostics.get('missing_features') or ())
                    )
                ):
                    request = _without_subagents_capability(request)
                    receipt = require_capability(request, self.executable, model, self.provider, 'app-server')
                else:
                    raise
            request = replace(request, capability_receipt=receipt)
        elif native_probe:
            # The explicit probe must exercise the bridge before a verified receipt exists.
            # _summarize_probe still fails closed if the provider catalog or child lifecycle
            # evidence is missing.
            request = replace(request, capability_receipt={'features': ['subagents']})
        try:
            if self.provider is not None:
                self.provider.validate_for_run(model)
            output_schema_mode = provider_output_schema_mode(self.provider)
        except ValueError as error:
            raise CodexError(str(error), partial_result=_unstarted_result(
                request.task_id, 'executor_error'), diagnostics={
                    'phase': 'pre_start', 'process_started': False,
                    'turn_start_attempted': False, 'retryable_startup': False,
                    'error_kind': 'executor_config_invalid',
                }) from error
        native_goal_active = _native_goal_active(request)
        native_subagents_active = _native_subagents_active(request)
        wire_schema = resolve_wire_output_schema(request.output_schema, mode=output_schema_mode)
        prompt = _prepare_prompt(
            request, current_attempt=True, include_schema=not native_goal_active,
            wire_schema=wire_schema,
        )
        precheck = provider_input_precheck(prompt, wire_schema, request.dynamic_tools)
        if not precheck['within_limit']:
            raise CodexError(
                'Codex app-server input exceeds the 1,048,576-character provider limit before transport start.',
                partial_result=_unstarted_result(request.task_id, 'executor_error'),
                diagnostics={'error_kind': 'input_limit', 'phase': 'pre_start',
                             'process_started': False, 'turn_start_attempted': False,
                             'observed_utf8_bytes': precheck['total_bytes']})
        runtime_dir = Path(request.agent_dir or request.session_dir) / '.codex-runtime'
        runtime_dir.mkdir(parents=True, exist_ok=True)
        codex_home, isolation_info = prepare_isolated_codex_home(
            runtime_dir,
            provider=self.provider,
            secret_env_names=request.secret_env_names,
            include_user_config=True,
            migrate_thread_id=(request.thread_id if request.native_goal_resume else None),
        )
        denied_paths = tuple(dict.fromkeys((
            *request.denied_read_paths,
            *auth_denied_paths(Path(isolation_info['host_codex_home']), codex_home),
        )))
        args = _build_args(self.executable, request.allowed_read_roots, request.role, self.provider,
                           runtime_dir=runtime_dir, denied_paths=denied_paths,
                           documentation_search=request.documentation_search, tool_profile=request.tool_profile,
                           cwd=request.session_dir, secret_env_names=request.secret_env_names,
                           native_subagents=native_subagents_active,
                           native_goal=native_goal_active, network_access=request.network_access)
        transport = AppServerTransport(
            args, request,
            codex_home=codex_home,
            isolated_codex_home=(codex_home if isolation_info['isolated'] else None),
            codex_home_info=isolation_info,
            runtime_dir=runtime_dir,
        )
        runtime = _runtime_type(request)(transport, request, model, self.policy,
                           enable_native_subagents=(not self._capability_probe or native_probe))
        runtime.capability_probe = bool(self._capability_probe)
        runtime.probe_setup = self._probe_setup
        runtime.output_schema_mode = output_schema_mode
        return runtime.run(prompt)


class _Runtime:
    def __init__(self, transport, request, model, policy=None, *, enable_native_subagents=True,
                 output_schema_mode=None):
        validate_request(request, 'app-server')
        self.transport, self.model = transport, model
        self.output_schema_mode = output_schema_mode
        self.subagent_bridge = None
        self.subagent_runner = None
        self._base_call_tool = request.call_tool
        if (enable_native_subagents and _native_subagents_active(request)
                and request.role == 'expert' and request.tool_profile != 'format_repair'):
            from pathlib import Path
            from plumb.executor.native_subagent import NativeAppServerSubagentRunner
            from plumb.executor.subagent_bridge import SubagentBridge, subagent_tool_specs

            self.request = request
            self.subagent_runner = NativeAppServerSubagentRunner(self)
            self.subagent_bridge = SubagentBridge(
                parent_task_id=request.task_id,
                parent_session_id=Path(request.session_dir).name,
                parent_agent_id=request.agent_id or request.task_id,
                scope=request.scope,
                read_roots=request.allowed_read_roots,
                receipt=request.capability_receipt,
                runner=self.subagent_runner,
            )
            tools = tuple(request.dynamic_tools)
            tools += tuple(spec for spec in subagent_tool_specs()
                           if spec['name'] not in {tool['name'] for tool in tools})
            self.request = replace(request, dynamic_tools=tools, call_tool=self._call_tool)
        else:
            self.request = request
        self.state = TurnState(self.request)
        self.responses = {}
        self.steering = Steering(self)
        self.phase = 'spawn'
        self.pending_tools = []
        self.policy = policy or AppServerPolicy()
        self.starting_slot = None
        self.rpc = {}
        self.rpc_started = None
        self.request_timeout_s = (
            float(request.timeout_s)
            if request.timeout_s is not None and math.isfinite(request.timeout_s) and request.timeout_s > 0
            else None
        )
        raw_idle = getattr(request, 'idle_timeout_s', None)
        self.idle_timeout_s = (
            float(raw_idle)
            if raw_idle is not None and math.isfinite(raw_idle) and raw_idle > 0
            else None
        )
        now = time.monotonic()
        self.started_at = now
        self._lease_started_at = now
        self.deadline = now + self.request_timeout_s if self.request_timeout_s is not None else None
        self.last_turn_activity = now
        self.in_host_tool_call = False
        self.tool_calls_count = 0
        self._last_steer_check = 0.0
        self._bypass_deadline_for_child_stop = False
        self.codex_home_breach = None
        self.capability_probe = False

    def _call_tool(self, name, arguments, call_id):
        from plumb.contracts.subagent import SUBAGENT_TOOLS

        if name in SUBAGENT_TOOLS:
            if self.subagent_bridge is None:
                return {'status': 'blocked', 'error': 'Native subagent bridge is not enabled for this role.'}
            return self.subagent_bridge.call(name, arguments, call_id=call_id)
        if self._base_call_tool is None:
            return {'status': 'blocked', 'error': 'Tool is not enabled by the Plumb authorization.'}
        return self._base_call_tool(name, arguments, call_id)

    def run(self, prompt):
        failure, stopped = None, None
        try:
            self._start_transport()
            stopped = self._execute(prompt)
        except (_Cancelled, StartupCancelled):
            stopped = 'cancelled'
        except _TimedOut:
            stopped = 'timeout'
        except (ExecutorError, OSError, KeyError, TypeError, ValueError) as error:
            failure = error
        finally:
            failure = self._shutdown(failure, stopped)
        if failure is not None:
            self._raise_failure(failure)
        if self.transport.process is None:
            return _unstarted_result(self.request.task_id, stopped or 'executor_error')
        code = self.transport.process.returncode if self.transport.process else None
        if stopped is None and code != 0 and not self.transport.forced_shutdown:
            self._raise_failure(CodexError(f'Codex app-server exited {code}'))
        self.phase = 'result'
        try:
            self._finalize_usage(stopped)
            return self.state.result(self.transport.raw, stopped)
        except (CodexError, KeyError, TypeError, ValueError) as error:
            self._raise_failure(error)

    def _shutdown(self, failure, stopped):
        try:
            self.steering.abort(stopped or ('executor_error' if failure else 'turn_finished'), cause=failure)
        except Exception as error:
            failure = error
        try:
            self._close(failure=failure, stopped=stopped)
        except CodexError as error:
            if failure is not None:
                error.diagnostics['prior_error'] = self._prior_failure(failure)
                error.cleanup_confirmed = error.cleanup_confirmed and getattr(failure, 'cleanup_confirmed', True)
            self.phase, failure = 'cleanup', error
        finally:
            # The startup allowance is released even if receipt publication failed;
            # durable Session ownership still fences unconfirmed process cleanup.
            self._release_startup()
        return failure

    def _prior_failure(self, failure):
        diagnostics = getattr(failure, 'diagnostics', {})
        kind = 'protocol_timeout' if isinstance(failure, ProtocolTimeout) else 'executor_error'
        return {'phase': self.phase, 'message': str(failure),
                'error_kind': diagnostics.get('error_kind', kind),
                **{key: diagnostics[key] for key in ('cleanup_dependencies', 'remote_call_started')
                   if key in diagnostics}}

    def _execute(self, prompt):
        self._thread()
        if getattr(self, 'probe_setup', None):
            self.probe_setup(self)
        self._start_turn(prompt)
        return self._await_turn()

    def _close(self, *, failure=None, stopped=None):
        fast_abort = bool(stopped is not None or failure is not None or getattr(self, 'capability_probe', False))
        if supports_kwarg(self.transport.close, 'fast_abort'):
            self.transport.close(fast_abort=fast_abort)
        else:
            self.transport.close()

    def _start_transport(self):
        self.phase = 'startup_wait'
        self.starting_slot = STARTING_SLOTS.acquire(self.request, self.policy.max_starting)
        if self._cancelled():
            raise _Cancelled()
        if self._timed_out():
            raise _TimedOut()
        self.phase = 'spawn'
        self.transport.start()
        self._initialize()
        self._release_startup()

    def _release_startup(self):
        if self.starting_slot is not None:
            self.starting_slot.release()
            self.starting_slot = None

    def _finalize_usage(self, stopped):
        self.state.usage_finalization_observed = True
        self.state.usage_forced_shutdown = bool(self.transport.forced_shutdown)
        # Completion and usage are distinct notifications. Drain the captured tail after
        # shutdown so a queued final total is counted without replaying UI frames.
        raw = self.transport.raw
        if stopped and not raw.endswith('\n'):
            raw = raw.rpartition('\n')[0]
        for message in _parse_events(raw):
            event = Notification(message)
            self.state.observe_child_usage(event)
            if self.subagent_runner:
                self.subagent_runner.observe_usage(event)
            if message.get('method') == 'thread/tokenUsage/updated':
                self.state.notification(message)
        # A completed turn can leave the persistent server waiting on stdin. Killing that
        # idle server during cleanup does not invalidate its already reported turn usage;
        # stopped/failed turns and missing resume baselines remain incomplete in TurnState.
        completed = self.state.completed or {}
        confirmed_usage = (stopped is None and completed.get('id') == self.state.turn_id
                           and completed.get('status') == 'completed' and self.state.usage().complete)
        if self.transport.forced_shutdown and not confirmed_usage:
            self.state.usage_complete = False
            self.state.usage_forced_shutdown_invalidated = True

    def _raise_failure(self, error):
        try:
            self._finalize_usage('executor_error')
        except (CodexError, KeyError, TypeError, ValueError):
            # A malformed tail cannot replace the original failure or erase counters already observed.
            pass
        partial = self.state.result(self.transport.raw, 'executor_error')
        message = str(error)
        detail = _extract_stderr_error_detail(self.transport.diagnostics.get('stderr', ''))
        if detail and 'closed' in message:
            message += ': ' + detail
        diagnostics = {**getattr(error, 'diagnostics', {}), **self.transport.diagnostics,
                       'phase': self.phase,
                       'rpc': self.rpc,
                       'turn_start_attempted': self.state.starting,
                       'turn_id_observed': self.state.turn_id is not None}
        if getattr(self, 'last_timeout_kind', None):
            diagnostics.setdefault('timeout_kind', self.last_timeout_kind)
        if self.state.completed and self.state.completed.get('error'):
            diagnostics.setdefault('provider_error', self.state.completed['error'])
        diagnostics['retryable_startup'] = (isinstance(error, ProtocolTimeout)
            and self.phase == 'initialize' and not self.state.starting
            and getattr(error, 'cleanup_confirmed', True))
        if (self.phase in ('spawn', 'initialize') and not self.state.starting
                and not diagnostics['retryable_startup']
                and _looks_like_strict_config_error(message, self.transport.diagnostics.get('stderr', ''))):
            diagnostics['error_kind'] = 'executor_config_invalid'
            diagnostics['remediation_hint'] = (
                '检测到 Codex 配置文件（如 ~/.codex/config.toml）包含 --strict-config 不识别的字段或语法错误；'
                '请移除未知字段（或使用干净的 CODEX_HOME）后执行 /continue 恢复，无需重复自动重试。'
            )
            if not diagnostics.get('config_identity'):
                try:
                    from plumb.executor.tool_profiles import configuration_home
                    diagnostics['config_identity'] = str(configuration_home())
                except Exception:
                    pass
        message = f'Codex app-server failed during {self.phase}: {message}'
        raise CodexError(message, cleanup_confirmed=getattr(error, 'cleanup_confirmed', True),
                         partial_result=partial, raw_stdout=self.transport.raw,
                         diagnostics=diagnostics) from error

    def _initialize(self):
        self.initialize_info = self._call('initialize', {
            'clientInfo': {'name': 'plumb', 'title': 'Plumb', 'version': '1.0.0'},
            'capabilities': {'experimentalApi': True}})
        self.transport.write({'method': 'initialized'})

    def _thread(self):
        from plumb.executor.tool_profiles import compatible_tool_contracts, tool_contract

        contract = tool_contract(self.request)
        resume = bool(self.request.thread_id
                      and compatible_tool_contracts(self.request.prior_tool_contract, contract)
                      and self.request.tool_profile != 'format_repair')
        self.state.select_thread(resumed=resume)
        params = {'cwd': self.request.agent_dir or self.request.session_dir,
                  'approvalPolicy': 'never', 'permissions': 'plumb', 'runtimeWorkspaceRoots': []}
        # Resume must replace the previous attempt's hosted-search grant as well as its cwd.
        params['config'] = {'web_search': _web_search_mode(
            self.request.role, self.request.documentation_search)}
        if self.model:
            params['model'] = self.model
        method = 'thread/resume' if resume else 'thread/start'
        ephemeral = self.request.tool_profile == 'format_repair'
        if resume:
            params.update(threadId=self.request.thread_id, excludeTurns=True)
        else:
            params['ephemeral'] = ephemeral
            if self.request.dynamic_tools:
                params['dynamicTools'] = list(self.request.dynamic_tools)
        result, resume = self._open_thread(method, params, resume, ephemeral=ephemeral)
        self.thread_info = result['thread']
        self.state.thread_id = result['thread']['id']
        if resume and self.state.thread_id != self.request.thread_id:
            raise CodexError('Codex app-server resumed a different thread')
        if not ephemeral:
            self._verify_rollout_isolation(result['thread'].get('path'))
        self.transport.publish({'phase': 'thread', 'agent_id': self.request.agent_id,
                                'thread_id': self.state.thread_id, 'tool_contract': contract,
                                'previous_thread_id': self.request.thread_id if not resume else None})

    def _verify_rollout_isolation(self, rollout_path):
        expected_home = getattr(self.transport, 'isolated_codex_home', None)
        if expected_home is None or not isinstance(rollout_path, str) or not rollout_path.strip():
            return
        try:
            expected_root = Path(expected_home).resolve()
            observed = Path(rollout_path).resolve()
            contained = observed.is_relative_to(expected_root)
        except OSError:
            return
        if contained:
            return
        breach = {
            'error_kind': 'codex_home_isolation_breached',
            'expected_codex_home': str(expected_root),
            'observed_rollout_path': str(rollout_path),
            'remediation_hint': (
                '检测到 codex 启动脚本覆盖了 CODEX_HOME，导致 rollout 写入外部目录；'
                '请将包装脚本中的 export CODEX_HOME=... 改为 export CODEX_HOME="${CODEX_HOME:-...}"。'
            ),
        }
        self.codex_home_breach = breach
        if hasattr(self.transport, 'isolation_breach'):
            self.transport.isolation_breach = breach
        self.transport.publish({'phase': 'isolation-warning', **breach})
        if os.environ.get('PLUMB_STRICT_CODEX_HOME_ISOLATION') == '1':
            raise CodexError(
                'Isolated CODEX_HOME was overridden by the executable launcher: ' + breach['remediation_hint'],
                diagnostics=breach,
            )

    def _open_thread(self, method, params, resume, *, ephemeral=False):
        try:
            return self._call(method, params), resume
        except RpcError as error:
            if not resume or not _rollout_missing(error) or self.request.native_goal_resume:
                # A native goal resume must restore the exact confirmed paused goal.
                raise
        # Ordinary attempts carry their current host context even when the stored
        # rollout is gone. A replacement thread starts a new usage baseline.
        params = {key: value for key, value in params.items()
                  if key not in ('threadId', 'excludeTurns')}
        params['ephemeral'] = ephemeral
        if self.request.dynamic_tools:
            params['dynamicTools'] = list(self.request.dynamic_tools)
        self.state.select_thread(resumed=False)
        return self._call('thread/start', params), False

    def _start_turn(self, prompt):
        params = {'threadId': self.state.thread_id,
                  'input': [{'type': 'text', 'text': prompt}, *self.request.input_items],
                  'cwd': self.request.session_dir, 'permissions': 'plumb',
                  'approvalPolicy': 'never', 'runtimeWorkspaceRoots': []}
        if self.model:
            params['model'] = self.model
        wire_schema = resolve_wire_output_schema(
            self.request.output_schema, mode=self.output_schema_mode,
        )
        if wire_schema is not None:
            params['outputSchema'] = wire_schema
        self.state.starting = True
        result = self._call('turn/start', params)
        self.state.turn_id = result['turn']['id']
        turn_started_at = time.monotonic()
        if self.request_timeout_s is not None:
            turn_deadline = turn_started_at + self.request_timeout_s
            self.deadline = (
                max(self.deadline, turn_deadline)
                if self.deadline is not None and int(getattr(self, 'lease_extensions_count', 0)) > 0
                else turn_deadline
            )
        if int(getattr(self, 'lease_extensions_count', 0)) == 0:
            self._lease_started_at = turn_started_at
        self.last_turn_activity = turn_started_at
        self.in_host_tool_call = False
        self.transport.publish({'phase': 'turn', 'thread_id': self.state.thread_id,
                                'turn_id': self.state.turn_id})
        self.transport.publish({'phase': 'input_submitted'})
        self.state.replay_pending()
        pending, self.pending_tools = self.pending_tools, []
        for message in pending:
            answer_tool(self, message)

    def _call(self, method, params, *, timeout_s=None):
        self.phase = method
        watched = _supports_watch_response(self.transport)
        identifier = (self.transport.send(method, params, watch_response=True)
                      if watched else self.transport.send(method, params))
        timeout = (
            float(timeout_s)
            if timeout_s is not None
            else (self.policy.initialize_timeout_s if method == 'initialize' else self.policy.rpc_timeout_s)
        )
        started = time.monotonic()
        deadline = started + timeout
        rpc = {'method': method, 'request_id': identifier, 'timeout_s': timeout,
               'sent_at': time.time(), 'first_receive_s': None, 'messages_received': 0}
        self.rpc = rpc
        self.rpc_started = started
        try:
            while identifier not in self.responses:
                if self._cancelled():
                    raise _Cancelled()
                if self._timed_out():
                    raise _TimedOut()
                received_at, expired = self._response_deadline(identifier, deadline, watched)
                if received_at is not None:
                    rpc['response_received_s'] = received_at - started
                if expired:
                    raise ProtocolTimeout(method, timeout)
                self._poll(defer_tools=True)
        finally:
            if watched and callable(getattr(self.transport, 'forget_response', None)):
                watched_map = getattr(self.transport, '_watched_responses', None)
                if not isinstance(watched_map, dict) or identifier in watched_map:
                    self.transport.forget_response(identifier)
            # An interleaved steer failure owns its own diagnostics, even when a
            # native child happened to be waiting for another RPC on this connection.
            rpc['elapsed_s'] = time.monotonic() - started
            rpc['acknowledged'] = identifier in self.responses
        message = self.responses.pop(identifier)
        if 'error' in message:
            raise RpcError(method, message['error'])
        if 'result' not in message:
            raise CodexError(f'Codex app-server {method} response has no result')
        return message['result']

    def _response_deadline(self, identifier, deadline, watched):
        if watched and callable(getattr(self.transport, 'response_deadline', None)):
            watched_map = getattr(self.transport, '_watched_responses', None)
            if not isinstance(watched_map, dict) or identifier in watched_map:
                check = self.transport.response_deadline(identifier, deadline)
                if isinstance(check, tuple) and len(check) == 2 and isinstance(check[1], bool):
                    return check
        return None, time.monotonic() >= deadline

    def _poll(self, *, defer_tools=False, nowait=False):
        self.steering.check()
        if nowait:
            receive_nowait = getattr(self.transport, 'receive_nowait', None)
            if not callable(receive_nowait):
                return False
            message = receive_nowait()
        else:
            message = self.transport.receive()
        if message is None:
            return False
        self.last_turn_activity = time.monotonic()
        self.steering.observe()
        if self.subagent_runner and self.subagent_runner.handle_message(message):
            return True
        if self.rpc and not self.rpc.get('acknowledged'):
            if self.rpc['first_receive_s'] is None:
                self.rpc['first_receive_s'] = time.monotonic() - self.rpc_started
            self.rpc['messages_received'] += 1
        if 'method' in message and 'id' in message:
            quiescing = getattr(self, 'quiescing', False)
            if (defer_tools and not quiescing
                    and message['method'] == 'item/tool/call' and self.request.call_tool):
                self.pending_tools.append(message)
            else:
                self._server_request(message)
        elif 'id' in message:
            if not self.steering.receive(message):
                self.responses[message['id']] = message
        elif 'method' in message:
            self.state.notification(message)
        else:
            raise CodexError('Codex app-server message has no method or response id')
        return True

    def _drain_poll_batch(self, *, defer_tools=False, stop_condition=None):
        """Consume one waiting message plus a bounded burst of queued messages."""
        consumed = self._poll(defer_tools=defer_tools, nowait=False)
        if not consumed:
            return 0
        count = 1
        if not callable(getattr(self.transport, 'receive_nowait', None)):
            return count
        batch_deadline = time.monotonic() + MAX_POLL_BATCH_SECONDS
        while count < MAX_POLL_BATCH_MESSAGES and time.monotonic() < batch_deadline:
            if stop_condition is not None and stop_condition():
                break
            if self.pending_tools:
                break
            if not self._poll(defer_tools=defer_tools, nowait=True):
                break
            count += 1
        return count

    def _active_timely_turn_id(self):
        if getattr(self.state, 'stage', None) == 'research':
            return None
        final_turn_id = getattr(self.state, 'final_turn_id', None)
        if final_turn_id is not None:
            return final_turn_id
        return getattr(self.state, 'turn_id', None)

    def _turn_deadline_state(self, turn_id=None, deadline=None):
        check_fn = getattr(self.transport, 'turn_deadline_state', None)
        if not callable(check_fn):
            return None, False
        tid = getattr(self.state, 'thread_id', None)
        active_turn_id = turn_id if turn_id is not None else self._active_timely_turn_id()
        if not tid or not active_turn_id:
            return None, False
        dl = self.deadline if deadline is None else deadline
        check = check_fn(tid, active_turn_id, dl)
        if isinstance(check, tuple) and len(check) == 2 and isinstance(check[1], bool):
            return check
        return None, False

    def _has_timely_turn_completion(self, turn_id=None):
        completed_at, _expired = self._turn_deadline_state(turn_id=turn_id)
        if completed_at is None:
            return False
        return self.deadline is None or completed_at <= self.deadline

    def _await_turn(self):
        interrupt_deadline = None
        interrupt_reason = None
        timely_drain_deadline = None
        interrupt_wait_s = (
            min(INTERRUPT_TIMEOUT_SECONDS, 0.20)
            if getattr(self, 'capability_probe', False)
            else INTERRUPT_TIMEOUT_SECONDS
        )
        while self.state.completed is None:
            cancelled = self._cancelled()
            if interrupt_deadline is None and cancelled:
                interrupt_reason = 'cancelled'
                self.steering.abort(interrupt_reason)
                self.phase = 'turn/interrupt'
                self.transport.send('turn/interrupt', {'threadId': self.state.thread_id,
                                                     'turnId': self.state.turn_id})
                interrupt_deadline = time.monotonic() + interrupt_wait_s
            elif interrupt_deadline is None:
                if timely_drain_deadline is not None:
                    if time.monotonic() >= timely_drain_deadline:
                        self.last_timeout_kind = 'wall_timeout'
                        interrupt_reason = 'timeout'
                        self.steering.abort(interrupt_reason)
                        self.phase = 'turn/interrupt'
                        self.transport.send('turn/interrupt', {'threadId': self.state.thread_id,
                                                             'turnId': self.state.turn_id})
                        interrupt_deadline = time.monotonic() + interrupt_wait_s
                elif self._has_timely_turn_completion():
                    # Bounded drain regardless of whether deadline is set (prevents idle_timeout hang
                    # if a timely completion is queued but never reaches state.completed).
                    timely_drain_deadline = time.monotonic() + TIMELY_COMPLETION_DRAIN_SECONDS
                elif self._timed_out():
                    interrupt_reason = 'timeout'
                    self.steering.abort(interrupt_reason)
                    self.phase = 'turn/interrupt'
                    self.transport.send('turn/interrupt', {'threadId': self.state.thread_id,
                                                         'turnId': self.state.turn_id})
                    interrupt_deadline = time.monotonic() + interrupt_wait_s
            if interrupt_deadline is not None and time.monotonic() >= interrupt_deadline:
                return interrupt_reason  # The owner still confirms process-group cleanup below.
            if interrupt_deadline is None and timely_drain_deadline is None:
                self._steer()
                self.phase = 'turn/stream'
            pending, self.pending_tools = self.pending_tools, []
            for message in pending:
                answer_tool(self, message)
            if self.subagent_runner:
                self.subagent_runner.drain_pending_tools()
            self._drain_poll_batch(stop_condition=lambda: self.state.completed is not None)
        if interrupt_reason is not None:
            return interrupt_reason
        if self._cancelled():
            return 'cancelled'
        if self.deadline is not None:
            completed_at, _expired = self._turn_deadline_state()
            if completed_at is not None and completed_at > self.deadline:
                self.last_timeout_kind = 'wall_timeout'
                return 'timeout'
        return None

    def _cancelled(self):
        return self.request.is_cancelled is not None and self.request.is_cancelled()

    def _timed_out(self):
        if getattr(self, 'cleaning', False) or getattr(self, '_bypass_deadline_for_child_stop', False):
            return False
        now = time.monotonic()
        if self.deadline is not None and now >= self.deadline:
            if self._has_timely_turn_completion():
                return False
            if maybe_extend_session_lease(self, trigger='wall_timeout', now=now):
                return False
            self.last_timeout_kind = 'wall_timeout'
            return True
        if (
            self.idle_timeout_s is not None
            and getattr(self.state, 'turn_id', None) is not None
            and not getattr(self, 'in_host_tool_call', False)
            and not (
                getattr(self, 'subagent_runner', None) is not None
                and getattr(self.subagent_runner, 'in_tool_call', False)
            )
        ):
            if self._has_timely_turn_completion():
                return False
            last_act = getattr(self, 'last_turn_activity', None)
            activity_fn = getattr(self.transport, 'last_activity_monotonic', None)
            if callable(activity_fn):
                transport_act = activity_fn()
                if isinstance(transport_act, (int, float)) and (last_act is None or transport_act > last_act):
                    last_act = transport_act
                    self.last_turn_activity = transport_act
            if last_act is not None and (now - last_act) >= self.idle_timeout_s:
                self.last_timeout_kind = 'idle_timeout'
                return True
        return False

    def _steer(self):
        self.steering.check()
        if self.steering.pending is not None or self.request.pending_input is None:
            return
        # Throttle control-plane polling when queued stream frames are draining, while still
        # polling immediately when idle or on synchronous test transports without receive_nowait.
        has_pending_fn = getattr(self.transport, 'has_pending_messages', None)
        queue_busy = callable(has_pending_fn) and bool(has_pending_fn())
        now = time.monotonic()
        if queue_busy and self._last_steer_check and (now - self._last_steer_check) < STEER_POLL_INTERVAL_SECONDS:
            return
        self._last_steer_check = now
        for message in self.request.pending_input():
            if message['id'] in self.steering.attempted or self.state.completed is not None:
                continue
            self.steering.start(message)
            return

    def _server_request(self, message):
        method = message['method']
        if method == 'item/tool/call':
            if getattr(self, 'quiescing', False) or getattr(self, 'finalizing', False):
                self.transport.write({'id': message['id'], 'result': {'success': False,
                    'contentItems': [{'type': 'inputText', 'text':
                        'Research tools are stopped while the host pauses or finalizes this Delivery.'}]}})
                return
            if self.request.call_tool is not None:
                if self.state.starting and self.state.turn_id is None:
                    self.pending_tools.append(message)
                else:
                    answer_tool(self, message)
                return
        responses = {
            'item/commandExecution/requestApproval': {'decision': 'decline'},
            'item/fileChange/requestApproval': {'decision': 'decline'},
            'item/permissions/requestApproval': {'permissions': {}, 'scope': 'turn'},
            'item/tool/requestUserInput': {'answers': {}},
            'item/tool/call': {'success': False, 'contentItems': [
                {'type': 'inputText', 'text': 'This tool is not enabled by the Plumb authorization.'}]},
        }
        if method in responses:
            self.transport.write({'id': message['id'], 'result': responses[method]})
        else:
            self.transport.write({'id': message['id'], 'error': {
                'code': -32601, 'message': 'Method is not enabled by the Plumb authorization'}})
        self.state.publisher.emit('status', f'Host declined unsupported request: {method}')
