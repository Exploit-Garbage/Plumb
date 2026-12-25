"""Codex executor — form A (docs/03 §2): ``codex exec --ephemeral`` per work order.

One subprocess per session, structured in / structured out:
  - ``--json`` → a JSONL event stream we parse (we do NOT regex stderr for a session id).
  - ``--output-schema`` → the final ``agent_message`` is JSON conforming to the request schema.
  - ``--ephemeral`` → no persisted thread; the session is the whole unit of work.
  - Explicit permission profile → named readable roots and the Task's command network grant.

Rule injection is verbatim (docs/03 §3): the mount session directory's ``AGENTS.md`` is
prepended to the prompt as-is. We do not compute or compare a profile_hash (no-hash rule,
docs/06 §7.3); ``project_doc_max_bytes=0`` disables automatic AGENTS.md loading. ``--ignore-rules``
is deliberately absent: it controls execpolicy rules, not expert instruction loading.

Metering is best-effort (docs/03 §1): token counts come from the ``turn.completed`` event's
``usage`` block when present; provider / response-id are not surfaced by ``exec --json`` here,
so they stay ``None`` — we never write ``0`` to fake a billing receipt.
"""

import errno
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from plumb.contracts import SessionRequest, SessionResult, UsageRecord
from plumb.context.accounting import input_accounting, prompt_breakdown
from plumb.executor.base import Executor, ExecutorError
from plumb.executor.bounded_process_io import communicate_bounded
from plumb.executor.codex_environment import (
    auth_denied_paths,
    prepare_isolated_codex_home,
    reconcile_shadow_auth_on_close,
)
from plumb.executor.exec_usage_diagnostics import exec_usage_diagnostics
from plumb.executor.output_schema import provider_output_schema_mode, resolve_wire_output_schema
from plumb.executor.provider import CodexProvider
from plumb.executor.structured_output import OutputFormatError, parse_object
# Keep the historical helper imports available for existing integrations.
from plumb.executor.events import _StreamPublisher, _narrate_message, _stream_increment

# Default to the CLI's account-available model. Operators can pin a supported model through
# PLUMB_CODEX_MODEL or CodexExecutor(model=...).
MODEL_ENV = 'PLUMB_CODEX_MODEL'
AGENTS_FILENAME = 'AGENTS.md'
POLL_SECONDS = 0.05
STOP_GRACE_SECONDS = 0.3
STOP_CONFIRM_SECONDS = 2.0

# Shell commands stay inside the permission profile. External tool backends do not inherit that
# local command sandbox, so only the launcher mechanism is changed by this list.
EXTERNAL_TOOL_FEATURES = (
    'apps', 'plugins', 'hooks', 'multi_agent', 'multi_agent_v2',
    'browser_use', 'computer_use', 'view_image', 'image_generation', 'memories',
    'workspace_dependencies', 'goals',
)
# A provider that drops the server-side ``--output-schema`` enforcement only keeps the
# constraint if the model can read it, so the executor restates the contract in the prompt.
SCHEMA_OUTPUT_DIRECTIVE = (
    'Structured output contract: your FINAL message must be this JSON object ALONE — '
    'no Markdown, no code fences, no commentary before or after it. '
    'Observe field types exactly: integers must be JSON numbers (e.g. "priority": 1, '
    'never labels like "high" or "P0"); booleans must be true/false; arrays stay arrays. '
    'Escape all literal control characters inside JSON strings (\\n, \\r, \\t, \\u00XX); '
    'keep raw HTTP dumps, scripts, and multi-line logs in staged files rather than inline JSON fields. '
    'Schema: '
)


def _schema_directive(schema: dict) -> str:
    return SCHEMA_OUTPUT_DIRECTIVE + json.dumps(schema, ensure_ascii=False)


class CodexError(ExecutorError):
    """Codex failed to run, produced an invalid event stream, or returned no final message."""


class CodexOutputError(CodexError):
    """The final model message is not JSON; no delivery content can be accepted."""


class CodexExecutor(Executor):
    runtime_protocol = 'codex-handshake/v1'

    def __init__(self, executable: str = 'codex', model: str | None = None,
                 *, provider: CodexProvider | None = None, _capability_probe=False):
        self.executable = executable
        # None omits --model and lets the CLI select an account-available default.
        self.model = model if model is not None else os.environ.get(MODEL_ENV)
        self.provider = provider if provider is not None else CodexProvider.from_env()
        self._capability_probe = _capability_probe

    def preflight(self, request):
        from plumb.executor.preflight import require_preflight

        return require_preflight(self, request, 'exec')

    def run(self, request: SessionRequest) -> SessionResult:
        from plumb.executor.observation_policy import validate_request

        validate_request(request, 'exec')
        _reject_native_goal_exec(request)
        if request.dynamic_tools:
            raise CodexError('Configured research tools require PLUMB_CODEX_TRANSPORT=app-server.')
        reason = _preflight_reason(request)
        if reason is not None:
            return _unstarted_result(request.task_id, reason)
        deadline = (time.monotonic() + float(request.timeout_s)
                    if request.timeout_s is not None else None)
        model = request.model or self.model
        from plumb.executor.tool_profiles import profile_for

        request = replace(request, tool_profile=profile_for(request))
        if not self._capability_probe:
            from plumb.executor.tool_profiles import require_capability

            require_capability(request, self.executable, model, self.provider, 'exec')
        _validate_provider(self.provider, model, request.task_id)
        session_dir = Path(request.session_dir)
        wire_schema = resolve_wire_output_schema(request.output_schema, provider=self.provider)
        schema_path = session_dir / '.plumb_output_schema.json'
        if wire_schema is not None:
            schema_path.write_text(json.dumps(wire_schema, ensure_ascii=False), encoding='utf-8')
        else:
            schema_path.unlink(missing_ok=True)

        prompt = _prepare_prompt(request, wire_schema=wire_schema)
        runtime_dir = session_dir / '.codex-runtime'
        codex_home, isolation_info = prepare_isolated_codex_home(
            runtime_dir,
            provider=self.provider,
            secret_env_names=request.secret_env_names,
            include_user_config=False,
            copy_models_cache=True,
        )
        denied_paths = tuple(dict.fromkeys((
            *request.denied_read_paths,
            *auth_denied_paths(Path(isolation_info['host_codex_home']), codex_home),
        )))
        args = _build_args(
            self.executable, model,
            schema_path if wire_schema is not None else None,
            request.allowed_read_roots,
            role=request.role,
            provider=self.provider,
            denied_paths=denied_paths,
            documentation_search=request.documentation_search,
            tool_profile=request.tool_profile,
            cwd=session_dir, network_access=request.network_access, secret_env_names=request.secret_env_names,
        )
        reason = _interruption_reason(request, deadline)
        if reason is not None:
            _cleanup_exec_runtime_dir(runtime_dir, codex_home if isolation_info['isolated'] else None)
            return _unstarted_result(request.task_id, reason)
        cleanup_confirmed = True
        try:
            raw, stopped, diagnostics = _invoke(
                args, cwd=session_dir, prompt=prompt, request=request, deadline=deadline,
                codex_home=codex_home,
            )
        except CodexError as error:
            cleanup_confirmed = bool(getattr(error, 'cleanup_confirmed', True))
            raise
        finally:
            if cleanup_confirmed:
                _cleanup_exec_runtime_dir(runtime_dir, codex_home if isolation_info['isolated'] else None)
        try:
            return _session_result(request, raw, stopped)
        except CodexError as error:
            raise _observed_error(error, request.task_id, raw, diagnostics) from error


def _reject_native_goal_exec(request):
    from plumb.executor.native_goal_capability import native_goal_requested, validate_native_goal

    if native_goal_requested(request):
        validate_native_goal(request, 'exec')


def _validate_provider(provider, model, task_id):
    try:
        if provider is not None:
            provider.validate_for_run(model)
        provider_output_schema_mode(provider)
    except ValueError as error:
        raise CodexError(str(error), partial_result=_unstarted_result(task_id, 'executor_error'),
                         raw_stdout='', diagnostics={'phase': 'provider_config', 'process_started': False}) from error


def _session_result(request, raw, stopped):
    # A killed writer may leave a partial last JSONL record. Keep it for forensics, but only
    # complete lines can contribute to the interrupted usage lower bound.
    parseable = raw.rpartition('\n')[0] if stopped and not raw.endswith('\n') else raw
    events = _parse_events(parseable)
    usage = _usage_from_events(events)
    output, output_error = None, None
    if stopped:
        usage = replace(usage, complete=False)
    else:
        try:
            output = _final_output(events, output_format=request.output_format)
        except CodexOutputError as error:
            # A completed turn with malformed content is a rejected delivery. Missing
            # completion, failed turns and broken event streams remain execution failures.
            if not events or events[-1].get('type') != 'turn.completed':
                raise
            output_error = str(error)
    return SessionResult(request.task_id, output, usage, raw_events=_event_lines(raw),
                         stop_reason=stopped, output_error=output_error, final_text=_final_text(events),
                         usage_diagnostics=exec_usage_diagnostics(events, usage, stopped=bool(stopped)))


def _final_text(events):
    from plumb.executor.agent_text import select_final_text

    final_text, fallback_text = None, None
    for event in events:
        if event.get('type') == 'turn.started':
            final_text, fallback_text = None, None
        item = event.get('item', {})
        if event.get('type') == 'item.completed' and item.get('type') == 'agent_message':
            if isinstance(item.get('text'), str):
                final_text, fallback_text = select_final_text(
                    item, final_text, fallback_text, item_type='agent_message')
    return final_text if final_text is not None else fallback_text


def _observed_error(error, task_id, raw, diagnostics=None):
    events = []
    for line in _event_lines(raw):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue  # The output remains rejected; valid events only establish a usage floor.
        if isinstance(event, dict):
            events.append(event)
    partial = SessionResult(task_id, None, _usage_from_events(events),
                            raw_events=_event_lines(raw), stop_reason='executor_error')
    merged_diag = (
        {**diagnostics, **(error.diagnostics or {})}
        if diagnostics is not None
        else dict(error.diagnostics or {})
    )
    observed = CodexError(str(error), cleanup_confirmed=error.cleanup_confirmed,
                         partial_result=partial, raw_stdout=raw,
                         diagnostics=merged_diag)
    # The existing error wrapper owns completeness; diagnostics observe its final result.
    observed.partial_result = replace(observed.partial_result, usage_diagnostics=exec_usage_diagnostics(
        events, observed.partial_result.usage, executor_error=True))
    return observed


def _unstarted_result(task_id: str, reason: str) -> SessionResult:
    # No process was launched, so zero spend is known rather than an invented receipt.
    return SessionResult(
        task_id, None,
        UsageRecord(input_tokens=0, cached_input_tokens=0, output_tokens=0,
                    cost_usd=0.0, complete=True),
        stop_reason=reason,
    )


def _compose_prompt(session_dir: Path, prompt: str, *, network_access=False, components=None) -> str:
    """Prepend the expert's AGENTS.md verbatim (docs/03 §3), if the mount produced one."""
    agents = session_dir / AGENTS_FILENAME
    agents_text = agents.read_text(encoding='utf-8') if agents.exists() else ''
    # Avoid duplicating AGENTS.md when Lead preparation already embedded it into the prompt.
    profile = '' if (not agents_text or agents_text in prompt) else agents_text + '\n\n'
    policy = UNBUDGETED_DIRECTIVE + '\n\n' + HOST_EXECUTION_DIRECTIVE
    if network_access:
        policy += ('\n\nTask network policy: command networking is enabled. Network permission does not '
                   'add target authorization, credentials or filesystem access. Hosted tools use their '
                   'separate Task grants; retain their actual results as evidence.')
    if components is not None:
        components.update(expert_profile_bytes=len(profile.encode('utf-8')),
                          executor_policy_bytes=len(('\n\n' + policy).encode('utf-8')))
    return profile + prompt + '\n\n' + policy


_UNSET = object()


def _prepare_prompt(request, *, current_attempt=False, include_schema=True, wire_schema=_UNSET):
    components = {}
    prompt = (request.prompt if request.tool_profile == 'format_repair' else
              _compose_prompt(Path(request.session_dir), request.prompt,
                              network_access=request.network_access, components=components))
    if current_attempt:
        current = ('\n\nCurrent attempt: use the taskpack and files in the local controller session dir '
                   f'({request.session_dir}; omit cwd in plumb_lab_run for remote SSH lab commands). '
                   'Historical session paths do not grant access.')
        prompt += current
        components['current_attempt_prompt_bytes'] = len(current.encode('utf-8'))
    if request.output_schema is not None and include_schema:
        # Some providers ignore transport schema; retain the same readable contract too.
        directive = '\n\n' + _schema_directive(request.output_schema)
        prompt += directive
        components['output_schema_prompt_bytes'] = len(directive.encode('utf-8'))
    accounted_schema = (resolve_wire_output_schema(request.output_schema)
                        if wire_schema is _UNSET else wire_schema)
    _record_context_size(request, prompt, components=components, wire_schema=accounted_schema)
    return prompt


def _record_context_size(request, prompt, *, components=None, wire_schema=_UNSET):
    schema = request.output_schema if wire_schema is _UNSET else wire_schema
    accounting = input_accounting(prompt, schema, request.dynamic_tools)
    if components is not None:
        taskpack = Path(request.taskpack_path)
        text = (taskpack.read_text(encoding='utf-8') if request.role == 'lead'
                and request.tool_profile != 'format_repair' and taskpack.is_file() else '')
        accounting['prompt_breakdown'] = prompt_breakdown(request.prompt, components, taskpack_text=text)
    (Path(request.session_dir) / 'context-size.json').write_text(
        json.dumps(accounting, ensure_ascii=False, indent=2), encoding='utf-8')


UNBUDGETED_DIRECTIVE = (
    'Host execution policy: Plumb has no artificial task-wide token or cost cap; '
    'historical budget_default/profile token or cost limits do not restrict this run, '
    'and usage is recorded honestly. However, per-work-order execution-slice, lab-op, '
    'tool-call, and stagnation guardrails DO apply so no single work order loops indefinitely. '
    'When a per-work-order slice/lab-op/stagnation guardrail is reached (or progress stalls), '
    'stop repeating failing probes and deliver truthful condition_blocked/inconclusive/partial '
    'JSON cleanly with concrete open_items and evidence. Authorization, simulation, evidence, '
    'acceptance criteria and operator cancellation still apply. '
    'A provider limit or missing required material must be reported honestly.'
)


# Expert shell execution is read-write on all explicitly granted host paths, including the
# Session output/scratch trees. Remote and cross-host actions still follow the TaskPack.
HOST_EXECUTION_DIRECTIVE = (
    'Host execution policy: commands do not use a command allowlist. Every explicitly granted '
    'host path is writable, including the current Session root and its out/work/scratch trees. '
    'Use exact discovered paths and retain actual command errors and receipts. Remote '
    'execution uses the task-authorized plumb host tools. Do not guess installed interpreter '
    'versions or target dependency paths; discover them from the authorized Session/lab file '
    'and tool receipts. A missing interpreter or runtime dependency is a tool/environment '
    'fact, not evidence that target files are absent. Do not search or write outside the '
    'TaskPack-authorized host boundary.'
)


def _preflight_reason(request: SessionRequest) -> str | None:
    if request.is_cancelled is not None and request.is_cancelled():
        return 'cancelled'
    if request.timeout_s is not None:
        if isinstance(request.timeout_s, bool) or not isinstance(request.timeout_s, (int, float)) or not math.isfinite(request.timeout_s):
            raise CodexError('Session timeout_s must be a finite number')
        if request.timeout_s <= 0:
            return 'timeout'
    if request.role not in ('expert', 'lead'):
        raise CodexError('Unknown executor role')
    if not request.scope.strip() or not request.allowed_read_roots:
        raise CodexError('An explicit scope and allowed read roots are required')
    return None


def _web_search_mode(role, authorized):
    return 'live' if role == 'expert' and authorized is True else 'disabled'


def _policy_config(read_roots: tuple[str, ...], role: str = 'expert', *, denied_paths=(),
                   documentation_search=False, tool_profile='legacy', cwd=None,
                   ignore_user_config=False, native_subagents=False, network_access=False,
                   secret_env_names=()) -> tuple[str, ...]:
    from plumb.executor.tool_profiles import disabled_mcp_settings, profile_settings

    # Lead receives its expert profile and brief in the host-built prompt, not through file tools.
    roots_for_role = read_roots if role == 'expert' else ()
    granted = set(roots_for_role)
    filesystem = {':minimal': 'read'}
    # The CLI's minimal runtime grant includes temp paths. Close that ambient read access before
    # reopening exact task roots; an explicit grant of a whole temp root remains authoritative.
    for symbol, path in ((':slash_tmp', Path('/tmp')), (':tmpdir', Path(tempfile.gettempdir()))):
        if str(path) not in granted and str(path.resolve()) not in granted:
            filesystem.update({symbol: 'deny', str(path): 'deny', str(path.resolve()): 'deny'})
    filesystem.update({root: 'write' if role == 'expert' else 'read' for root in roots_for_role})
    if role == 'expert' and cwd is not None:
        # Expert execution is genuinely read-write. Every explicitly granted host path and the
        # current Session root are writable; keep the conventional output/scratch trees
        # explicitly writable as well. Host actions still honor the TaskPack boundary.
        session = Path(cwd).resolve()
        filesystem[str(session)] = 'write'
        for child_name in ('out', 'work', 'tmp'):
            filesystem[str(session / child_name)] = 'write'
        for child in (session.iterdir() if session.is_dir() else []):
            if child.name.startswith(('out-', 'work-')):
                filesystem[str(child)] = 'write'
    filesystem.update({path: 'deny' for path in denied_paths})
    roots = ','.join(f'{json.dumps(path)}={json.dumps(access)}' for path, access in filesystem.items())
    excluded_namespaces = ['collaboration', 'clock', 'node_repl']
    settings = (
        'default_permissions="plumb"',
        f'permissions.plumb.filesystem={{{roots}}}',
        f'permissions.plumb.network.enabled={str(network_access).lower()}',
        'approval_policy="never"',
        f'web_search="{_web_search_mode(role, documentation_search)}"',
        'project_doc_max_bytes=0',
        *disabled_mcp_settings(cwd, ignore_user_config=ignore_user_config, secret_env_names=secret_env_names),
        f'features.shell_tool={str(role == "expert").lower()}',
        'features.code_mode_host=true',
        'agents.enabled=false',
        'features.code_mode.excluded_tool_namespaces=' + json.dumps(
            (['functions', *excluded_namespaces] if role == 'lead' else excluded_namespaces)
        ),
        *(f'features.{name}=false' for name in EXTERNAL_TOOL_FEATURES),
    )
    if tool_profile != 'legacy':
        settings += profile_settings(tool_profile, native_subagents=native_subagents)
    return settings


def _build_args(
    executable: str, model: str | None, schema_path: Path | None,
    read_roots: tuple[str, ...] = (),
    *, role: str = 'expert', provider: CodexProvider | None = None, denied_paths=(),
    documentation_search=False, tool_profile='legacy', cwd=None, network_access=False, secret_env_names=(),
) -> tuple[str, ...]:
    args = [
        executable,
        'exec',
        '--json',
        '--ignore-user-config',
        '--strict-config',
        '--skip-git-repo-check',
        '--ephemeral',
    ]
    settings = _policy_config(read_roots, role, denied_paths=denied_paths,
                              documentation_search=documentation_search, tool_profile=tool_profile, cwd=cwd,
                              ignore_user_config=True, network_access=network_access, secret_env_names=secret_env_names)
    if provider is not None:
        settings += provider.config_overrides()
    for config in settings:
        args += ['-c', config]
    # An explicit operator choice overrides the account-available CLI default.
    if model:
        args += ['--model', model]
    if schema_path is not None:
        args += ['--output-schema', str(schema_path)]
    args.append('-')  # read the prompt from stdin
    return tuple(args)


def _cleanup_exec_runtime_dir(runtime_dir: Path, isolated_home: Path | None) -> None:
    if isolated_home is not None:
        reconcile_shadow_auth_on_close(isolated_home)
        shadow_auth = Path(isolated_home) / 'auth.json'
        try:
            if shadow_auth.is_symlink():
                shadow_auth.unlink(missing_ok=True)
        except OSError:
            pass
    if runtime_dir.name == '.codex-runtime' and not runtime_dir.is_symlink() and runtime_dir.is_dir():
        try:
            shutil.rmtree(runtime_dir)
        except OSError:
            pass


def _invoke(
    args: tuple[str, ...], *, cwd: Path, prompt: str, request: SessionRequest,
    deadline: float | None, codex_home: Path | None = None,
) -> tuple[str, str | None, dict]:
    """Own the whole process group until normal completion or confirmed interruption."""
    guarded = request.resource_lock_fd is not None
    from plumb.executor.host_calls import subprocess_environment
    command = (sys.executable, str(Path(__file__).with_name('process_guard.py')),
               str(request.resource_lock_fd), *args) if guarded else args
    try:
        process = subprocess.Popen(
            command, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True,
            pass_fds=(request.resource_lock_fd,) if guarded else (),
            env=subprocess_environment(request, codex_home=codex_home),
        )
    except FileNotFoundError as error:
        raise CodexError(f'Codex executable not found: {args[0]}') from error
    captured = {'stdout': bytearray(), 'stderr': bytearray()}
    try:
        _collect_process(process, prompt, request, deadline, guarded, captured)
    except CodexError as error:
        raw = error.raw_stdout
        if raw is None and captured.get('stdout') is not None:
            raw = captured['stdout'].decode('utf-8', 'replace')
        if raw is None:
            raise
        diagnostics = {'exit_code': process.returncode,
                       'stderr': captured.get('stderr', b'').decode('utf-8', 'replace'),
                       **error.diagnostics}
        raise _observed_error(error, request.task_id, raw, diagnostics) from error
    raw = captured['stdout'].decode('utf-8', 'replace')
    diagnostics = {'exit_code': process.returncode, 'stderr': captured['stderr'].decode('utf-8', 'replace')}
    if process.returncode != 0 and captured['stopped'] is None:
        detail = diagnostics['stderr'].strip()
        error = CodexError(f'Codex exited {process.returncode}: {detail}')
        raise _observed_error(error, request.task_id, raw, diagnostics)
    return raw, captured['stopped'], diagnostics


def _collect_process(process, prompt, request, deadline, guarded, captured):
    stopped, failure = None, None
    try:
        if request.publish_runtime is not None:
            from plumb.persistence.session_runtime import _process_identity
            identity = _process_identity(process.pid)
            request.publish_runtime({'phase': 'spawned', 'process_group': process.pid,
                                     **({'process_identity': identity} if identity else {})})
        remaining = max(0.0, deadline - time.monotonic()) if deadline is not None else None
        payload = json.dumps({'prompt': prompt, 'parent_pid': os.getpid(),
                              'timeout_s': remaining}) if guarded else prompt
        stdout, stderr, stopped = _communicate(process, payload, request, deadline, captured)
        _capture_streams(captured, stdout, stderr)
        captured['stopped'] = stopped
    except Exception as error:
        failure = error
    finally:
        process.poll()
        try:
            if failure is not None or stopped is not None or _group_exists(process.pid):
                _stop_group(process, captured)
        except CodexError as error:
            if failure is not None:
                error.diagnostics['prior_error'] = str(failure)
            raise
        if request.publish_runtime is not None:
            try:
                request.publish_runtime({'phase': 'finished', 'process_group': process.pid,
                                         'cleanup_confirmed': True})
            except Exception as error:
                # This point is reached only after the owned process group is confirmed absent.
                raise CodexError('Could not publish Codex cleanup receipt: ' + str(error),
                    cleanup_confirmed=getattr(failure, 'cleanup_confirmed', True),
                    diagnostics={'error_kind': 'runtime_receipt_error',
                        'publication_phase': 'finished',
                        **({'prior_error': str(failure)} if failure else {})}) from error
    if failure is not None:
        if isinstance(failure, CodexError):
            raise failure
        # The owned group is gone even if a stream callback failed before returning its buffer.
        raise CodexError('Codex execution reporting failed: ' + str(failure),
            cleanup_confirmed=getattr(failure, 'cleanup_confirmed', True),
            diagnostics={'error_kind': 'runtime_receipt_error'}) from failure


def _capture_streams(captured, stdout, stderr):
    if stdout is not None:
        captured['stdout'] = bytearray(stdout)
    if stderr is not None:
        captured['stderr'] = bytearray(stderr)


def _interruption_reason(request: SessionRequest, deadline: float | None) -> str | None:
    if request.is_cancelled is not None and request.is_cancelled():
        return 'cancelled'
    if deadline is not None and time.monotonic() >= deadline:
        return 'timeout'
    return None


def _communicate(process, prompt: str, request: SessionRequest, deadline: float | None, captured):
    publisher = _StreamPublisher(request)
    failed = False
    try:
        return communicate_bounded(
            process, input_bytes=prompt.encode('utf-8'), captured=captured,
            stopped_reason=lambda: _interruption_reason(request, deadline),
            poll_s=POLL_SECONDS, on_stdout_chunk=publisher.drain)
    except BaseException:
        failed = True
        raise
    finally:
        if failed:
            try:
                publisher.flush()
            except Exception:
                pass
        else:
            publisher.flush()


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Darwin reports an unreaped zombie-only group with EPERM, not ESRCH.
        return True
    except OSError as error:
        raise CodexError('Could not inspect Codex process group', cleanup_confirmed=False) from error
    return True


def _signal_group(process, signum: int) -> None:
    try:
        os.killpg(process.pid, signum)
    except ProcessLookupError:
        pass  # The group can exit between the probe and signal.
    except OSError as error:
        # Darwin can deny signals while an exiting group is being reaped. Only the
        # group's disappearance confirms cleanup; a denied live group remains an error.
        if error.errno == errno.EPERM and _wait_for_group(process, STOP_CONFIRM_SECONDS):
            return
        signal_name = signal.Signals(signum).name
        diagnostics = {'operation': 'killpg', 'process_group': process.pid, 'signal': int(signum),
                       'signal_name': signal_name, 'errno': error.errno,
                       'strerror': error.strerror, 'os_error': str(error)}
        raise CodexError(f'Could not signal Codex process group {process.pid} with {signal_name}: {error}',
                         cleanup_confirmed=False, diagnostics=diagnostics) from error


def _wait_for_group(process, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        process.poll()  # Reap the leader; a zombie otherwise keeps its group reported alive.
        if not _group_exists(process.pid):
            return True
        time.sleep(0.01)
    process.poll()
    return not _group_exists(process.pid)


def _stop_group(process, captured) -> tuple[bytes, bytes]:
    process.poll()
    _signal_group(process, signal.SIGTERM)
    if not _wait_for_group(process, STOP_GRACE_SECONDS):
        _signal_group(process, signal.SIGKILL)
    deadline = time.monotonic() + STOP_CONFIRM_SECONDS
    stdout, stderr, stopped = communicate_bounded(
        process, input_bytes=b'', captured=captured, poll_s=POLL_SECONDS,
        stopped_reason=lambda: 'timeout' if time.monotonic() >= deadline else None)
    if stopped:
        failure = CodexError('Could not confirm Codex process cleanup', cleanup_confirmed=False)
        raise _cleanup_error(failure, stdout, stderr)
    try:
        if not _wait_for_group(process, STOP_CONFIRM_SECONDS):
            raise CodexError('Could not confirm Codex process group cleanup', cleanup_confirmed=False)
    except CodexError as error:
        raise _cleanup_error(error, stdout, stderr) from error
    return stdout, stderr


def _cleanup_error(error, stdout, stderr):
    return CodexError(str(error), cleanup_confirmed=error.cleanup_confirmed,
                      raw_stdout=stdout.decode('utf-8', 'replace') if stdout is not None else None,
                      diagnostics={'stderr': stderr.decode('utf-8', 'replace')} if stderr is not None else {})


def _event_lines(raw: str) -> tuple[str, ...]:
    # JSONL is framed by LF. Unicode line separators are legal JSON string data.
    lines = raw.split('\n')
    if not lines[-1]:
        lines.pop()
    return tuple(line.removesuffix('\r') for line in lines)


def _parse_events(raw: str) -> list[dict]:
    events: list[dict] = []
    for line in _event_lines(raw):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            raise CodexError('Codex emitted invalid event JSON') from error
        if not isinstance(event, dict):
            raise CodexError('Codex emitted a non-object event')
        events.append(event)
    return events


def _final_output(events: list[dict], *, output_format='json') -> dict | None:
    """Extract the final agent_message and parse it as the schema-conforming JSON output.

    An ``error`` can report the CLI's own reconnect attempt. Only a later completion
    confirms recovery; ``turn.failed`` is always terminal, regardless of message text.
    """
    pending_error = None
    completed = False
    for event in events:
        kind = event.get('type')
        if kind == 'turn.failed':
            from plumb.contracts.provider_error import (
                ERROR_KIND_CONTEXT_WINDOW_EXCEEDED,
                is_context_window_exceeded,
            )

            msg = _event_failure('Codex turn failed', event)
            diag = {'error_kind': ERROR_KIND_CONTEXT_WINDOW_EXCEEDED} if is_context_window_exceeded(msg, event) else {}
            raise CodexError(msg, diagnostics=diag)
        if kind == 'error':
            pending_error = event
        elif kind == 'turn.completed':
            pending_error = None
            completed = True
        elif kind == 'turn.started':
            completed = False
        if kind != 'item.completed':
            continue
        item = event.get('item')
        if not isinstance(item, dict) or item.get('type') != 'agent_message':
            continue
        text = item.get('text')
        if isinstance(text, str):
            completed = False
    if pending_error is not None:
        from plumb.contracts.provider_error import (
            ERROR_KIND_CONTEXT_WINDOW_EXCEEDED,
            is_context_window_exceeded,
        )

        msg = _event_failure('Codex did not complete after error', pending_error)
        diag = {'error_kind': ERROR_KIND_CONTEXT_WINDOW_EXCEEDED} if is_context_window_exceeded(msg, pending_error) else {}
        raise CodexError(msg, diagnostics=diag)
    final_text = _final_text(events)
    if final_text is None and output_format == 'json':
        return None
    if not completed:
        raise CodexError('Codex final message has no subsequent turn completion receipt')
    return _parse_output_text(final_text, output_format=output_format)


def _event_failure(summary: str, event: dict) -> str:
    detail = event.get('error') or event.get('message')
    if isinstance(detail, dict):
        detail = detail.get('message') or json.dumps(detail, ensure_ascii=False)
    return f'{summary}: {detail}' if detail else summary


def _parse_output_text(final_text: str | None, *, output_format='json') -> dict | None:
    if output_format == 'text':
        if not isinstance(final_text, str) or not final_text.strip():
            raise CodexOutputError('Codex completed without a non-empty final text response.')
        return None
    try:
        return parse_object(final_text)
    except OutputFormatError as error:
        raise CodexOutputError(
            f'Codex returned invalid output JSON: {error} '
            'Return a complete JSON object matching the output schema, with no commentary '
            'before or after it. Put explanations inside the applicable schema fields.'
        ) from error


def _usage_from_events(events: list[dict]) -> UsageRecord:
    """Keep every reported count as a lower bound, and report missing categories separately."""
    turns = [
        event['usage'] if isinstance(event.get('usage'), dict) else {}
        for event in events if event.get('type') == 'turn.completed'
    ]
    if not turns:
        return UsageRecord()
    categories = ('input_tokens', 'cached_input_tokens', 'output_tokens')
    counts = {key: [turn[key] for turn in turns if type(turn.get(key)) is int] for key in categories}
    tokens = {key: sum(values) if values else None for key, values in counts.items()}
    return UsageRecord(
        input_tokens=tokens['input_tokens'],
        cached_input_tokens=tokens['cached_input_tokens'],
        output_tokens=tokens['output_tokens'],
        complete=all(len(values) == len(turns) for values in counts.values()),
    )
