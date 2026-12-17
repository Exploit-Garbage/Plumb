"""Target-free JSON-RPC observer; persistent probe threads are retired after observation."""

import json
import time
from pathlib import Path

from plumb.contracts import SessionRequest
from plumb.executor.app_server import _build_args, ProtocolTimeout
from plumb.executor.app_server_transport import AppServerTransport, RpcError
from plumb.executor.codex import CodexError
from plumb.executor.codex_environment import auth_denied_paths, prepare_isolated_codex_home
from plumb.executor.output_schema import resolve_wire_output_schema


PROBE_TOOL = 'plumb_goal_probe_read'
PROBE_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['probe'],
                'properties': {'probe': {'type': 'string', 'enum': ['continue', 'complete', 'idle']}}}
TOOL_SPEC = {'type': 'function', 'name': PROBE_TOOL,
             'description': 'Read the sole local fixture marker for this isolated executor probe.',
             'inputSchema': {'type': 'object', 'additionalProperties': False,
                             'properties': {}, 'required': []}}
GOAL_FIELDS = ('status', 'tokensUsed', 'timeUsedSeconds', 'tokenBudget', 'createdAt', 'updatedAt')


class ProbeRuntime:
    def __init__(self, *, executable, model, provider, root, directory, record, observer,
                 protocol_timeout_s, denied_read_paths=(), secret_env_names=(), publish=None):
        self.directory, self.record, self.observer = Path(directory), record, observer
        self.model, self.timeout, self.publish = model, protocol_timeout_s, publish
        self.provider = provider
        self.thread_id, self.responses, self.held = None, {}, []
        self.hold_tools, self.reject_tools = False, False
        self.retain_thread = False
        self.phase, self.goal = 'startup', None
        self.thread_status = None
        self.turns, self.goal_events, self.events = [], [], []
        self.seen_items = set()
        request = SessionRequest('native-goal-probe', str(directory), '', '',
            scope='Explicit target-free native goal capability probe',
            allowed_read_roots=(str(directory),), tool_profile='structured',
            denied_read_paths=tuple(denied_read_paths), secret_env_names=tuple(secret_env_names),
            publish_runtime=self._runtime_event)
        runtime_directory = Path(root) / 'runtime'
        runtime_directory.mkdir(parents=True, exist_ok=True)
        codex_home, isolation_info = prepare_isolated_codex_home(
            runtime_directory,
            provider=provider,
            secret_env_names=request.secret_env_names,
            include_user_config=True,
        )
        denied_paths = tuple(dict.fromkeys((
            *request.denied_read_paths,
            *auth_denied_paths(Path(isolation_info['host_codex_home']), codex_home),
        )))
        args = list(_build_args(executable, request.allowed_read_roots, 'expert', provider,
            runtime_dir=runtime_directory, denied_paths=denied_paths,
            tool_profile='structured', cwd=directory, secret_env_names=request.secret_env_names))
        # Only this isolated process opts in; the production common policy stays disabled.
        args[args.index('features.goals=false')] = 'features.goals=true'
        self.transport = AppServerTransport(
            tuple(args), request,
            codex_home=codex_home,
            isolated_codex_home=(codex_home if isolation_info['isolated'] else None),
            codex_home_info=isolation_info,
            runtime_dir=runtime_directory,
        )

    def start(self):
        self.transport.start()
        self.record['process_started'] = True
        result = self.call('initialize', {
            'clientInfo': {'name': 'plumb-goal-probe', 'version': '1.0.0'},
            'capabilities': {'experimentalApi': True}})
        self.transport.write({'method': 'initialized'})
        self.record['runtime_identity_observed'] = isinstance(result.get('userAgent'), str)

    def thread(self, instructions, *, resume=None):
        params = {'cwd': str(self.directory), 'permissions': 'plumb',
                  'approvalPolicy': 'never', 'runtimeWorkspaceRoots': [],
                  'config': {'web_search': 'disabled'}}
        if self.model:
            params['model'] = self.model
        if resume:
            self.thread_id = resume
            params.update(threadId=resume, excludeTurns=True)
        else:
            params.update(ephemeral=False, dynamicTools=[TOOL_SPEC], developerInstructions=instructions)
        result = self.call('thread/resume' if resume else 'thread/start', params)
        self.thread_id = result['thread']['id']
        self.thread_status = result['thread'].get('status', {}).get('type')
        self.record['thread_ids'].append(self.thread_id)
        retained = self.record.setdefault('retained_thread_ids', [])
        if self.thread_id not in retained:
            retained.append(self.thread_id)
        # sqlite_home relocates runtime DBs, not necessarily the persisted rollout transcript.
        rollout_path = result['thread'].get('path')
        self.record.setdefault('rollout_paths', []).append(rollout_path)
        expected_home = getattr(self.transport, 'isolated_codex_home', None)
        if expected_home is not None and isinstance(rollout_path, str) and rollout_path.strip():
            expected_root = Path(expected_home).resolve()
            if not Path(rollout_path).resolve().is_relative_to(expected_root):
                breach = {
                    'error_kind': 'codex_home_isolation_breached',
                    'expected_codex_home': str(expected_root),
                    'observed_rollout_path': str(rollout_path),
                    'remediation_hint': (
                        '检测到 codex 启动脚本覆盖了 CODEX_HOME，导致 rollout 写入外部目录；'
                        '请将包装脚本中的 export CODEX_HOME=... 改为 export CODEX_HOME="${CODEX_HOME:-...}"。'
                    ),
                }
                self.transport.isolation_breach = breach
                self.record['codex_home_isolation_breached'] = breach
                raise CodexError(
                    'Isolated CODEX_HOME was overridden by the executable launcher: ' + breach['remediation_hint'],
                    diagnostics=breach,
                )
        self._mcp_isolation()
        return self.thread_id

    def _mcp_isolation(self):
        params = {'threadId': self.thread_id}
        while True:
            page = self.call('mcpServerStatus/list', params)
            if any(row.get('runtimeStatus') != 'disabled' or any(row.get(key)
                   for key in ('tools', 'resources', 'resourceTemplates')) for row in page['data']):
                raise CodexError('Native goal probe found an unconfirmed external MCP connection')
            if not page.get('nextCursor'):
                break
            params['cursor'] = page['nextCursor']
        self.record['external_mcp_absent'] = True

    def call(self, method, params):
        self.phase = method
        identifier = self.transport.send(method, params)
        deadline = time.monotonic() + self.timeout
        while identifier not in self.responses:
            if time.monotonic() >= deadline:
                raise ProtocolTimeout(method, self.timeout)
            self.poll()
        message = self.responses.pop(identifier)
        if 'error' in message:
            raise RpcError(method, message['error'])
        return message['result']

    def poll(self):
        message = self.transport.receive()
        if message is None:
            return
        if 'method' in message and 'id' in message:
            self._request(message)
        elif 'id' in message:
            self.responses[message['id']] = message
        else:
            self._notification(message)

    def observe(self, seconds, *, until=None):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if until is not None and until():
                return True
            self.poll()
        return bool(until and until())

    def goal_get(self):
        self.goal = self.call('thread/goal/get', {'threadId': self.thread_id}).get('goal')
        self._record_goal('get', self.goal)
        return self.goal

    def goal_set(self, *, objective=None, status='active'):
        params = {'threadId': self.thread_id, 'status': status, 'origin': 'user'}
        if objective is not None:
            params['objective'] = objective
        self.goal = self.call('thread/goal/set', params)['goal']
        self._record_goal('set', self.goal)
        return self.goal

    def start_turn(self, prompt):
        params = {'threadId': self.thread_id, 'input': [{'type': 'text', 'text': prompt}],
                  'cwd': str(self.directory), 'permissions': 'plumb', 'approvalPolicy': 'never',
                  'runtimeWorkspaceRoots': []}
        wire_schema = resolve_wire_output_schema(PROBE_SCHEMA, provider=self.provider)
        if wire_schema is not None:
            params['outputSchema'] = wire_schema
        if self.model:
            params['model'] = self.model
        result = self.call('turn/start', params)
        turn = self._turn(result['turn']['id'])
        turn['explicit'] = True
        return turn['turn_id']

    def active_turns(self):
        return [turn for turn in self.turns if not turn.get('status')]

    def interrupt(self):
        for turn in list(self.active_turns()):
            self.call('turn/interrupt', {'threadId': self.thread_id, 'turnId': turn['turn_id']})
        self.release_tools(cancelled=True)

    def release_tools(self, *, cancelled=False):
        pending, self.held = self.held, []
        self.hold_tools = False
        for message in pending:
            self._answer_read(message, cancelled=cancelled)

    def stop(self):
        self.reject_tools = True
        if self.thread_id:
            goal = self.goal_get()
            if goal and goal['status'] == 'active':
                self.goal_set(status='paused')
            self.interrupt()
            self.observe(min(self.timeout, 5.0), until=lambda: not self.active_turns())

    def close(self):
        self.transport.close()

    def retire(self):
        if not self.thread_id:
            return
        if self.goal is not None:
            self.call('thread/goal/clear', {'threadId': self.thread_id, 'origin': 'user'})
            if self.goal_get() is not None:
                raise CodexError('Probe goal removal was not confirmed')
        self.call('thread/archive', {'threadId': self.thread_id})
        self.record['retained_thread_ids'].remove(self.thread_id)
        self.record.setdefault('archived_thread_ids', []).append(self.thread_id)

    def _turn(self, identifier):
        existing = next((turn for turn in self.turns if turn['turn_id'] == identifier), None)
        if existing is not None:
            return existing
        row = {'turn_id': identifier, 'explicit': False, 'tool_calls': 0, 'fixture_reads': 0,
               'provider_request_index_at_first_event': len(self.observer.catalogs), 'output_valid': False}
        self.turns.append(row)
        return row

    def _notification(self, message):
        params, method = message.get('params', {}), message.get('method')
        if params.get('threadId') != self.thread_id:
            return
        if method in ('thread/goal/updated', 'thread/goal/cleared'):
            self.goal = params.get('goal')
            self._record_goal(method, self.goal)
            return
        if method == 'thread/status/changed':
            self.thread_status = params.get('status', {}).get('type')
            self.events.append({'method': method, 'status': self.thread_status})
            return
        if method not in ('turn/started', 'turn/completed', 'item/completed'):
            return
        identifier = params.get('turnId', params.get('turn', {}).get('id'))
        if not identifier:
            return
        turn = self._turn(identifier)
        if method == 'turn/completed':
            # HTTP requests and stdio events are concurrent; these are snapshots, not a join key.
            turn.update(status=params['turn']['status'],
                        provider_request_index_at_completion=len(self.observer.catalogs))
            for item in params['turn'].get('items', []):
                self._item(turn, item)
        elif method == 'item/completed':
            self._item(turn, params['item'])
        if method in ('turn/started', 'turn/completed'):
            self.events.append({'method': method, 'turn_id': identifier,
                                'status': params.get('turn', {}).get('status')})

    def _item(self, turn, item):
        identity = (turn['turn_id'], item.get('id'))
        if item.get('id') and identity in self.seen_items:
            return
        self.seen_items.add(identity)
        kind = item.get('type')
        if kind == 'agentMessage' and item.get('phase') not in ('commentary', 'partial_answer'):
            try:
                output = json.loads(item.get('text', ''))
            except (ValueError, TypeError):
                turn['output_valid'] = False
                return
            valid = isinstance(output, dict) and set(output) == {'probe'}
            valid = valid and output['probe'] in ('continue', 'complete', 'idle')
            turn.update(output_valid=bool(valid), probe_output=output['probe'] if valid else None)
        elif kind not in ('agentMessage', 'reasoning', 'plan', 'userMessage'):
            turn['tool_calls'] += 1

    def _request(self, message):
        method, params = message['method'], message.get('params', {})
        if method == 'item/tool/call' and params.get('tool') == PROBE_TOOL:
            valid = (params.get('threadId') == self.thread_id and params.get('turnId')
                     and params.get('arguments') == {} and not params.get('namespace'))
            if valid and self.hold_tools and not self.reject_tools:
                self.held.append(message)
                return
            self._answer_read(message, cancelled=not valid or self.reject_tools)
            return
        result = {'item/commandExecution/requestApproval': {'decision': 'decline'},
                  'item/fileChange/requestApproval': {'decision': 'decline'},
                  'item/permissions/requestApproval': {'permissions': {}, 'scope': 'turn'},
                  'item/tool/requestUserInput': {'answers': {}}}.get(method)
        if result is None:
            self.transport.write({'id': message['id'], 'error': {
                'code': -32601, 'message': 'This probe only permits its fixture reader.'}})
        else:
            self.transport.write({'id': message['id'], 'result': result})

    def _answer_read(self, message, *, cancelled=False):
        params = message['params']
        if not cancelled:
            marker = (self.directory / 'probe.txt').read_text(encoding='utf-8')
            self._turn(params['turnId'])['fixture_reads'] += 1
            body = {'status': 'succeeded', 'marker': marker}
        else:
            body = {'status': 'cancelled'}
        self.transport.write({'id': message['id'], 'result': {'success': not cancelled,
            'contentItems': [{'type': 'inputText', 'text': json.dumps(body)}]}})

    def _record_goal(self, method, goal):
        row = {'method': method, 'goal': None if goal is None else {
            key: goal[key] for key in GOAL_FIELDS if key in goal}}
        self.goal_events.append(row)
        if self.publish:
            self.publish({'phase': 'native_goal_probe', **row})

    def _runtime_event(self, event):
        if event['phase'] == 'spawned':
            self.record['process_started'] = True
        safe = {key: event[key] for key in ('phase', 'process_group', 'cleanup_confirmed',
                                           'forced_shutdown', 'cleanup_signals') if key in event}
        self.record['process_events'].append(safe)
        if self.publish:
            self.publish(safe)
