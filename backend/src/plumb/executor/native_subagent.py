"""Native Codex app-server child sessions.

The app-server owns the child thread and its sandbox.  Plumb only supplies the bounded
prompt and keeps the child identity under the parent bridge; it never starts a second
executor process or widens the parent's read roots.
"""

from dataclasses import dataclass, field
import json
import time

from plumb.contracts.tool_errors import ToolArgumentError
from plumb.executor.base import ExecutorError
from plumb.executor.app_server_protocol import Notification
from plumb.executor.agent_text import select_final_text
from plumb.executor.host_calls import _pop_active_runtime, _push_active_runtime
from plumb.executor.tool_result_view import model_result

READ_ONLY_CHILD_TOOLS = frozenset({
    'plumb_session_read',
    'plumb_docs_read',
    'plumb_observations',
    'plumb_lab_read',
    'plumb_lab_inspect',
    'plumb_lab_material',
    'plumb_lab_process',
})
ALLOWED_CHILD_TOOLS = READ_ONLY_CHILD_TOOLS | frozenset({'plumb_lab_run'})
CHILD_LOCAL_READONLY_TOOLS = frozenset({
    'plumb_session_read',
    'plumb_docs_read',
    'plumb_observations',
})
MAX_CHILD_TOOL_CALLS = 60
MAX_CHILD_LOCAL_READONLY_CALLS = 120


@dataclass
class _Child:
    child_id: str
    expert_id: str
    thread_id: str
    turn_id: str | None = None
    status: str = 'queued'
    text: str = ''
    final_text: str | None = None
    fallback_text: str | None = None
    allow_legacy_deltas: bool = True
    retry_error: dict | None = None
    result: dict | None = None
    pending_tools: list = field(default_factory=list)
    tool_calls_count: int = 0
    readonly_calls_count: int = 0
    warn_tier: int = 0


class NativeAppServerSubagentRunner:
    """Run bounded children through the current app-server connection."""

    def __init__(self, runtime):
        self.runtime = runtime
        self.children: dict[str, _Child] = {}
        self.in_tool_call = False

    def spawn(self, spec):
        from plumb.executor.observation_policy import require_subagents_allowed

        require_subagents_allowed(self.runtime.request)
        parent_thread = self.runtime.state.thread_id
        if not parent_thread:
            raise ExecutorError('subagent_parent_thread_missing: parent thread is not ready.')
        fork = self.runtime._call('thread/fork', self._fork_params(parent_thread))
        thread_id = _thread_id(fork)
        prompt = _child_prompt(spec)
        child = _Child(thread_id, spec.expert_id, thread_id)
        self.children[thread_id] = child
        turn = self.runtime._call('turn/start', {
            'threadId': thread_id,
            'input': [{'type': 'text', 'text': prompt}],
            'cwd': self.runtime.request.session_dir,
            'permissions': 'plumb',
            'approvalPolicy': 'never',
            'runtimeWorkspaceRoots': [],
            **({'model': self.runtime.model} if self.runtime.model else {}),
        })
        turn_id = _turn_id(turn)
        self.runtime.state.child_usage_incomplete = True
        child.turn_id = turn_id
        if child.status == 'queued':
            child.status = 'running'
        self._drain_child_tools(child)
        self._publish(child)
        return {'child_id': thread_id, 'status': child.status}

    def peek(self, child_id):
        child = self.children.get(child_id)
        if child is None:
            return None
        return self._result(child)

    def wait(self, child_id):
        child = self._owned(child_id)
        while child.status in ('queued', 'running'):
            if self.runtime._cancelled() or self.runtime._timed_out():
                self.stop(child_id)
                break
            self.drain_pending_tools()
            consumed = self.runtime._poll(defer_tools=True)
            self.drain_pending_tools()
            if not consumed and child.status in ('queued', 'running'):
                time.sleep(0.005)
        return self._result(child)

    def drain_pending_tools(self):
        for child in list(self.children.values()):
            self._drain_child_tools(child)

    def _drain_child_tools(self, child):
        if child.turn_id is None or not child.pending_tools:
            return
        pending, child.pending_tools = child.pending_tools, []
        for message in pending:
            self._handle_tool_call(child, message)

    def stop(self, child_id):
        child = self._owned(child_id)
        if child.status in ('completed', 'blocked', 'cancelled'):
            return self._result(child)
        if child.turn_id:
            # Child interruption can be invoked while the parent turn is already cancelled or
            # past its wall deadline; bypass the parent deadline check for a bounded interrupt
            # attempt and never crash the shutdown path if the child already exited.
            from plumb.executor.app_server import (
                INTERRUPT_TIMEOUT_SECONDS, _Cancelled, _TimedOut,
            )

            prev_bypass = getattr(self.runtime, '_bypass_deadline_for_child_stop', False)
            self.runtime._bypass_deadline_for_child_stop = True
            try:
                if self.runtime._cancelled():
                    self.runtime.transport.send('turn/interrupt', {
                        'threadId': child.thread_id, 'turnId': child.turn_id,
                    })
                else:
                    self.runtime._call(
                        'turn/interrupt',
                        {'threadId': child.thread_id, 'turnId': child.turn_id},
                        timeout_s=INTERRUPT_TIMEOUT_SECONDS,
                    )
            except (ExecutorError, _Cancelled, _TimedOut, OSError):
                pass
            finally:
                self.runtime._bypass_deadline_for_child_stop = prev_bypass
        if child.status in ('queued', 'running'):
            child.status = 'cancelled'
            child.result = {'thread_id': child.thread_id, 'turn_id': child.turn_id,
                            'status': 'cancelled'}
            self._publish(child)
        return self._result(child)

    def handle_message(self, message):
        """Consume one child notification before the parent turn state sees it."""
        notification = Notification(message)
        child = self.children.get(notification.thread_id)
        if child is None or not notification.method:
            return False
        self.observe_usage(notification)
        method, params = notification.method, notification.params
        if method == 'turn/started':
            child.turn_id = _required_turn_id(notification.turn_id)
        elif method == 'item/agentMessage/delta':
            child.text += params.get('delta', '')
        elif method == 'item/started':
            for item in notification.items:
                if item.get('type') == 'agentMessage' and item.get('phase') is not None:
                    # Once phases are available, deltas alone cannot prove a final message.
                    child.allow_legacy_deltas = False
        elif method == 'item/completed':
            self._message_items(child, notification.items)
        elif method == 'item/tool/call':
            if child.turn_id is None:
                child.pending_tools.append(message)
            else:
                self._handle_tool_call(child, message)
        elif method in ('item/commandExecution/requestApproval',
                        'item/fileChange/requestApproval',
                        'item/permissions/requestApproval',
                        'item/tool/requestUserInput'):
            self._decline_control_request(message)
        elif method == 'turn/completed':
            self._complete(child, notification)
        elif method == 'error' and params.get('willRetry') is True:
            child.retry_error = params.get('error')
        elif method in ('thread/closed', 'error'):
            child.status = 'cancelled' if method == 'thread/closed' else 'blocked'
            child.result = {'thread_id': child.thread_id, 'turn_id': child.turn_id,
                            'status': child.status}
            if method == 'error':
                child.result['error'] = params.get('error')
        else:
            return False
        self._publish(child)
        return True

    def observe_usage(self, notification):
        child = self.children.get(notification.thread_id)
        if child is None:
            return
        started = (notification.method in ('turn/started', 'turn/completed')
                   and isinstance(notification.turn_id, str) and bool(notification.turn_id))
        counted = (notification.method == 'thread/tokenUsage/updated' and child.turn_id is not None
                   and notification.usage_turn_id == child.turn_id)
        if started or counted:
            self.runtime.state.child_usage_incomplete = True

    @staticmethod
    def _message_items(child, items):
        for item in items:
            if item.get('type') != 'agentMessage' or not isinstance(item.get('text'), str):
                continue
            child.allow_legacy_deltas = False
            child.final_text, child.fallback_text = select_final_text(
                item, child.final_text, child.fallback_text)

    def _complete(self, child, notification):
        self._message_items(child, notification.items)
        turn = notification.turn
        child.turn_id = notification.turn_id or child.turn_id
        status = turn.get('status')
        child.status = _terminal_status(status, child.status)
        # The terminal snapshot can repair missing deltas. An explicit final answer also
        # takes precedence over later commentary or older providers' unphased messages.
        text = child.final_text if child.final_text is not None else child.fallback_text
        legacy_text = child.text if child.allow_legacy_deltas else ''
        child.result = {'thread_id': child.thread_id, 'turn_id': child.turn_id,
                        'status': status, 'text': legacy_text if text is None else text}
        if turn.get('error') is not None:
            child.result['error'] = turn['error']

    def _handle_tool_call(self, child, message):
        params = message.get('params', {})
        if not isinstance(params, dict):
            params = {}
        tool = params.get('tool')
        parent_declared = any(spec.get('name') == tool for spec in self.runtime.request.dynamic_tools)
        valid = (
            tool in ALLOWED_CHILD_TOOLS
            and parent_declared
            and not self.runtime.request.lab_observation_mode
            and not getattr(self.runtime, 'finalizing', False)
            and not getattr(self.runtime, 'quiescing', False)
            and self.runtime._base_call_tool is not None
            and child.status in ('queued', 'running')
            and child.turn_id is not None
            and params.get('threadId') == child.thread_id
            and params.get('turnId') == child.turn_id
            and not params.get('namespace')
            and isinstance(params.get('callId'), str) and bool(params['callId'])
            and not self.runtime._cancelled()
            and not self.runtime._timed_out()
        )
        if not valid:
            self._reject_tool(message)
            return
        counted_child_call = False
        if tool in CHILD_LOCAL_READONLY_TOOLS and child.readonly_calls_count < MAX_CHILD_LOCAL_READONLY_CALLS:
            child.readonly_calls_count += 1
        else:
            counted_child_call = True
            child.tool_calls_count += 1
            if child.tool_calls_count > MAX_CHILD_TOOL_CALLS:
                soft_output = {
                    'status': 'tool_budget_exhausted',
                    'error': f'Subagent tool call budget ({MAX_CHILD_TOOL_CALLS}) is exhausted.',
                    'instruction': (
                        'Stop calling tools immediately and return your concise, evidence-backed '
                        'findings and any open gaps to the parent expert now.'
                    ),
                }
                self.runtime.transport.write({'id': message.get('id'), 'result': {
                    'success': False,
                    'contentItems': [{'type': 'inputText', 'text': json.dumps(soft_output, ensure_ascii=False)}],
                }})
                return
        call_id = f'subagent:{child.child_id}:{params["callId"]}'
        self.in_tool_call = True
        budget_stack = _push_active_runtime(self.runtime)
        try:
            output = self.runtime._base_call_tool(tool, params.get('arguments'), call_id)
            success = output.get('status') not in ('failed', 'blocked', 'cancelled')
        except ToolArgumentError as error:
            output = error.result()
            success = False
        except (ExecutorError, ValueError, KeyError, TypeError) as error:
            output = {'status': 'failed', 'error': str(error)}
            success = False
        finally:
            _pop_active_runtime(budget_stack)
            self.in_tool_call = False
            self.runtime.last_turn_activity = time.monotonic()
        view = model_result(tool, output, self.runtime.request.tool_result_projection)
        if counted_child_call and isinstance(view, dict):
            remaining = max(0, MAX_CHILD_TOOL_CALLS - child.tool_calls_count)
            ratio = child.tool_calls_count / MAX_CHILD_TOOL_CALLS
            if (ratio >= 0.90 or remaining <= 3) and (child.warn_tier < 90 or remaining <= 3):
                child.warn_tier = 90
                view = {
                    **view,
                    '_budget_notice': (
                        f'URGENT subagent budget notice ({child.tool_calls_count}/{MAX_CHILD_TOOL_CALLS}, '
                        f'{remaining} left): wrap up now and return concise findings to the parent.'
                    ),
                }
            elif ratio >= 0.75 and child.warn_tier < 75:
                child.warn_tier = 75
                view = {
                    **view,
                    '_budget_notice': (
                        f'Subagent budget notice ({child.tool_calls_count}/{MAX_CHILD_TOOL_CALLS}, '
                        f'{remaining} left): start converging and write your summary for the parent.'
                    ),
                }
        self.runtime.transport.write({'id': message.get('id'), 'result': {
            'success': success,
            'contentItems': [{'type': 'inputText', 'text': json.dumps(view, ensure_ascii=False)}],
        }})

    def _decline_control_request(self, message):
        responses = {
            'item/commandExecution/requestApproval': {'decision': 'decline'},
            'item/fileChange/requestApproval': {'decision': 'decline'},
            'item/permissions/requestApproval': {'permissions': {}, 'scope': 'turn'},
            'item/tool/requestUserInput': {'answers': {}},
        }
        method = message.get('method')
        if method in responses:
            self.runtime.transport.write({'id': message.get('id'), 'result': responses[method]})

    def _reject_tool(self, message):
        # Forked children inherit parent tool declarations and may invoke only bounded non-staging host tools.
        allowed = ', '.join(sorted(ALLOWED_CHILD_TOOLS))
        self.runtime.transport.write({'id': message.get('id'), 'result': {
            'success': False, 'contentItems': [{
                'type': 'inputText',
                'text': f'Child host tools permit only parent-authorized bounded analysis tools ({allowed}); '
                        'artifact staging, prerequisites, environment mutation, and nested subagents are forbidden.',
            }],
        }})

    def _fork_params(self, parent_thread):
        params = {
            'threadId': parent_thread,
            'ephemeral': True,
            'attachToSource': False,
            'excludeTurns': True,
            'cwd': self.runtime.request.session_dir,
            'permissions': 'plumb',
            'runtimeWorkspaceRoots': [],
            'threadSource': 'subAgentThreadSpawn',
        }
        return params

    def _owned(self, child_id):
        child = self.children.get(child_id)
        if child is None:
            raise ExecutorError('subagent_not_owned: child does not belong to this parent session.',
                                diagnostics={'error_kind': 'subagent_not_owned', 'child_id': child_id})
        return child

    @staticmethod
    def _result(child):
        result = {'child_id': child.child_id, 'status': child.status}
        if child.result is not None:
            result['result'] = {**child.result}
            if child.retry_error is not None:
                result['result']['retry_error'] = child.retry_error
        return result

    def _publish(self, child):
        frame = {
            'phase': 'subagent', 'child_id': child.child_id, 'thread_id': child.thread_id,
            'turn_id': child.turn_id, 'expert_id': child.expert_id, 'status': child.status,
        }
        if child.retry_error is not None:
            frame['retry_error'] = child.retry_error
        if child.result and 'error' in child.result:
            frame['error'] = child.result['error']
        self.runtime.transport.publish(frame)


def _thread_id(response):
    thread = response.get('thread', {}) if isinstance(response, dict) else {}
    value = thread.get('id')
    if not isinstance(value, str) or not value:
        raise ExecutorError('subagent_protocol_invalid: thread/fork returned no child thread id.')
    return value


def _turn_id(response):
    turn = response.get('turn', {}) if isinstance(response, dict) else {}
    return _required_turn_id(turn.get('id'))


def _required_turn_id(value):
    if not isinstance(value, str) or not value:
        raise ExecutorError('subagent_protocol_invalid: turn/start returned no child turn id.')
    return value


def _child_prompt(spec):
    roots = json.dumps(list(spec.read_roots), ensure_ascii=False)
    return ("You are a bounded Plumb child expert. Work strictly within the parent's authorized "
            f"scope ({spec.scope}) and roots {roots}. Do not create new targets, credentials, "
            "tools, or network access, do not stage final deliverables into PLUMB_SESSION_OUT, "
            "and do not spawn nested subagents. Return concise observations to the parent.\n\n"
            + spec.prompt)


def _terminal_status(provider_status, current_status):
    """Keep an interrupt a cancellation even when the server reports its final turn state."""
    if current_status == 'cancelled' or provider_status in ('interrupted', 'cancelled', 'canceled'):
        return 'cancelled'
    return 'completed' if provider_status == 'completed' else 'blocked'
