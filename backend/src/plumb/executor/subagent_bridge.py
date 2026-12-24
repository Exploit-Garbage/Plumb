"""Capability-gated child-agent lifecycle bridge.

The bridge is transport-neutral. A Codex app-server adapter supplies a runner for the observed
child-agent protocol; tests and other executors can provide the same small seam. Until a receipt
proves ``subagents``, spawn is rejected before the runner is called.
"""

from copy import deepcopy
from dataclasses import replace
from typing import Protocol

from plumb.contracts.executor import CapabilityRequest, FeatureSet
from plumb.contracts.subagent import SUBAGENT_FEATURE, SubagentHandle, SubagentSpec
from plumb.executor.base import ExecutorError
from plumb.executor.capability_contract import negotiate
from plumb.service.tool_arguments import ToolArgumentError, validate_arguments


class SubagentRunner(Protocol):
    def spawn(self, spec: SubagentSpec) -> SubagentHandle | dict: ...
    def wait(self, child_id: str) -> SubagentHandle | dict: ...
    def stop(self, child_id: str) -> SubagentHandle | dict: ...


def subagent_tool_specs():
    """Return explicit function tools for a future app-server/custom-tool adapter."""
    return (
        _tool('plumb_subagent_spawn', 'Start one bounded read-only child expert.', {
            'expert_id': {'type': 'string'}, 'prompt': {'type': 'string'}}, ('expert_id', 'prompt')),
        _tool('plumb_subagent_list', 'List children owned by this parent session.', {}, ()),
        _tool('plumb_subagent_wait', 'Wait for one owned child and return its terminal result.', {
            'child_id': {'type': 'string'}}, ('child_id',)),
        _tool('plumb_subagent_stop', 'Stop one owned child without changing parent authorization.', {
            'child_id': {'type': 'string'}}, ('child_id',)),
    )


class SubagentBridge:
    """Enforce parent identity, capability evidence and a five-child concurrency ceiling."""

    def __init__(self, *, parent_task_id, parent_session_id, parent_agent_id, scope, read_roots,
                 receipt, runner: SubagentRunner, max_children=5):
        self.parent_task_id = parent_task_id
        self.parent_session_id = parent_session_id
        self.parent_agent_id = parent_agent_id
        self.scope = scope
        self.read_roots = tuple(read_roots)
        self.receipt = receipt or {}
        self.runner = runner
        if type(max_children) is not int or max_children < 1:
            raise ValueError('max_children must be a positive integer.')
        self.max_children = max_children
        self._children: dict[str, SubagentHandle] = {}
        self._settled_children: set[str] = set()
        self._calls: dict[str, dict] = {}

    def _sync_children(self):
        """Refresh cached child statuses from the runner so completed children release concurrency slots."""
        peek = getattr(self.runner, 'peek', None)
        if not callable(peek):
            return
        for child_id, handle in list(self._children.items()):
            if handle.status not in ('queued', 'running'):
                continue
            snapshot = peek(child_id)
            if snapshot is not None:
                self._children[child_id] = self._coerce(snapshot, handle)

    def spawn(self, *, expert_id, prompt):
        self._require_capability()
        self._sync_children()
        active_handles = [handle for handle in self._children.values() if handle.status in ('queued', 'running')]
        if len(active_handles) >= self.max_children:
            return {
                'status': 'failed',
                'code': 'subagent_capacity_exceeded',
                'error': (
                    f'subagent_capacity_exceeded: parent child limit ({self.max_children}) reached; '
                    'wait for or stop an active child before spawning another.'
                ),
                'max_children': self.max_children,
                'active_count': len(active_handles),
                'active_child_ids': [h.child_id for h in active_handles],
                'guidance': (
                    'Call plumb_subagent_wait(child_id=...) or plumb_subagent_stop(child_id=...) '
                    'on one of active_child_ids to free a concurrency slot before calling '
                    'plumb_subagent_spawn again.'
                ),
            }
        spec = SubagentSpec(
            parent_task_id=self.parent_task_id, parent_session_id=self.parent_session_id,
            parent_agent_id=self.parent_agent_id, expert_id=expert_id, prompt=prompt,
            scope=self.scope, read_roots=self.read_roots,
        )
        handle = self._coerce_spawn(self.runner.spawn(spec), spec)
        self._children[handle.child_id] = handle
        return handle.as_dict()

    def list(self):
        self._sync_children()
        return [handle.as_dict() for handle in self._children.values()]

    def call(self, name, arguments=None, *, call_id=None):
        """Dispatch one explicit dynamic-tool call without widening the parent grant."""
        if call_id is None:
            return self._dispatch(name, {} if arguments is None else arguments)
        if not isinstance(call_id, str) or not call_id.strip():
            raise ToolArgumentError('Subagent call ID must be a nonempty string.', field='call_id',
                                    expected='nonempty string', actual=type(call_id).__name__)
        if call_id in self._calls:
            return self._replay(self._calls[call_id], name, arguments)
        # Register intent before invoking a runner: even a lost response cannot start a second child.
        attempt = {'name': name, 'arguments': deepcopy(arguments), 'state': 'started'}
        self._calls[call_id] = attempt
        try:
            result = self._dispatch(name, arguments)
            attempt.update(state='finished', result=deepcopy(result))
        except Exception as error:
            attempt.update(state='failed', error=error)
            raise
        return result

    def _dispatch(self, name, arguments):
        spec = next((row for row in subagent_tool_specs() if row['name'] == name), None)
        if spec is None:
            raise ExecutorError('subagent_tool_unknown: ' + str(name),
                                diagnostics={'error_kind': 'subagent_tool_unknown', 'tool': name})
        validate_arguments(spec['inputSchema'], arguments)
        if name == 'plumb_subagent_spawn':
            return self.spawn(expert_id=arguments['expert_id'], prompt=arguments['prompt'])
        if name == 'plumb_subagent_list':
            return {'children': self.list()}
        if name == 'plumb_subagent_wait':
            return self.wait(arguments['child_id'])
        return self.stop(arguments['child_id'])

    @staticmethod
    def _replay(attempt, name, arguments):
        if attempt['name'] != name or attempt['arguments'] != arguments:
            raise ExecutorError('subagent_call_conflict: call ID identifies a different intent.',
                                diagnostics={'error_kind': 'subagent_call_conflict'})
        if attempt['state'] == 'failed':
            raise attempt['error']
        if attempt['state'] == 'finished':
            return {**deepcopy(attempt['result']), 'replayed': True}
        raise ExecutorError('subagent_call_inflight: original call has not settled.',
                            cleanup_confirmed=False,
                            diagnostics={'error_kind': 'subagent_call_inflight'})

    def wait(self, child_id):
        self._sync_children()
        handle = self._owned(child_id)
        if handle.status in ('completed', 'blocked', 'cancelled'):
            if child_id in self._settled_children:
                return {**handle.as_dict(), 'replayed': True}
            self._settled_children.add(child_id)
            return handle.as_dict()
        updated = self._coerce(self.runner.wait(child_id), handle)
        self._children[child_id] = updated
        if updated.status in ('completed', 'blocked', 'cancelled'):
            self._settled_children.add(child_id)
        return updated.as_dict()

    def stop(self, child_id):
        self._sync_children()
        handle = self._owned(child_id)
        if handle.status in ('completed', 'blocked', 'cancelled'):
            if child_id in self._settled_children:
                return {**handle.as_dict(), 'replayed': True}
            self._settled_children.add(child_id)
            return handle.as_dict()
        updated = self._coerce(self.runner.stop(child_id), handle)
        self._children[child_id] = updated
        if updated.status in ('completed', 'blocked', 'cancelled'):
            self._settled_children.add(child_id)
        return updated.as_dict()

    def _require_capability(self):
        request = CapabilityRequest(features=FeatureSet(required=(SUBAGENT_FEATURE,)))
        result = negotiate(request, self.receipt)
        if result.supported:
            return
        raise ExecutorError(
            'executor_capability_unsupported: observed executor does not support subagents.',
            diagnostics={'error_kind': 'executor_capability_unsupported',
                         'process_started': False, **result.diagnostics()})

    def _owned(self, child_id):
        handle = self._children.get(child_id)
        if handle is None:
            # An unknown caller-supplied handle is a correctable tool argument, not a lost runner.
            raise ToolArgumentError(
                'subagent_not_owned: select an exact child_id owned by this parent session.',
                field='child_id', expected=list(self._children), actual=child_id)
        return handle

    @staticmethod
    def _coerce_spawn(value, spec):
        if isinstance(value, SubagentHandle):
            result = value
        elif isinstance(value, dict):
            try:
                result = SubagentHandle(
                    child_id=value['child_id'],
                    parent_session_id=value.get('parent_session_id', spec.parent_session_id),
                    expert_id=value.get('expert_id', spec.expert_id),
                    status=value.get('status', 'queued'), result=value.get('result'))
            except (KeyError, TypeError, ValueError) as error:
                raise ExecutorError('Invalid subagent runner response.', cleanup_confirmed=False) from error
        else:
            raise ExecutorError('Invalid subagent runner response.', cleanup_confirmed=False)
        if result.parent_session_id != spec.parent_session_id or result.expert_id != spec.expert_id:
            raise ExecutorError('subagent_parent_mismatch: runner changed the owning session or expert.',
                                cleanup_confirmed=False)
        return result

    @staticmethod
    def _coerce(value, previous):
        if isinstance(value, SubagentHandle):
            result = value
        elif isinstance(value, dict):
            keys = ('child_id', 'parent_session_id', 'expert_id', 'status', 'result')
            try:
                result = replace(previous, **{key: value[key] for key in keys if key in value})
            except (TypeError, ValueError) as error:
                raise ExecutorError('Invalid subagent runner response.', cleanup_confirmed=False) from error
        else:
            raise ExecutorError('Invalid subagent runner response.', cleanup_confirmed=False)
        if (result.parent_session_id != previous.parent_session_id
                or result.expert_id != previous.expert_id or result.child_id != previous.child_id):
            raise ExecutorError('subagent_parent_mismatch: runner changed the child, owning session or expert.',
                                cleanup_confirmed=False)
        return result


def _tool(name, description, properties, required):
    return {'type': 'function', 'name': name, 'description': description,
            'inputSchema': {'type': 'object', 'properties': properties,
                            'required': list(required), 'additionalProperties': False}}
