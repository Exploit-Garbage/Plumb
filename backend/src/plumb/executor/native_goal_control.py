"""Host-owned goal suspension and cleanup; interruption alone does not pause a goal."""

import time

from plumb.executor.codex import CodexError
from plumb.executor.app_server_transport import RpcError


class NativeGoalControl:
    def __init__(self, runtime):
        self.runtime = runtime
        self.created = False
        self.cleared = False

    def get(self):
        runtime = self.runtime
        goal = runtime._call('thread/goal/get', {'threadId': runtime.state.thread_id}).get('goal')
        runtime.state.goal, runtime.state.goal_observed = goal, True
        return goal

    def set(self, status, *, objective=None):
        runtime = self.runtime
        params = {'threadId': runtime.state.thread_id, 'status': status, 'origin': 'user'}
        if objective is not None:
            params['objective'] = objective
        # A lost acknowledgement can still have created a persistent goal.
        self.created = True
        goal = runtime._call('thread/goal/set', params)['goal']
        runtime.state.goal, runtime.state.goal_observed = goal, True
        return goal

    def pause_goal(self):
        """Pause an active native goal without immediately interrupting in-flight turns."""
        runtime = self.runtime
        runtime.quiescing = True
        pending, runtime.pending_tools = list(runtime.pending_tools), []
        for message in pending:
            runtime._server_request(message)
        observed = runtime.state.goal
        if isinstance(observed, dict) and observed.get('status') == 'active':
            # Skip redundant pre-pause thread/goal/get round-trip that gives app-server a
            # window to auto-start an extra continuation turn before pause takes effect.
            self.set('paused')
            goal = self.get()
        else:
            goal = self.get()
            if goal and goal['status'] == 'active':
                self.set('paused')
                goal = self.get()
        if goal and goal['status'] == 'active':
            raise CodexError('Native goal remained active after host pause', cleanup_confirmed=False)
        return goal

    def pause_and_stop(self):
        self.pause_goal()
        self._interrupt_active()

    def _interrupt_active(self):
        runtime = self.runtime
        deadline = time.monotonic() + runtime.policy.rpc_timeout_s
        interrupted = set()
        while runtime.state.active_turns():
            for identifier in runtime.state.active_turns():
                if identifier not in interrupted:
                    self._interrupt(identifier)
                    interrupted.add(identifier)
            if not runtime.state.active_turns():
                break
            if time.monotonic() >= deadline:
                raise CodexError('Native goal turns did not stop after host pause',
                                 cleanup_confirmed=False, diagnostics={'error_kind': 'protocol_timeout'})
            runtime._drain_tools()
            runtime._poll(defer_tools=True)
        runtime._drain_tools()

    def _interrupt(self, identifier):
        runtime = self.runtime
        try:
            runtime._call('turn/interrupt', {'threadId': runtime.state.thread_id, 'turnId': identifier})
        except RpcError:
            # A completed turn may race the interrupt acknowledgement.
            if identifier in runtime.state.active_turns():
                raise

    def clear(self):
        runtime = self.runtime
        runtime._call('thread/goal/clear', {'threadId': runtime.state.thread_id, 'origin': 'user'})
        if self.get() is not None:
            raise CodexError('Native goal clear did not persist', cleanup_confirmed=False)
        self.cleared = True

    def cleanup(self):
        if not self.created:
            return
        try:
            self.pause_and_stop()
        finally:
            # Clear even after a failed interrupt, so a later process cannot resume the goal.
            self.clear()
