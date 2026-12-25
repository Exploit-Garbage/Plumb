"""Delivery receipts follow actual input submission, including live turn steering."""

import json

from plumb.kernel.agents import AGENTS, bind_runtime
from plumb.persistence.conversation_messages import pending_messages, deliver_messages
from plumb.persistence.session_runtime import SessionRuntime
from plumb.persistence.supervision import (
    interim_messages, pending_requests, record_report, record_steer,
)


class SessionInput:
    def __init__(self, store, evidence, task_id, session_id, *, ids=None, clock=None):
        self.store, self.task_id, self.session_id = store, task_id, session_id
        self.ids, self.clock = ids, clock
        self.runtime = SessionRuntime(evidence, task_id, session_id)
        session = store.load_session(session_id).record
        self.agent_id = session.agent_id
        self.role = session.role
        # Repair has frozen input: operator notes remain pending for the next research turn.
        self.initial = [] if session.repair_of_session_id else pending_messages(store, task_id, self.agent_id)
        self.initial_ids = {row['message_id'] for row in self.initial}
        self.stream_sequence = 0
        self.phase_counts = {}
        self.runtime_sequence = 0
        self.message_first_seen = {}
        self._pending_cache_version = None
        self._pending_cache_value = None

    def prompt(self, text):
        if not self.initial:
            return text
        messages = [{'id': row['message_id'], 'text': row['text']} for row in self.initial]
        return text + '\nOperator messages for this turn:\n' + json.dumps(messages, ensure_ascii=False)

    def pending(self):
        repo = getattr(self.store, '_repo', None)
        active_tx = getattr(repo, '_active_transaction', None)
        in_tx = callable(active_tx) and active_tx() is not None
        version_fn = getattr(repo, 'task_version', None)
        version = None if in_tx else (version_fn(self.task_id) if callable(version_fn) else None)
        if version is not None and version == self._pending_cache_version and self._pending_cache_value is not None:
            return [dict(item) for item in self._pending_cache_value]

        messages = [{'id': row['message_id'], 'text': row['text']}
                    for row in pending_messages(self.store, self.task_id, self.agent_id)
                    if row['message_id'] not in self.initial_ids]
        if self.role == 'lead':
            # Lead never receives phase-report supervision requests or delegated environment-gap
            # repair routes; skipping those projections avoids per-notification DB scans.
            result = messages
        else:
            from plumb.kernel.repair_input import pending_repair_inputs

            supervision = [{
                'id': 'supervision:' + row['request_id'],
                'text': ('Lead requests a concise phase report. Start a new interim public message '
                         'with this exact first line:\n'
                         f'[plumb-phase-report:{row["request_id"]}]\n'
                         'Then state the current phase, new evidence, '
                         'the concrete blocker if any, why the next step is justified, and what would '
                         'falsify the current route. Tie the handoff to your original criterion IDs, '
                         'existing evidence references and unresolved checks. State whether you have '
                         'an evidence-backed candidate Delivery or a concrete unresolved handoff; '
                         'do not keep this work order open just to finish the entire Task. '
                         'Do not reuse this marker in a final answer or '
                         'Delivery. This is an interim report; keep '
                         'working only where the existing authorization and evidence support it.'),
            } for row in pending_requests(self.store, self.task_id, self.session_id)]
            result = messages + supervision + pending_repair_inputs(self.store, self.task_id, self.session_id)
        if version is not None:
            self._pending_cache_version = version
            self._pending_cache_value = tuple(dict(item) for item in result)
        return [dict(item) for item in result]

    def delivered(self, message_id):
        self._pending_cache_version = None
        self._pending_cache_value = None
        if message_id.startswith('environment-gap:'):
            from plumb.kernel.repair_input import record_repair_delivered

            record_repair_delivered(self.store, self.ids, self.task_id, self.session_id, message_id)
            return
        if message_id.startswith('supervision:'):
            # The message ID alone does not prove which turn accepted this request.
            # Supervision delivery is recorded by the exact input_steer lifecycle instead.
            return
        deliver_messages(self.store, [message_id], self.session_id)

    def publish(self, event):
        phase = event['phase']
        receipt = self._receipt_event(event)
        if (phase.startswith('stream-') or phase == 'host-output') and hasattr(self.runtime, 'publish_stream'):
            reference = self.runtime.publish_stream(receipt)
        else:
            reference = self.runtime.append(receipt)
        self._supervision_event(event, reference)
        if phase in ('thread', 'turn'):
            bind_runtime(self.store, self.session_id, event)
        if phase in ('native-goal', 'native-goal-thread'):
            from plumb.kernel.native_goals import record_native_goal

            record_native_goal(self.store, self.session_id,
                {**event, 'action': 'running', 'cleanup_confirmed': False}
                if phase == 'native-goal-thread' else event)
        completed = phase == 'result' and event.get('stop_reason') is None
        if phase == 'input_submitted' or completed:
            deliver_messages(self.store, self.initial_ids, self.session_id)
        return reference

    def _supervision_event(self, event, reference):
        self.runtime_sequence += 1
        source = {'id': reference.id, 'uri_or_blob_ref': reference.uri_or_blob_ref,
                  'sequence': self.runtime_sequence}
        if event.get('kind') == 'message':
            identity = tuple(event.get(key) for key in ('thread_id', 'turn_id', 'item_id'))
            if all(isinstance(value, str) and value for value in identity):
                source['first_seen_sequence'] = self.message_first_seen.setdefault(
                    identity, self.runtime_sequence)
        if self.ids is None:
            return
        now = self.clock.now() if self.clock is not None else 0
        if event['phase'] == 'input_steer':
            record_steer(self.store, self.ids, self.task_id, self.session_id, event, source, now)
        elif event.get('kind') == 'message':
            record_report(self.store, self.ids, self.task_id, self.session_id, event, source, now)

    def _receipt_event(self, event):
        if event['phase'].startswith('stream-') or event['phase'] == 'host-output':
            # Model notifications and host command output share one append-only UI sequence.
            self.stream_sequence += 1
            return {**event, 'phase': f'stream-{self.stream_sequence}'}
        phase = event['phase']
        count = self.phase_counts.get(phase, 0) + 1
        self.phase_counts[phase] = count
        # Preserve legacy ownership markers while allowing more than one turn per Session.
        return event if count == 1 else {**event, 'phase': f'{phase}-{count}', 'runtime_phase': phase}

    def interim_messages(self, thread_id, turn_id):
        return interim_messages(self.store, self.task_id, self.session_id, thread_id, turn_id)

    def fields(self):
        agent = self.store._repo.load(AGENTS, self.agent_id) if self.agent_id else None
        return {'agent_id': self.agent_id,
                'thread_id': agent[0]['thread_id'] if agent else None,
                'agent_dir': agent[0]['agent_dir'] if agent else None,
                'tool_contract_version': agent[0].get('tool_contract_version', 1) if agent else 1,
                'prior_tool_contract': agent[0].get('tool_contract') if agent else None,
                'pending_input': self.pending, 'input_delivered': self.delivered,
                'publish_runtime': self.publish, 'interim_messages': self.interim_messages}
