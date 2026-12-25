"""Turn-local interpretation of app-server notifications and observed usage."""

from plumb.contracts import SessionResult, UsageRecord
from plumb.executor.agent_text import select_final_text
from plumb.executor.app_server_protocol import Notification, TOKEN_FIELDS, token_counts
from plumb.executor.codex import CodexError, CodexOutputError, _event_lines, _parse_output_text
from plumb.executor.events import EventPublisher
from plumb.executor.usage_diagnostics import usage_diagnostics
from plumb.contracts.provider_error import (
    ERROR_KIND_CONTEXT_WINDOW_EXCEEDED,
    ERROR_KIND_QUOTA_EXHAUSTED,
    is_context_window_exceeded,
    is_quota_exhausted,
    rate_limit_error,
)


class TurnState:
    def __init__(self, request):
        self.request = request
        self.publisher = EventPublisher(request)
        self.thread_id = request.thread_id
        self.turn_id = None
        self.starting = False
        self.completed = None
        self.final_text = None
        self.fallback_text = None
        self.answer_items = {}
        self.interim_items = []
        self.total = None
        self.resumed_thread = bool(request.thread_id)
        self.baseline = None if request.thread_id else dict.fromkeys(TOKEN_FIELDS, 0)
        self.baseline_source = 'unrecorded' if request.thread_id else 'new_thread_zero'
        self.usage_complete = not bool(request.thread_id)
        self.child_usage_incomplete = False
        self.usage_finalization_observed = False
        self.usage_forced_shutdown = False
        self.usage_forced_shutdown_invalidated = False
        self.pending = []
        self.current_seen = False
        self.invalid_tool_calls = {}
        self.invalid_tool_call_counts = {}
        self.invalid_tool_call_ids = set()
        self.successful_tool_call_ids = set()
        self.successful_tool_calls = {}

    def select_thread(self, *, resumed):
        self.resumed_thread = resumed
        if not resumed:
            # A changed tool contract can replace a requested thread. Its usage starts
            # at zero even when the request still names the preceding conversation.
            self.thread_id, self.total = None, None
            self.baseline = dict.fromkeys(TOKEN_FIELDS, 0)
            self.baseline_source = 'new_thread_zero'
            self.usage_complete = True

    def notification(self, message):
        event = Notification(message)
        if event.thread_id != self.thread_id:
            return
        if self.starting and self.turn_id is None:
            self.pending.append(message)
            return
        method, turn_id = event.method, event.turn_id
        if self.turn_id is not None and turn_id == self.turn_id:
            self.current_seen = True
        if method == 'thread/tokenUsage/updated':
            self._usage(event, restored=self.starting and not self.current_seen)
            return
        if not self.starting:
            return
        if method == 'thread/compacted':
            self.publisher.app_server(message)
            return
        if turn_id != self.turn_id:
            return
        self.observe_child_usage(event)
        if method == 'turn/completed':
            self.completed = event.turn
        # Publication persists supervision correlation before final-answer selection.
        self.publisher.app_server(message)
        if method in ('turn/completed', 'item/completed'):
            for item in event.items:
                if item.get('type') == 'agentMessage':
                    self.answer_items[item['id']] = item
            self.select_answer()

    def select_answer(self):
        correlated = (self.request.interim_messages(self.thread_id, self.turn_id)
                      if self.request.interim_messages else ())
        identities = {item['item_id']: item for item in correlated}
        self.final_text, self.fallback_text, self.interim_items = None, None, []
        # Re-evaluate after acknowledgements and preserve first item order when a
        # terminal snapshot repeats earlier items or updates their completed text.
        for identifier, item in self.answer_items.items():
            interim = identifier in identities
            if interim:
                self.interim_items.append(identities[identifier])
            self.final_text, self.fallback_text = select_final_text(
                item, self.final_text, self.fallback_text, interim=interim)
        return self.final_text if self.final_text is not None else self.fallback_text

    def finalization_diagnostics(self):
        if not self.interim_items:
            return None
        last = self.interim_items[-1]
        return {'code': 'interim_only', 'thread_id': self.thread_id, 'turn_id': self.turn_id,
                'terminal_item_id': last['item_id'], 'interim_items': self.interim_items,
                'acknowledged': bool(last['report_id']) and last['delivery_status'] == 'acknowledged'}

    def observe_child_usage(self, event):
        if (self.turn_id is None or event.thread_id != self.thread_id or event.turn_id != self.turn_id
                or event.method not in ('item/started', 'item/completed', 'turn/started', 'turn/completed')):
            return
        if any(_child_activity(item, self.thread_id) for item in event.items):
            # Parent totals do not prove coverage of a child's fork baseline or later turns.
            # Keep this fact separate from the parent baseline's independently restored certainty.
            self.child_usage_incomplete = True

    def replay_pending(self):
        # turn/start's reply owns the identity. The server may emit events before that
        # reply, including the preceding turn's resume usage, so keep wire order here.
        pending, self.pending = self.pending, []
        for message in pending:
            self.notification(message)

    def _usage(self, event, *, restored=False):
        turn_id = event.usage_turn_id
        if not turn_id:
            return
        usage = event.params['tokenUsage']
        total = token_counts(usage.get('total'))
        if total is None:
            return
        if restored or not self.starting:
            # Cold resume sends its previous total after the RPC reply. It is a usable
            # baseline only before the first event attributable to this attempt.
            if self.resumed_thread:
                self.baseline, self.usage_complete = total, True
                self.baseline_source = 'restored_thread_total'
            return
        # Resume may queue an old usage notification just before turn/start. Until this
        # turn has an identity it cannot establish current-attempt usage.
        if self.turn_id is None or turn_id != self.turn_id:
            return
        self.total = total
        if self.baseline is None:
            last = token_counts(usage.get('last'))
            if last is not None:
                # Resume can omit its initial total. This observes a lower bound without
                # charging previous turns again; it cannot prove a complete turn count.
                self.baseline = {key: total[key] - last[key] for key in TOKEN_FIELDS}
                self.baseline_source = 'last_usage_derived'

    def usage(self, stopped=False):
        if self.total is None or self.baseline is None:
            return UsageRecord()
        counts = {key: self.total[key] - self.baseline[key] for key in TOKEN_FIELDS}
        if any(value < 0 for value in counts.values()):
            return UsageRecord()  # A reset/compaction counter is not a negative billing credit.
        return UsageRecord(input_tokens=counts['inputTokens'],
                           cached_input_tokens=counts['cachedInputTokens'],
                           output_tokens=counts['outputTokens'],
                           complete=self.usage_complete and not self.child_usage_incomplete and not stopped)

    def result(self, raw, stopped=None):
        output, output_error = None, None
        text = self.select_answer()
        finalization = None
        if stopped is None:
            if self.completed is None:
                raise CodexError('Codex app-server did not confirm turn completion')
            status = self.completed['status']
            if status != 'completed':
                error = self.completed.get('error')
                inc_details = (
                    self.completed.get('incompleteDetails')
                    or self.completed.get('incomplete_details')
                )
                inc_reason = (
                    (inc_details.get('reason') if isinstance(inc_details, dict) else None)
                    or self.completed.get('incompleteReason')
                    or self.completed.get('incomplete_reason')
                )
                detail_display = error if error is not None else (inc_reason if inc_reason else error)
                msg = f'Codex app-server turn {status}: {detail_display}'
                ctx_probe = {
                    'provider_error': error,
                    'turn': self.completed,
                    **({'incomplete_reason': inc_reason} if inc_reason else {}),
                }
                err_kind = (
                    ERROR_KIND_QUOTA_EXHAUSTED if is_quota_exhausted('', error)
                    else 'provider_rate_limit' if rate_limit_error(error)
                    else ERROR_KIND_CONTEXT_WINDOW_EXCEEDED if is_context_window_exceeded(msg, ctx_probe)
                    else 'executor_error'
                )
                raise CodexError(msg, diagnostics={
                    'provider_error': error,
                    'error_kind': err_kind,
                    **({'incomplete_reason': inc_reason} if inc_reason else {}),
                })
            if text is None:
                finalization = self.finalization_diagnostics()
                if finalization is not None:
                    output_error = 'Completed with a correlated interim report but no substantive final response.'
            if text is not None or self.request.output_format == 'text':
                try:
                    output = _parse_output_text(text, output_format=self.request.output_format)
                except CodexOutputError as error:
                    output_error = str(error)
        usage = self.usage(bool(stopped))
        return SessionResult(self.request.task_id, output, usage,
                             raw_events=_event_lines(raw), stop_reason=stopped,
                             output_error=output_error, thread_id=self.thread_id, turn_id=self.turn_id,
                             final_text=text, usage_diagnostics=usage_diagnostics(self, usage, stopped),
                             finalization_diagnostics=finalization)


def _child_activity(item, parent_thread):
    if item.get('type') == 'subAgentActivity':
        return (item.get('kind') in ('started', 'interacted', 'completed', 'interrupted')
                and _child_thread(item.get('agentThreadId'), parent_thread))
    if item.get('type') != 'collabAgentToolCall':
        return False
    return (item.get('senderThreadId') == parent_thread
            and item.get('tool') in ('spawnAgent', 'sendInput', 'resumeAgent', 'followupTask')
            and item.get('status') in ('inProgress', 'completed', 'failed', 'interrupted')
            and any(_child_thread(identifier, parent_thread) for identifier in item.get('receiverThreadIds', ())))


def _child_thread(identifier, parent_thread):
    return isinstance(identifier, str) and bool(identifier) and identifier != parent_thread
