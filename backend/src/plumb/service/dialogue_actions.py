"""Explicit conversation intent enters the existing authorized task controls once."""

from plumb.persistence.dialogue_state import active_turn, frozen_task, load_message
from plumb.persistence.conversation_messages import MESSAGES
from plumb.service.dialogue_action_start import start_from_conversation, action_settings
from plumb.service.conversation_messages import append_message
from plumb.service.dialogue_action_ownership import action_lock, reconcile_action_claims
from plumb.service.dialogue_action_fence import (
    fence_proposal, latest_action, proposal_source,
)

ACTIONS = 'conversation_actions'
KINDS = frozenset({'start', 'continue', 'pause', 'stop'})


class DialogueActions:
    def request_conversation_action(self, conversation_id, *, action, text='', settings=None,
                                    goal_criteria=(), goal_mode=False, message_id=None,
                                    proposal_turn_id=None):
        if action not in KINDS:
            raise ValueError('Conversation action must be start, continue, pause or stop.')
        if type(goal_mode) is not bool:
            raise ValueError('Goal mode flag must be a boolean.')
        if proposal_turn_id is not None and (not isinstance(proposal_turn_id, str) or not proposal_turn_id):
            raise ValueError('Proposal turn must be a non-empty dialogue turn ID.')
        if proposal_turn_id is not None and message_id is None:
            raise ValueError('A proposal turn requires its original message ID.')
        conversation_id = self._conversation(conversation_id)[0]['conversation_id']
        self._reconcile_dialogue_before_action(conversation_id, action=action)
        reconcile_action_claims(self, conversation_id)
        with action_lock(self, conversation_id):
            return self._apply_conversation_action(conversation_id, action, text, settings,
                                                   goal_criteria, goal_mode, message_id, proposal_turn_id)

    def _reconcile_dialogue_before_action(self, conversation_id: str, *, action: str) -> None:
        from plumb.persistence.source_runtime import RuntimeBusy
        from plumb.service.dialogue_recovery import reconcile_dialogue_runtime
        from plumb.service.dialogue_service import _cancel_waiting, _coordinator_lock

        try:
            with _coordinator_lock(self, conversation_id):
                reconcile_dialogue_runtime(self, conversation_id)
                if action in ('start', 'continue'):
                    with self._store.transaction() as store:
                        turn = active_turn(store, conversation_id)
                        if (
                            turn is not None
                            and turn.get('status') == 'waiting'
                            and store._repo.load('dialogue_runtimes', turn['turn_id']) is None
                        ):
                            _cancel_waiting(store, turn, self._kernel._clock.now())
        except RuntimeBusy:
            return

    def _apply_conversation_action(self, conversation_id, action, text, settings, goal_criteria,
                                   goal_mode, message_id, proposal_turn_id):
        claim, fresh = _claim(self, conversation_id, action, text, goal_criteria, goal_mode,
                              message_id, proposal_turn_id)
        if not fresh:
            return {**_response(self, claim), 'replayed': True}
        try:
            if action == 'start':
                grant = action_settings(self, settings)
                if not grant:
                    return _finish(self, claim, 'needs_authorization',
                                   reason='开始研究需要明确的范围和读取授权。')
                result = start_from_conversation(self, claim, grant)
            else:
                result = _control(self, claim)
        except (ValueError, OSError) as error:
            created = claim.get('created_task_id')
            actual = created if created and self._store.load_task(created) else claim['task_id']
            return _finish(self, claim, 'rejected', reason=str(error), task_id=actual)
        return _finish(self, claim, 'applied', task_id=result.get('task_id', claim['task_id']),
                       run_required=action in ('start', 'continue') and result['status'] == 'running')

    def enqueue_conversation_action(self, action_id):
        action, _ = self._store._repo.load(ACTIONS, action_id)
        self._conversation(action['conversation_id'])
        if action.get('dispatch_id'):
            return self._store._repo.load('dispatch_requests', action['dispatch_id'])[0]
        return self.enqueue(action['task_id'], action_id=action_id)

    def run_conversation_action(self, action_id):
        request = self.enqueue_conversation_action(action_id)
        return self._scheduler.run_invocation(request['invocation_id'])


def _claim(service, conversation_id, action, text, criteria, goal_mode, message_id, proposal_turn_id):
    with service._store.transaction() as store:
        conversation, _ = service._conversation(conversation_id, store=store)
        conversation_id = conversation['conversation_id']
        try:
            raw_prior = store._repo.list_collection(ACTIONS, conversation_id=conversation_id)
        except TypeError:
            raw_prior = store._repo.list_collection(ACTIONS)
        prior = [body for _, body, _ in raw_prior
                 if body['conversation_id'] == conversation_id]
        existing = latest_action(prior, message_id, proposal_turn_id)
        if existing and existing['action'] != action:
            raise ValueError('This message already belongs to a different action.')
        if existing and existing['status'] != 'needs_authorization':
            return existing, False
        if existing and load_message(store, conversation_id, message_id)[0].get('dialogue_turn_id') != proposal_turn_id:
            return existing, False  # An old authorization request may read its receipt, never a newer proposal.
        _require_new_generation_safe(prior, existing, message_id)
        if any(row['status'] == 'applying' for row in prior):
            raise ValueError('This conversation already has an action in progress; its result remains pending.')
        source = _source(service, store, conversation, action, text, criteria, goal_mode,
                         message_id, proposal_turn_id)
        if fenced := fence_proposal(service, store, conversation_id, source, prior):
            return fenced, False
        rejection = ''
        try:
            _validate_target(store, conversation, source, action)
        except ValueError as error:
            rejection = str(error)
        # A durable claim precedes any cleanup or execution. A crashed applying action is never replayed blindly.
        body = {**source, 'action_id': existing['action_id'] if existing else service._ids.mint('action'),
                'conversation_id': conversation_id, 'action': action,
                'status': 'rejected' if rejection else 'applying', 'reason': rejection,
                'created_at': service._kernel._clock.now(), 'run_required': False,
                'source_task_id': source['task_id']}
        if action == 'start':
            body['created_task_id'] = existing['created_task_id'] if existing else service._ids.mint('task')
        revision = store._repo.load(ACTIONS, body['action_id'])[1] if existing else 0
        store._repo.save(ACTIONS, body['action_id'], body, revision)
        _mark_message(store, source['message_id'], action_status=body['status'], action_reason=rejection)
        return body, not rejection


def _source(service, store, conversation, action, text, criteria, goal_mode, message_id, proposal_turn_id):
    if message_id:
        message, _ = load_message(store, conversation['conversation_id'], message_id)
        if message.get('dialogue_turn_id') != proposal_turn_id:
            raise ValueError('This proposal belongs to a different dialogue turn; refresh the original action request.')
        proposal = message.get('action_proposal')
        if (message.get('routing_state') != 'action_proposal' or not proposal
                or proposal['action'] != action):
            raise ValueError('This message has no matching explicit action proposal.')
        sourced = proposal_source(store, message)
        return {**sourced, 'goal_mode': bool(proposal.get('goal_mode', False))}
    if not isinstance(text, str) or action == 'start' and not text.strip():
        raise ValueError('A new research action requires the original user goal.')
    if not isinstance(criteria, (tuple, list)) or any(not isinstance(value, str) for value in criteria):
        raise ValueError('Goal acceptance must be an array of text criteria.')
    explicit_goal = bool(goal_mode or criteria)
    frozen = frozen_task(store, conversation['task_id'])
    message = _control_message(service, store, conversation, text or '/' + action)
    proposal = {'action': action, 'goal': text, 'goal_mode': explicit_goal,
                'acceptance': list(criteria), 'reason': 'Explicit operator control.'}
    _mark_message(store, message['message_id'], routing_state='action_proposal', reply_status='answered',
                  action_proposal=proposal, action_status='proposed')
    return {'message_id': message['message_id'], 'text': text,
            'goal_criteria': list(criteria) if explicit_goal else [],
            'goal_mode': explicit_goal,
            'task_id': frozen['frozen_task_id'], 'task_revision': frozen['frozen_task_revision'],
            'goal_epoch': frozen['frozen_goal_epoch'], 'proposal': proposal, 'proposal_turn_id': None,
            'proposal_input_frontier': None}


def _require_new_generation_safe(prior, existing, message_id):
    if existing or message_id is None:
        return
    if any(row['message_id'] == message_id and row['status'] in ('applied', 'applying', 'uncertain')
           for row in prior):
        raise ValueError('An executed or uncertain action cannot be issued again from the same message.')


def _control_message(service, store, conversation, text):
    identifier = conversation['conversation_id']
    row = store._repo.load('conversations', identifier)
    updated = {**conversation, 'updated_at': service._kernel._clock.now(),
               'title': conversation['title'] or text[:80]}
    store._repo.save('conversations', identifier, updated, row[1] if row else 0)
    return append_message(service, store, updated, text, 'user', 'control', None)


def _validate_target(store, conversation, source, action):
    if source['task_id'] != conversation['task_id']:
        raise ValueError('The action belongs to an earlier task; it cannot target the current task.')
    if action != 'start' and source['task_id'] is None:
        raise ValueError('This conversation has no research task to control.')
    frozen = frozen_task(store, source['task_id'])
    if source['goal_epoch'] != frozen['frozen_goal_epoch']:
        raise ValueError('The research goal epoch changed after this message; repeat the action against its current state.')
    if action != 'start':
        _validate_action_status(store, source['task_id'], action)
    if action in ('start', 'continue') and active_turn(store, conversation['conversation_id']):
        raise ValueError('The Lead still owns an active or unclean dialogue response.')


def _validate_action_status(store, task_id, action):
    from plumb.kernel import statuses
    from plumb.service.recovery import _operator_stopped

    task = store.load_task(task_id).record
    stopped = _operator_stopped(store, task_id)
    if action == 'continue':
        if stopped or task.status == statuses.CANCELLED:
            raise ValueError('An explicitly stopped or cancelled task cannot reuse its authorization; use /new.')
        if task.status in (statuses.COMPLETED, statuses.FAILED, statuses.BUDGET_EXHAUSTED):
            raise ValueError(f'Task is {task.status}; continuation is not available.')
    elif action == 'pause':
        if stopped or task.status in (statuses.CANCELLED, statuses.COMPLETED,
                                      statuses.FAILED, statuses.BUDGET_EXHAUSTED, statuses.BLOCKED):
            raise ValueError(f'Task is {task.status}; pause is not available.')
    elif action == 'stop':
        if task.status in (statuses.CANCELLED, statuses.COMPLETED):
            raise ValueError(f'Task is already {task.status}; stop is not available.')


def _control(service, claim):
    task_id = claim['task_id']
    if claim['action'] == 'continue':
        return service.continue_task(task_id)
    if claim['action'] == 'pause':
        return service.pause(task_id, source='conversation')
    return service.stop(task_id)


def _mark_message(store, message_id, **changes):
    body, revision = store._repo.load(MESSAGES, message_id)
    store._repo.save(MESSAGES, message_id, {**body, **changes}, revision)


def _finish(service, claim, status, **changes):
    with service._store.transaction() as store:
        body, revision = store._repo.load(ACTIONS, claim['action_id'])
        body = {**body, **changes, 'status': status, 'finished_at': service._kernel._clock.now()}
        store._repo.save(ACTIONS, claim['action_id'], body, revision)
        _mark_message(store, claim['message_id'], action_status=status,
                      action_id=claim['action_id'], action_reason=changes.get('reason'),
                      action_run_required=body.get('run_required', False))
    return _response(service, body)


def _response(service, body):
    request = service._store._repo.load('dispatch_requests', body['dispatch_id']) if body.get('dispatch_id') else None
    return {**body, 'conversation': service.open_conversation(body['conversation_id']),
            'resume_dispatch': bool(request and request[0]['status'] == 'queued'),
            'scheduling': request[0] if request else None}
