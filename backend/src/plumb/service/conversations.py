"""A conversation survives terminal restarts; opening it never starts research."""

from plumb.kernel.records import Task
from plumb.persistence.provider_cooldown import clear_quota_circuit
from plumb.service.conversation_messages import append_message, bind_messages, messages_for_conversation
from plumb.persistence.dialogue_state import active_turn, applying_action, response_state
from plumb.persistence.message_submissions import record_submission, submitted_message, validate_submission_id

CONVERSATIONS = 'conversations'


class ConversationOperations:
    def new_conversation(self, title=''):
        if not isinstance(title, str):
            raise ValueError('Conversation title must be text.')
        identifier = self._ids.mint('conv')
        now = self._kernel._clock.now()
        body = {'conversation_id': identifier, 'product_id': self._kernel._product_id,
                'title': title.strip(), 'task_id': None, 'created_at': now, 'updated_at': now,
                'legacy': False, 'current_task_id': None, 'linked_tasks': []}
        self._store._repo.save(CONVERSATIONS, identifier, body, 0)
        return self.open_conversation(identifier)

    def list_conversations(self):
        rows = [body for _identifier, body, _revision in self._store._repo.list_collection(CONVERSATIONS)
                if body['product_id'] == self._kernel._product_id]
        bound = {task_id for body in rows for task_id in _task_ids(body)}
        tasks = [Task.from_dict(body) for _id, body, _revision in self._store._repo.list_collection('tasks')]
        tasks_by_id = {task.task_id: task for task in tasks}
        rows.extend(self._legacy_conversation(task) for task in tasks
                    if task.product_id == self._kernel._product_id and task.task_id not in bound)
        rows.sort(key=lambda row: (row['updated_at'], row['conversation_id']), reverse=True)
        return [self._conversation_summary(row, tasks_by_id=tasks_by_id) for row in rows]

    def open_conversation(self, identifier):
        body, _revision = self._conversation(identifier)
        messages = messages_for_conversation(self._store, body['conversation_id'])
        for task_id in _legacy_tasks(body):
            task = self._require_task(task_id).record
            initial = {'message_id': f'initial-{task.task_id}', 'conversation_id': body['conversation_id'],
                       'task_id': task.task_id, 'agent_id': None, 'role': 'user', 'kind': 'goal',
                       'text': task.goal, 'status': 'recorded', 'created_at': body['created_at']}
            messages.insert(0, initial)
        return {**self._conversation_summary(body), 'messages': messages}

    def conversation_usage(self, identifier):
        from plumb.service.dialogue_usage import dialogue_usage

        body, _revision = self._conversation(identifier)
        return {'conversation_id': body['conversation_id'], 'current_task_id': body['task_id'],
                'usage': dialogue_usage(self._store, self._evidence, body['conversation_id'])}

    def bind_conversation(self, conversation_id, task_id, *, replace_current=False,
                          source_message_id=None, action_id=None):
        task = self._require_task(task_id).record
        if task.product_id != self._kernel._product_id:
            raise ValueError('Task does not belong to this conversation product.')
        with self._store.transaction() as store:
            body, revision = self._conversation(conversation_id, store=store)
            if body['task_id'] not in (None, task_id) and not replace_current:
                raise ValueError('This conversation already belongs to another task; use /new.')
            if body['task_id'] != task_id:
                _require_binding_idle(store, body, action_id=action_id)
            owners = store._repo.list_collection(CONVERSATIONS)
            if any(task_id in _task_ids(row) and identifier != body['conversation_id']
                   for identifier, row, _revision in owners):
                raise ValueError('Task already belongs to another conversation.')
            now = self._kernel._clock.now()
            links = _links(body)
            if task_id not in _task_ids(body):
                links.append({'task_id': task_id, 'linked_at': now, 'source_message_id': source_message_id})
            bound = {**body, 'task_id': task_id, 'current_task_id': task_id, 'linked_tasks': links,
                     'legacy_task_ids': _legacy_tasks(body), 'updated_at': now}
            store._repo.save(CONVERSATIONS, body['conversation_id'], bound, revision)
            bind_messages(self, store, body['conversation_id'], task_id)
        return self.open_conversation(body['conversation_id'])

    def post_message(self, conversation_id, text, *, agent_id=None, action_context=None, submission_id=None):
        # Execution settings belong to the later action request, never model history.
        validate_submission_id(submission_id)
        return self._write_message(conversation_id, text, 'user', 'message', agent_id,
                                   submission_id=submission_id)

    def record_reply(self, conversation_id, text, *, kind='message', agent_id=None, task_id=None):
        return self._write_message(conversation_id, text, 'assistant', kind, agent_id, task_id=task_id)

    def edit_queued_message(self, conversation_id, message_id, text, *, submission_id=None):
        from plumb.service.queued_messages import edit_message

        return edit_message(self, conversation_id, message_id, text, submission_id=submission_id)

    def withdraw_queued_message(self, conversation_id, message_id):
        from plumb.service.queued_messages import withdraw_message

        return withdraw_message(self, conversation_id, message_id)

    def continue_conversation(self, conversation_id):
        body, _revision = self._conversation(conversation_id)
        if body['task_id'] is None:
            raise ValueError('Conversation has no authorized task yet.')
        return self.continue_task(body['task_id'])

    def _write_message(self, conversation_id, text, role, kind, agent_id, *, task_id=None, submission_id=None):
        if not isinstance(text, str) or not text.strip():
            raise ValueError('Message must contain text.')
        if agent_id is not None and not isinstance(agent_id, str):
            raise ValueError('Agent id must be text.')
        if isinstance(agent_id, str):
            agent_id = agent_id.strip() or None
        with self._store.transaction() as store:
            body, revision = self._conversation(conversation_id, store=store)
            existing = submitted_message(store, body['conversation_id'], submission_id, text, agent_id)
            if existing is not None:
                return existing
            if task_id is not None and task_id not in _task_ids(body):
                raise ValueError('Reply task must belong to this conversation history.')
            # A finishing worker can report after the conversation has moved to another task.
            target = {**body, 'task_id': task_id if task_id is not None else body['task_id']}
            leader_recipient = False
            if agent_id is not None:
                if target['task_id'] is None:
                    raise ValueError('A message needs an authorized task before addressing an agent.')
                agent = self._require_agent(target['task_id'], agent_id)
                leader_recipient = agent['role'] == 'lead'
            updated = {**body, 'updated_at': self._kernel._clock.now()}
            if not updated['title'] and role == 'user':
                updated['title'] = text.strip()[:80]
            store._repo.save(CONVERSATIONS, body['conversation_id'], updated, revision)
            message = append_message(self, store, target, text, role, kind, agent_id,
                                     leader_recipient=leader_recipient, submission_id=submission_id)
            record_submission(store, message, submission_id)
            if role == 'user':
                provider_id = getattr(getattr(self._kernel, 'scheduling', None), 'provider_id', None) or 'default'
                clear_quota_circuit(store, provider_id)
            return message

    def _conversation(self, identifier, *, store=None):
        store = store or self._store
        row = store._repo.load(CONVERSATIONS, identifier)
        if row is not None:
            if row[0]['product_id'] != self._kernel._product_id:
                raise ValueError('Conversation does not belong to this product.')
            return row
        # An old task is a read-only virtual history until the user actually adds a message.
        task = self._require_task(identifier).record
        bound = next(((body, revision) for _id, body, revision in store._repo.list_collection(CONVERSATIONS)
                      if task.task_id in _task_ids(body)), None)
        return bound or (self._legacy_conversation(task), 0)

    def _legacy_conversation(self, task):
        return {'conversation_id': task.task_id, 'product_id': task.product_id,
                'title': task.goal[:80], 'task_id': task.task_id, 'created_at': 0,
                'updated_at': 0, 'legacy': True}

    def _conversation_summary(self, body, *, tasks_by_id=None):
        tid = body['task_id']
        if not tid:
            status = 'idle'
        elif tasks_by_id is not None and tid in tasks_by_id:
            status = tasks_by_id[tid].status
        else:
            status = self._require_task(tid).record.status
        return {**body, 'status': status, 'current_task_id': tid,
                'linked_tasks': _links(body), 'task_ids': _task_ids(body),
                **response_state(self._store, body['conversation_id'])}


def _links(body):
    return list(body.get('linked_tasks', [{'task_id': body['task_id'], 'linked_at': body['created_at']}]
                         if body['task_id'] else []))


def _task_ids(body):
    return [row['task_id'] for row in _links(body)]


def _legacy_tasks(body):
    return list(body.get('legacy_task_ids', [body['task_id']] if body.get('legacy') else []))


def _require_binding_idle(store, body, *, action_id=None):
    if applying_action(store, body['conversation_id'], except_action=action_id):
        raise ValueError('A research action is changing this conversation binding.')
    if active_turn(store, body['conversation_id']):
        raise ValueError('The conversation Lead still owns an active or unclean dialogue turn.')
    tasks = set(_task_ids(body))
    agents = store._repo.list_collection('agents')
    if any(row.get('task_id') in tasks and row.get('expert_id') == 'conductor'
           and (row.get('active_session_id') or row.get('active_dialogue_turn_id')) for _, row, _ in agents):
        raise ValueError('The conversation Lead still owns an active or unclean research turn.')
