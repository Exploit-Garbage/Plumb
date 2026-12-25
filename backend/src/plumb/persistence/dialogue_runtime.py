"""Conversation execution ownership, independent of research state and retry ledgers."""

import json
import os
import threading
from pathlib import Path

from plumb.contracts.json_preview import string_prefixes
from plumb.contracts.ui_stream import (
    NATIVE_TEXT_FORMATS,
    RESPONSE_FORMAT_NATIVE_V3,
    STREAM_CHANNEL_FINAL,
    STREAM_CHANNEL_THINKING,
    VALID_RESPONSE_FORMATS,
)
from plumb.persistence import provider_cooldown
from plumb.persistence.session_runtime import (
    _SAFE_ID, append_jsonl_frame, execution_lock, legacy_stream_blobs,
    peek_jsonl_eof_seq, read_jsonl_frames,
)

RUNTIMES = 'dialogue_runtimes'
ACTIVE = frozenset({'running', 'cleanup_pending'})


def active_runtimes(store):
    return [body for _, body, _ in store._repo.list_collection(RUNTIMES)
            if body['status'] in ACTIVE]


def claim_runtime(service, turn):
    with service._store.transaction() as store:
        previous = store._repo.load(RUNTIMES, turn['turn_id'])
        if previous:
            body = previous[0]
            return None, body.get('result') or waiting('This dialogue turn already owns execution.')
        if cancelled(store, turn['turn_id']):
            return None, failed('Dialogue response was cancelled.', cleanup=True)
        current = store._repo.load('conversation_turns', turn['turn_id'])[0]
        if current['status'] not in ('claimed', 'waiting', 'running'):
            return None, failed('Dialogue response already ended.', cleanup=True)
        if reason := admission_reason(store, turn, service._kernel.scheduling, service._kernel._clock.now()):
            return None, waiting(reason)
        agent, collection, revision = _agent(service, store, turn)
        if agent.get('active_session_id') or agent.get('active_dialogue_turn_id'):
            return None, waiting('Waiting for the Lead\'s current turn and confirmed cleanup.')
        store._repo.save(collection, agent['agent_id'],
                         {**agent, 'active_dialogue_turn_id': turn['turn_id']}, revision)
        runtime = {key: turn[key] for key in ('turn_id', 'conversation_id', 'task_id', 'product_id',
                                             'reply_id', 'message_ids')}
        runtime.update(agent_id=agent['agent_id'], agent_collection=collection,
            provider_id=service._kernel.scheduling.provider_id, status='running',
            created_at=service._kernel._clock.now(), cleanup_confirmed=False,
            thread_id=agent.get('thread_id'), agent_dir=agent['agent_dir'])
        store._repo.save(RUNTIMES, turn['turn_id'], runtime, 0)
        provider_cooldown.record_admission(store, runtime['provider_id'], runtime['created_at'],
            capacity=min(service._kernel.scheduling.max_inflight,
                         service._kernel.scheduling.provider_max_inflight
                         or service._kernel.scheduling.max_inflight))
    return {**runtime, 'agent': agent}, None


def admission_reason(store, turn, policy, now):
    if reason := provider_cooldown.admission_reason(store, policy.provider_id, now):
        return reason
    active = active_runtimes(store)
    if any(row['conversation_id'] == turn['conversation_id'] for row in active):
        return 'Waiting for this conversation\'s Lead turn or cleanup.'
    conversation = store._repo.load('conversations', turn['conversation_id'])[0]
    linked = {row['task_id'] for row in conversation.get('linked_tasks', ())}
    linked.update((conversation.get('task_id'), turn['task_id']))
    sessions = [row.record for row in store.list_inflight_sessions()]
    if any(row.role == 'lead' and row.task_id in linked for row in sessions):
        return 'Waiting for the conversation\'s active research Lead.'
    linked_task_ids = [tid for tid in linked if tid]
    agents = [
        body
        for tid in linked_task_ids
        for _, body, _ in store._repo.list_collection('agents', task_id=tid)
    ]
    if any(row['task_id'] in linked and row['lane'] == 'conductor'
           and (row.get('active_session_id') or row.get('active_dialogue_turn_id')) for row in agents):
        return 'Waiting for a linked task Lead and confirmed cleanup.'
    if len(sessions) + len(active) >= policy.max_inflight:
        return 'Waiting for global model capacity.'
    owned = sum(row.task_id == turn['task_id'] for row in sessions) if turn['task_id'] else 0
    owned += sum(row['task_id'] == turn['task_id'] for row in active) if turn['task_id'] else 0
    if owned >= policy.max_inflight_per_task:
        return 'Waiting for task model capacity; existing research continues.'
    provider = sum(row.provider_id in (policy.provider_id, 'default', 'unknown') for row in sessions)
    provider += sum(row['provider_id'] in (policy.provider_id, 'default', 'unknown') for row in active)
    if provider >= provider_cooldown.capacity_limit(store, policy):
        return 'Waiting for provider model capacity.'
    return None


def _agent(service, store, turn):
    task_id = turn['task_id']
    collection = 'agents' if task_id else 'conversation_agents'
    if task_id:
        raw = store._repo.list_collection('agents', task_id=task_id)
        candidates = [(body, revision) for _, body, revision in raw
                      if body.get('task_id') == task_id and body.get('lane') == 'conductor']
    else:
        try:
            raw = store._repo.list_collection('conversation_agents', conversation_id=turn['conversation_id'])
        except TypeError:
            raw = store._repo.list_collection('conversation_agents')
        candidates = [(body, revision) for _, body, revision in raw
                      if body['conversation_id'] == turn['conversation_id']]
    if candidates:
        return candidates[0][0], collection, candidates[0][1]
    identifier = service._ids.mint('agent')
    owner = task_id or turn['conversation_id']
    directory = store.sessions_root.with_suffix('.agents') / turn['product_id'] / owner / identifier
    body = {'agent_id': identifier, 'expert_id': 'conductor', 'role': 'lead', 'lane': 'conductor',
            'agent_dir': str(directory.resolve()), 'thread_id': None, 'status': 'idle',
            'active_session_id': None}
    body.update({'task_id': task_id} if task_id else {'conversation_id': turn['conversation_id']})
    return body, collection, 0


def cancelled(store, turn_id):
    row = store._repo.load('conversation_turns', turn_id)
    return bool(row and row[0].get('cancel_requested'))


def bind_thread(store, runtime, event):
    if not event.get('thread_id'):
        return
    with store.transaction() as transaction:
        agent, revision = transaction._repo.load(runtime['agent_collection'], runtime['agent_id'])
        if agent.get('active_dialogue_turn_id') != runtime['turn_id']:
            return
        history = list(agent.get('prior_threads', ()))
        if agent.get('thread_id') and agent['thread_id'] != event['thread_id']:
            history.append({'thread_id': agent['thread_id'], 'before_dialogue_turn_id': runtime['turn_id']})
        fields = {'thread_id': event['thread_id'], 'prior_threads': history}
        if 'tool_contract' in event:
            fields['tool_contract'] = event['tool_contract']
        transaction._repo.save(runtime['agent_collection'], runtime['agent_id'], {**agent, **fields}, revision)


def retire_thread(store, runtime, *, reason: str, retired_thread_id: str | None = None):
    """Archive an overflowed dialogue ``thread_id`` into ``prior_threads`` so retry opens a clean thread."""
    with store.transaction() as transaction:
        loaded = transaction._repo.load(runtime['agent_collection'], runtime['agent_id'])
        if not loaded:
            return
        agent, revision = loaded
        if agent.get('active_dialogue_turn_id') != runtime['turn_id']:
            return
        cur_tid = agent.get('thread_id') or retired_thread_id
        if not cur_tid:
            return
        history = list(agent.get('prior_threads', ()))
        history.append({
            'thread_id': cur_tid,
            'retired_by_turn_id': runtime['turn_id'],
            'reason': reason,
        })
        transaction._repo.save(
            runtime['agent_collection'],
            runtime['agent_id'],
            {**agent, 'thread_id': None, 'prior_threads': history},
            revision,
        )


def settle_runtime(service, runtime, result):
    with service._store.transaction() as store:
        body, revision = store._repo.load(RUNTIMES, runtime['turn_id'])
        if 'result' in body:
            return body['result']
        state = result['status'] if result['cleanup_confirmed'] else 'cleanup_pending'
        updated = {**body, 'status': state, 'result': result, 'usage': result['usage'],
                   'cleanup_confirmed': result['cleanup_confirmed'],
                   'finished_at': service._kernel._clock.now(), 'thread_id': result.get('thread_id')}
        store._repo.save(RUNTIMES, runtime['turn_id'], updated, revision)
        store._repo.save('dialogue_accounting', runtime['turn_id'], {
            'conversation_id': runtime['conversation_id'], 'task_id': runtime['task_id'],
            'turn_id': runtime['turn_id'], 'usage': result['usage'], 'elapsed_s': result['elapsed_s']}, 0)
        if result.get('status') == 'completed' and result.get('cleanup_confirmed') is True:
            provider_cooldown.clear_quota_circuit(store, runtime.get('provider_id') or 'default')
        if result['cleanup_confirmed']:
            agent, agent_revision = store._repo.load(runtime['agent_collection'], runtime['agent_id'])
            if agent.get('active_dialogue_turn_id') == runtime['turn_id']:
                store._repo.save(runtime['agent_collection'], runtime['agent_id'],
                                 {**agent, 'active_dialogue_turn_id': None}, agent_revision)
    return result


def waiting(reason):
    return {'status': 'waiting', 'reason': reason, 'cleanup_confirmed': True}


def failed(reason, *, cleanup):
    return {'status': 'failed', 'reason': reason, 'cleanup_confirmed': cleanup}


class DialogueRuntime:
    def __init__(self, evidence, runtime, store):
        self.evidence, self.runtime, self.store = evidence, runtime, store
        self.sequence, self.phases = 0, {}
        self.message_text = {}
        self.message_phases = {}
        self.message_channels = {}
        self.completed_messages = {}
        self._streams_dir_ready = False
        self._seq_lock = threading.Lock()

    def set_response_format(self, value):
        if value not in VALID_RESPONSE_FORMATS:
            raise ValueError('Unknown dialogue response format.')
        with self.store.transaction() as store:
            body, revision = store._repo.load(RUNTIMES, self.runtime['turn_id'])
            if body.get('response_format') not in (None, value):
                raise ValueError('A dialogue runtime cannot change its response format.')
            store._repo.save(RUNTIMES, self.runtime['turn_id'], {**body, 'response_format': value}, revision)
        self.runtime['response_format'] = value

    def lock(self):
        path = self.evidence.conversation_path(self.runtime['conversation_id'], self.runtime['turn_id'])
        return execution_lock(path.with_suffix('.lock'))

    def publish(self, event):
        raw_phase = event['phase']
        is_stream = raw_phase.startswith('stream-') or raw_phase == 'host-output'
        conversation_id = self.runtime['conversation_id']
        turn_id = self.runtime['turn_id']
        with self._seq_lock:
            seq = None
            if is_stream:
                self.sequence += 1
                seq = self.sequence
                phase = f'stream-{seq}'
            else:
                self.phases[raw_phase] = self.phases.get(raw_phase, 0) + 1
                phase = raw_phase if self.phases[raw_phase] == 1 else f'{raw_phase}-{self.phases[raw_phase]}'
            body = {**event, 'phase': phase, 'conversation_id': conversation_id,
                    'task_id': self.runtime['task_id'], 'session_id': turn_id,
                    'dialogue_turn_id': turn_id, 'simulation': True,
                    'reply_to': self.runtime['message_ids'],
                    'response_format': self.runtime.get('response_format', 'legacy_json_v1')}
            if is_stream:
                body['seq'] = seq
            if event.get('kind') == 'message':
                body.update(self._message(event))
            if is_stream and hasattr(self.evidence, 'root'):
                if not _SAFE_ID.fullmatch(conversation_id) or not _SAFE_ID.fullmatch(turn_id):
                    raise ValueError('Invalid conversation stream identifier')
                stream_path = self.evidence.root / 'conversations' / conversation_id / 'streams' / f'{turn_id}.jsonl'
                append_jsonl_frame(self.evidence.root, stream_path, body, dir_ready=self._streams_dir_ready)
                self._streams_dir_ready = True
                reference = {'id': f'{turn_id}-process-{phase}', 'conversation_id': conversation_id,
                             'kind': 'dialogue_runtime',
                             'uri_or_blob_ref': f'conversations/{conversation_id}/streams/{turn_id}.jsonl#{seq}',
                             'simulation': True}
            else:
                reference = self.evidence.put_conversation(conversation_id,
                    f'{turn_id}-process-{phase}', json.dumps(body, ensure_ascii=False).encode(),
                    kind='dialogue_runtime')
        if raw_phase in ('thread', 'turn'):
            bind_thread(self.store, self.runtime, event)
        return reference

    def _message(self, event):
        key = (event.get('thread_id'), event.get('turn_id'), event.get('item_id'))
        text = event.get('text', '')
        self.message_text[key] = self.message_text.get(key, '') + text if event.get('event') == 'delta' else text
        fmt = self.runtime.get('response_format')
        if fmt in NATIVE_TEXT_FORMATS:
            if event.get('message_phase') is not None:
                self.message_phases[key] = event['message_phase']
            phase = self.message_phases.get(key)
            channel = (
                STREAM_CHANNEL_THINKING
                if phase in ('commentary', 'partial_answer')
                else STREAM_CHANNEL_FINAL
            )
            self.message_channels[key] = channel
            if event.get('event') == 'completed':
                self.completed_messages[key] = {'text': text, 'phase': phase, 'channel': channel}
            identity = json.dumps(key, ensure_ascii=False, separators=(',', ':'))
            payload = {
                'message_id': self.runtime['reply_id'] + ':native:' + identity,
                'reply_id': self.runtime['reply_id'],
                'content_format': 'plain_text',
                'message_phase': phase,
                'public_text': self.message_text[key],
            }
            if fmt == RESPONSE_FORMAT_NATIVE_V3:
                payload['stream_channel'] = channel
            return payload
        # A preview is not a delivery parser: only host validation can accept the final object.
        text = next((value for path, value in string_prefixes(self.message_text[key])
                     if path == ('reply',)), None)
        return {'message_id': self.runtime['reply_id'], 'public_text': text}

    def reply_text(self):
        fmt = self.runtime.get('response_format')
        if fmt not in NATIVE_TEXT_FORMATS:
            return ''
        with self._seq_lock:
            if fmt == RESPONSE_FORMAT_NATIVE_V3:
                finals = [
                    text for key, text in self.message_text.items()
                    if text and self.message_channels.get(key) == STREAM_CHANNEL_FINAL
                ]
                if finals:
                    return '\n\n'.join(finals)
            return '\n\n'.join(text for text in self.message_text.values() if text)

    def answer_text(self, final_text=''):
        fmt = self.runtime.get('response_format')
        if fmt not in NATIVE_TEXT_FORMATS:
            return ''
        with self._seq_lock:
            if not self.message_text:
                # Executor-only replies remain compatible; observed item phases cannot be bypassed.
                return final_text
            completed = list(self.completed_messages.values())
        if fmt == RESPONSE_FORMAT_NATIVE_V3:
            v3_finals = [
                row['text'] for row in completed
                if row.get('channel') == STREAM_CHANNEL_FINAL and row.get('text')
            ]
            if v3_finals:
                return '\n\n'.join(v3_finals)
        finals = [row['text'] for row in completed if row['phase'] in ('final_answer', 'final')]
        if finals:
            if fmt == RESPONSE_FORMAT_NATIVE_V3:
                return '\n\n'.join(part for part in finals if part)
            return finals[-1]
        # A tool roundtrip can split an unphased answer into several completed items.
        # Completion snapshots exclude later unfinished deltas; item identity absorbs replay.
        return '\n\n'.join(row['text'] for row in completed
                           if row['phase'] is None and row['text'])


def _project_dialogue_frame(body, sequence):
    if body.get('kind') == 'message':
        if body.get('public_text') is None:
            return None
        body = {**body, 'text': body['public_text'],
                'event': 'completed' if body.get('event') == 'completed' else 'updated'}
    return {**body, 'seq': sequence}


def fast_forward_dialogue_cursors(evidence, conversation_id: str, *, exclude_turn_ids=()) -> dict[str, int]:
    """Build EOF dialogue stream cursors without replaying settled turn deltas."""
    if evidence is None:
        return {}
    directory = evidence.conversation_path(conversation_id, 'index').parent
    if not directory.is_dir():
        return {}
    excluded = set(exclude_turn_ids or ())
    cursors: dict[str, int] = {}
    jsonl_turns: set[str] = set()
    streams_dir = directory / 'streams'
    has_streams_dir = streams_dir.is_dir() and not streams_dir.is_symlink()
    if has_streams_dir:
        try:
            with os.scandir(streams_dir) as it:
                for entry in it:
                    name = entry.name
                    if not name.endswith('.jsonl') or entry.is_symlink():
                        continue
                    turn_id = name[:-len('.jsonl')]
                    jsonl_turns.add(turn_id)
                    if turn_id in excluded:
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    eof_seq = peek_jsonl_eof_seq(Path(entry.path), st=st)
                    if eof_seq > 0:
                        cursors[turn_id] = eof_seq
        except OSError:
            pass
    legacy = legacy_stream_blobs(directory, has_streams_dir=has_streams_dir)
    for turn_id, rows in legacy.items():
        if turn_id in jsonl_turns or turn_id in excluded:
            continue
        max_seq = max((seq for seq, _ in rows), default=0)
        if max_seq > 0:
            cursors[turn_id] = max_seq
    return cursors


def stream_frames(evidence, conversation_id, cursors=None):
    cursors = dict(cursors or {})
    initial_cursors = dict(cursors)
    if evidence is None:
        return {'events': [], 'cursors': cursors}
    directory = evidence.conversation_path(conversation_id, 'index').parent
    if not directory.is_dir():
        return {'events': [], 'cursors': cursors}
    frames = []
    jsonl_turns = set()
    streams_dir = directory / 'streams'
    has_streams_dir = streams_dir.is_dir() and not streams_dir.is_symlink()
    if has_streams_dir:
        try:
            with os.scandir(streams_dir) as it:
                for entry in it:
                    name = entry.name
                    if not name.endswith('.jsonl') or entry.is_symlink():
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    turn_id = name[:-len('.jsonl')]
                    jsonl_turns.add(turn_id)
                    initial_seq = initial_cursors.get(turn_id, 0)
                    records, max_seq = read_jsonl_frames(Path(entry.path), initial_seq, st=st)
                    if max_seq > cursors.get(turn_id, 0):
                        cursors[turn_id] = max_seq
                    for sequence, body in records:
                        projected = _project_dialogue_frame(body, sequence)
                        if projected is not None:
                            frames.append(projected)
        except OSError:
            pass
    legacy = legacy_stream_blobs(directory, has_streams_dir=has_streams_dir)
    for turn_id, rows in legacy.items():
        if turn_id in jsonl_turns:
            continue
        cutoff = initial_cursors.get(turn_id, 0)
        for sequence, identifier in rows:
            if sequence <= cutoff:
                continue
            body = json.loads(evidence.read_conversation(conversation_id, identifier))
            cursors[turn_id] = max(cursors.get(turn_id, 0), sequence)
            projected = _project_dialogue_frame(body, sequence)
            if projected is not None:
                frames.append(projected)
    frames.sort(key=lambda row: (row.get('wall') or 0, row['session_id'], row['seq']))
    for frame in frames:
        cursors[frame['session_id']] = max(cursors.get(frame['session_id'], 0), frame['seq'])
    return {'events': frames, 'cursors': cursors}
