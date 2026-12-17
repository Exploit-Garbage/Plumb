"""Commit one observed host result without repeating its external action."""

import copy
import hashlib
import json
import time

from plumb.executor.base import ExecutorError
from plumb.persistence.environment_state import invalidate

_RAW_BLOB_INLINE_LIMIT = 1024
_COMPACT_BLOB_KEYS = frozenset({'stdout', 'stderr', 'content', 'text', 'entries', 'members'})
_COMPACT_NESTED_KEYS = frozenset({'document', 'material', 'inspection'})


def _raw_result_sha256(raw_result) -> str:
    canonical = json.dumps(raw_result, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def _serialized_byte_len(value) -> int:
    if isinstance(value, str):
        return len(value.encode('utf-8'))
    try:
        return len(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
    except (TypeError, ValueError):
        return 0


def _compact_nested_dict(raw_dict: dict, result_dict: dict) -> dict:
    compacted = {}
    for key, value in raw_dict.items():
        if key in _COMPACT_BLOB_KEYS and key in result_dict and value == result_dict[key]:
            size = _serialized_byte_len(value)
            if size > _RAW_BLOB_INLINE_LIMIT:
                compacted[key] = {'_omitted_identical_to_result': True, 'bytes': size}
                continue
        elif isinstance(value, dict) and isinstance(result_dict.get(key), dict) and value == result_dict[key]:
            if _serialized_byte_len(value) > _RAW_BLOB_INLINE_LIMIT:
                compacted[key] = _compact_nested_dict(value, result_dict[key])
                continue
        compacted[key] = value
    return compacted


def _compact_raw_result(raw_result, result):
    """Preserve control metadata while avoiding multi-MB blob duplication against ``result``."""
    if not isinstance(raw_result, dict):
        return raw_result
    result_map = result if isinstance(result, dict) else {}
    compact = {}
    for key, value in raw_result.items():
        if key in _COMPACT_BLOB_KEYS and key in result_map and value == result_map[key]:
            size = _serialized_byte_len(value)
            if size > _RAW_BLOB_INLINE_LIMIT:
                compact[key] = {'_omitted_identical_to_result': True, 'bytes': size}
                continue
        elif (key in _COMPACT_NESTED_KEYS and isinstance(value, dict)
              and isinstance(result_map.get(key), dict) and value == result_map[key]):
            if _serialized_byte_len(value) > _RAW_BLOB_INLINE_LIMIT:
                compact[key] = _compact_nested_dict(value, result_map[key])
                continue
        compact[key] = value
    return compact


def assert_call_intent(row, *, owner, name, args, call_id, effect, operation, execution_id=None):
    expected = {**owner, 'call_id': call_id, 'name': name, 'arguments': args,
                'operation_effect': effect.as_dict()}
    if row.get('execution_id') is not None and execution_id is None:
        raise ExecutorError(
            'Finalize requires the stored host tool execution token.', cleanup_confirmed=True,
            diagnostics={'error_kind': 'call_execution_id_missing',
                         'stored_execution_id': row['execution_id']})
    if execution_id is not None:
        expected['execution_id'] = execution_id
    conflicts = {key: {'stored': row.get(key), 'requested': value}
                 for key, value in expected.items() if row.get(key) != value}
    if conflicts:
        raise ExecutorError(
            f'{operation} rejected a conflicting host tool call identity.', cleanup_confirmed=True,
            diagnostics={'error_kind': 'call_identity_conflict', 'conflicts': conflicts})


def finish_call(host, request, name, args, call_id, key, generation, result, invoked, effect,
                execution_id=None, *, observed_at=None):
    result = {**result}
    if not name.startswith('plumb_lab_'):
        result.setdefault('external_cost_usd', None)
        result.setdefault('billing_status', 'unknown')
    raw_result = copy.deepcopy(result)
    raw_sha256 = _raw_result_sha256(raw_result)
    owner = host._owner(request).ownership()
    prior, _revision = _require_intent(host.store, key, operation='Finish')
    assert_call_intent(prior, owner=owner, name=name, args=args, call_id=call_id,
                       effect=effect, operation='Finish', execution_id=execution_id)
    if prior['status'] == 'finished':
        _assert_committed_completion(prior, raw_result, execution_id, raw_result_sha256=raw_sha256)
        return host._replay(prior, name, args)
    _require_running(prior, call_id)
    # Evidence and event identities are frozen before repository retries. Retrying the
    # commit never repeats _invoke or produces another observation of the same result.
    observation_id, event_id = host.ids.mint('host-observation'), host.ids.mint('evt')
    timing = {'invoked_at': prior.get('invoked_at') if invoked else None,
              'observed_at': observed_at, 'recorded_at': time.time(), 'clock': 'host_wall'}
    evidence, observed, event = host._record(
        request.task_id, name, args, result, owner=owner, call_id=call_id,
        generation=generation, effect=effect, observation_id=observation_id, timing=timing)
    result = {**observed, 'evidence_ids': [*observed.get('evidence_ids', []), evidence]}
    compact_raw = _compact_raw_result(raw_result, result)
    row = {**owner, 'call_id': call_id, 'name': name, 'arguments': args,
           'status': 'finished', 'result': result, 'raw_result': compact_raw,
           'raw_result_sha256': raw_sha256,
           'operation_effect': effect.as_dict(), 'environment_generation': generation,
           'event_id': event_id, **timing,
           **({'execution_id': execution_id} if execution_id is not None else {})}
    settled = _persist_completion(host, request, key, row, event, invoked, effect, owner,
                                  raw_result=raw_result, raw_result_sha256=raw_sha256)
    if name.startswith('plumb_lab_'):
        host._complete_output(request, call_id, name.removeprefix('plumb_lab_'), settled)
    host._raise_node_dependency(settled)
    if settled.get('cleanup_confirmed') is False:
        raise ExecutorError(
            'Laboratory execution cleanup is unconfirmed; task remains blocked.',
            cleanup_confirmed=False,
            diagnostics={'error_kind': 'lab_cleanup_unconfirmed', 'tool': name, 'call_id': call_id},
        )
    return settled


def _persist_completion(host, request, key, row, event, invoked, effect, owner,
                        *, raw_result=None, raw_result_sha256=None):
    expected_raw = row['raw_result'] if raw_result is None else raw_result
    expected_sha = row.get('raw_result_sha256') if raw_result_sha256 is None else raw_result_sha256

    def settle(store):
        current, revision = _require_intent(store, key, operation='Settle')
        assert_call_intent(current, owner=owner, name=row['name'],
                           args=row['arguments'], call_id=row['call_id'], effect=effect,
                           operation='Settle', execution_id=row.get('execution_id'))
        if current['status'] == 'finished':
            _assert_committed_completion(current, expected_raw, row.get('execution_id'),
                                         raw_result_sha256=expected_sha)
            return current['result']
        _require_running(current, row['call_id'])
        _append_event_once(store, row['event_id'], event)
        store._repo.save('host_tool_calls', key, row, revision)
        from plumb.service.research_timing import record_tool_observation

        record_tool_observation(store, row)
        _observe_environment(host, request, store, row, invoked, effect)
        if row['result'].get('cleanup_confirmed') is True or row['result'].get('remote_call_started') is False:
            from plumb.service.environment_changes import release_completed_call_hold

            release_completed_call_hold(store, host.ids, request.task_id, row['call_id'])
        return row['result']

    return host._retry_persistence(settle, phase='host_tool_finalize',
                                   execution_started=invoked, completion_observed=True,
                                   completion_result=row['result'])


def _observe_environment(host, request, store, row, invoked, effect):
    name, result = row['name'], row['result']
    material_change = ((name == 'plumb_lab_prepare'
                        or (name == 'plumb_lab_upload' and effect.shared_or_unknown))
                       or name == 'plumb_lab_run' and effect.shared_or_unknown)
    if invoked and material_change:
        work = host._work(request)
        from plumb.contracts.environment import environment_for
        from plumb.kernel.effective_tags import ENVIRONMENT_CHANGING_EXPERTS

        state = environment_for(store, request.task_id)
        if not (state and state.get('status') == 'ready'
                and name != 'plumb_lab_prepare'
                and getattr(work, 'expert_id', '') not in ENVIRONMENT_CHANGING_EXPERTS):
            host.environment.observe_result(
                request.task_id, work, name, result, result['host_observation_id'],
                row['environment_generation'], store=store, arguments=row['arguments'])
    if result.get('cleanup_confirmed') is False:
        invalidate(store, host.ids, request.task_id,
                   'SSH 执行清理未确认，需要重新核验环境。', blocked=True)


def _assert_committed_completion(row, raw_result, execution_id, *, raw_result_sha256=None):
    if row.get('execution_id') != execution_id:
        raise ExecutorError(
            'Host tool completion belongs to a different execution attempt.', cleanup_confirmed=True,
            diagnostics={'error_kind': 'call_execution_conflict',
                         'stored_execution_id': row.get('execution_id'),
                         'requested_execution_id': execution_id})
    if execution_id is None:
        return
    committed_sha = row.get('raw_result_sha256')
    committed_raw = row.get('raw_result')
    if committed_sha is None and committed_raw is None:
        raise ExecutorError(
            'Tokenized host tool completion is missing its raw execution snapshot.', cleanup_confirmed=True,
            diagnostics={'error_kind': 'completion_snapshot_missing', 'execution_id': execution_id})
    if committed_sha is not None:
        expected_sha = raw_result_sha256 if raw_result_sha256 is not None else _raw_result_sha256(raw_result)
        if committed_sha != expected_sha:
            raise ExecutorError(
                'Host tool already has a different committed execution result.', cleanup_confirmed=True,
                diagnostics={'error_kind': 'call_completion_conflict', 'execution_id': execution_id})
        return
    if committed_raw != raw_result:
        raise ExecutorError(
            'Host tool already has a different committed execution result.', cleanup_confirmed=True,
            diagnostics={'error_kind': 'call_completion_conflict', 'execution_id': execution_id})


def _require_intent(store, key, *, operation):
    loaded = store._repo.load('host_tool_calls', key)
    if loaded is None:
        raise ExecutorError('Host tool call intent is missing; refusing to upsert a completion.',
                            cleanup_confirmed=True,
                            diagnostics={'error_kind': 'call_intent_missing',
                                         'collection_key': key, 'operation': operation})
    return loaded


def _require_running(row, call_id):
    if row['status'] != 'running':
        raise ExecutorError(f'Host tool call intent has unsupported status {row["status"]!r}.',
                            cleanup_confirmed=True,
                            diagnostics={'error_kind': 'call_intent_state_invalid',
                                         'status': row['status'], 'call_id': call_id})


def _append_event_once(store, identifier, event):
    existing = store._repo.load('events', identifier)
    if existing is None:
        store.append_event(identifier, event)
        return
    if existing[0] != event:
        raise ExecutorError('Host tool event id already has different content.', cleanup_confirmed=True,
                            diagnostics={'error_kind': 'event_identity_conflict', 'event_id': identifier})
