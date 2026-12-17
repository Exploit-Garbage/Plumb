"""Project recorded cleanup by ownership; absence of a record is not a remote inspection."""

from plumb.persistence.session_runtime import SessionRuntime


def recorded_cleanup(store, evidence, task_id, supplied=None):
    recovered = _recovered_sessions(store, task_id)
    local = [_session(evidence, task_id, row['session_id'], recovered.get(row['session_id'])) for _, row, _ in
             store._repo.list_collection('sessions', task_id=task_id)]
    layers = {'local_sessions': _layer(local)}
    for collection in ('lab_operations', 'application_resources'):
        rows = [{'id': identifier, 'session_id': row.get('session_id'),
                 'status': row.get('status'), 'cleanup_confirmed': row.get('cleanup_confirmed'),
                 'receipt_evidence_id': row.get('receipt_evidence_id')}
                for identifier, row, _ in store._repo.list_collection(collection, task_id=task_id)]
        layers[collection] = _layer(rows)
    recorded_layers = [layer for layer in layers.values() if layer['coverage'] == 'recorded_only']
    confirmed = _confirmation(recorded_layers)
    result = {'status': 'confirmed' if confirmed is True else 'unconfirmed' if confirmed is False else 'unknown',
              'cleanup_confirmed': confirmed, 'scope': 'recorded_execution_resources',
              'layers': layers, 'untracked_remote_applications': 'unknown',
              'meaning': '仅投影已登记执行与资源回执；没有记录不证明远端应用已清理。',
              'open_items': [] if confirmed is True else ['执行与资源清理仅有部分或未知回执，详见各归属层。']}
    if supplied is not None:
        # Keep the caller's receipt as evidence of its stated scope; it cannot fill unknown layers.
        result['supplied_cleanup'] = supplied
    return result


def _confirmation(rows):
    values = [row.get('cleanup_confirmed') for row in rows]
    if False in values:
        return False
    return True if values and all(value is True for value in values) else None


def _layer(rows):
    return {'cleanup_confirmed': _confirmation(rows), 'records': rows,
            'coverage': 'recorded_only' if rows else 'no_records'}


def _recovered_sessions(store, task_id):
    recovered = {}
    for event in store.list_events(task_id, kinds=('recovery',)):
        for attempt in event.get('attempts', ()):
            if attempt.get('cleanup_confirmed') is True:
                recovered[attempt['session_id']] = event.get('evidence_id')
    return recovered


def _session(evidence, task_id, session_id, recovery_ref):
    if evidence is None:
        return {'session_id': session_id, 'cleanup_confirmed': None, 'receipt_evidence_ids': []}
    runtime = SessionRuntime(evidence, task_id, session_id)
    receipts = [(phase, runtime.read(phase)) for phase in ('native-goal', 'finished', 'result', 'not_started')]
    available = [(phase, row) for phase, row in receipts if row is not None]
    explicit = [row.get('cleanup_confirmed') for _, row in available if 'cleanup_confirmed' in row]
    # Only an explicit recovery receipt supersedes an earlier cleanup failure.
    confirmed = True if recovery_ref else False if False in explicit else True if True in explicit else None
    return {'session_id': session_id, 'cleanup_confirmed': confirmed,
            'recovery_evidence_id': recovery_ref,
            'receipt_evidence_ids': [f'{session_id}-process-{phase}' for phase, _ in available]}
