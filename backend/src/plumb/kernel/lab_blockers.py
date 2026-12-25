"""Project the original owner of a shared node's unresolved execution."""


def node_cleanup_blockers(store, node):
    fields = ('operation_id', 'task_id', 'work_order_id', 'session_id', 'node_id',
              'operation', 'status', 'cleanup_confirmed', 'error', 'created_at',
              'operation_effect', 'receipt_evidence_id', 'intent_evidence_id')
    return [{name: row[name] for name in fields if name in row}
            for _, row, _ in store._repo.list_collection('lab_operations', cleanup_confirmed=False)
            if (row.get('resource') == [node['host'], node['port']]
                or row['node_id'] == node['node_id'])
            and not row['cleanup_confirmed']
            and row['operation'] not in ('inspect', 'read', 'material')]


def task_cleanup_blockers(store, task_id):
    grant = store._repo.load('lab_authorizations', task_id)
    return node_cleanup_blockers(store, grant[0]['node']) if grant else []


def cleanup_dependency_blockers(store, task_id):
    # Active unknown/exclusive operations still exclude conflicting work. Fixed/private
    # read-side work may overlap, while every non-running or lost owner still blocks until
    # its original cleanup is confirmed.
    from plumb.contracts.lab_effects import PARALLEL_READ_SIDE_CLASSIFICATIONS

    def compatible_shared_read_side(row):
        effect = row.get('operation_effect')
        return (isinstance(effect, dict) and effect.get('version') == 1
                and effect.get('classification') in PARALLEL_READ_SIDE_CLASSIFICATIONS)

    return [row for row in task_cleanup_blockers(store, task_id)
            if not (_inflight_owner(store, row) and compatible_shared_read_side(row))]


def _inflight_owner(store, operation):
    if operation['status'] != 'running':
        return False
    task = store.load_task(operation['task_id'])
    if task is None or task.record.status != 'running':
        return False
    session_id = operation.get('session_id')
    if not session_id:
        return True  # Operator operations have a task owner but no expert Session.
    session = store.load_session(session_id)
    return bool(session and session.record.task_id == operation['task_id']
                and session.record.status == 'running')


def blocker_summary(blockers, *, store=None, now=None):
    from plumb.kernel.operation_lifecycle import operation_lifecycles

    facts = operation_lifecycles(store, blockers, now=now) if store is not None else []
    if not facts:
        return 'Laboratory execution ownership or cleanup is unconfirmed: ' + _owners(blockers) + '.'
    return lifecycle_summary(facts)


def lifecycle_summary(facts):
    if not facts:
        return ''
    descriptions = {'active': 'Laboratory node is occupied by active execution',
                    'stopping': 'Laboratory execution is stopping; cleanup is unconfirmed',
                    'failed_cleanup': 'Laboratory execution failed; cleanup is unconfirmed',
                    'ownership_unknown': 'Laboratory execution ownership or cleanup is unconfirmed'}
    return '; '.join(descriptions[state] + ': ' + _owners([
                        row['operation'] for row in facts if row['state'] == state])
                    for state in descriptions if any(row['state'] == state for row in facts)) + '.'


def _owners(blockers):
    return ', '.join('/'.join(str(row[name]) for name in
                    ('task_id', 'work_order_id', 'session_id', 'operation_id') if row.get(name))
                    for row in blockers)
