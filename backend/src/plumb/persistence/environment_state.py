"""Persist environment observations; only host probe receipts can establish readiness."""

import time

from plumb.contracts.environment import COLLECTION, environment_for
from plumb.contracts.preparation_evidence import PreparationEvidenceError
from plumb.contracts.deployment_policy import policy_for, lead_managed, isolated_planning
from plumb.contracts.prerequisite import COLLECTION as PREREQ_COLLECTION, DIAGNOSTICS

def initialize(store, ids, task_id):
    if state := environment_for(store, task_id):
        return state
    state = {'task_id': task_id, 'stage': 'material_identification', 'status': 'planned',
             'generation': 0, 'material_generation': 0, 'material': None, 'plan': None,
             'plan_work_order_id': None, 'verification': None,
             'material_ready': False, 'material_preparation': None,
             'compatibility': None, 'deployment_failure': None,
             'evidence_ids': [], 'blockers': []}
    if policy := policy_for(store, task_id):
        state['deployment_policy'] = policy
    if isolated_planning(state):
        state.update(stage='deployment', status='planned')
    if lead_managed(state):
        state.update(stage='environment_observations', status='unobserved')
    store._repo.save(COLLECTION, task_id, state, 0)
    if not lead_managed(state):
        text = ('部署专家将在唯一授权云服务器直接处理制品、安装启动并执行宿主可验证的 ready 检查。'
                if isolated_planning(state) else
                '先确认材料和平台，再按需解包、查阅安装资料并部署。')
        progress(store, ids, state, 'planned', text)
    return state


def save(store, ids, state, *, text, phase=None, expert_id='', work_order_id='',
         evidence_ids=None, operation=None):
    previous = store._repo.load(COLLECTION, state['task_id'])
    store._repo.save(COLLECTION, state['task_id'], state, previous[1])
    progress(store, ids, state, phase or state['status'], text, expert_id, work_order_id,
             evidence_ids=evidence_ids, operation=operation)
    return state


def progress(store, ids, state, phase, text, expert_id='', work_order_id='', *,
             evidence_ids=None, operation=None):
    identifier = ids.mint('evt')
    store.append_event(identifier, {
        'id': identifier, 'task_id': state['task_id'], 'kind': 'environment_progress',
        'stage': state['stage'], 'phase': phase, 'text': text,
        'expert_id': expert_id, 'work_order_id': work_order_id,
        'generation': state['generation'],
        'evidence_ids': state['evidence_ids'] if evidence_ids is None else list(evidence_ids),
        **({'operation': operation} if operation is not None else {}),
        'blockers': state['blockers'], 'created_at': time.time(), 'simulation': True})


def invalidate(store, ids, task_id, reason, *, blocked=False, material_changed=False):
    with store.transaction() as transaction:
        state = environment_for(transaction, task_id)
        if state is None or (state['status'] != 'ready' and not blocked and not material_changed):
            return
        state = {**state, 'stage': 'readiness', 'status': 'blocked' if blocked else 'planned',
                 'generation': state['generation'] + 1, 'verification': None, 'blockers': [reason],
                 'invalidated_reason': reason, 'needs_reverify': True}
        if lead_managed(state):
            state.update(stage='environment_observations', status='observed', blockers=[])
        if material_changed:
            state = {**state, 'material_generation': state['generation'],
                     'material_ready': False, 'material_preparation': None}
        save(transaction, ids, state, text=reason)


def host_observations(store, task_id, *, successful=True):
    return {row['result']['evidence_ids'][-1]: row
            for _, row, _ in store._repo.list_collection('host_tool_calls', task_id=task_id)
            if row['status'] == 'finished'
            and not row.get('reused_from')
            and row.get('remote_call_started') is not False
            and not ('invoked_at' in row and row['invoked_at'] is None)
            and not row['result'].get('refusal_id')
            and (not successful or row['result'].get('status') == 'succeeded')
            and row['result'].get('evidence_ids')}


def observations(store, task_id, refs, *, successful=True, generation=None):
    if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
        raise ValueError('evidence_ids must be an array of host observation IDs.')
    calls = host_observations(store, task_id, successful=successful)
    calls = {ref: row for ref, row in calls.items() if _current_prerequisite(store, row)}
    invalid = [ref for ref in refs if ref not in calls]
    if invalid:
        required = 'successful ' if successful else ''
        raise PreparationEvidenceError(
            f'Preparation requires {required}host observation IDs from this task; some submitted IDs do not qualify.',
            code='preparation_evidence_invalid', action='use_host_observation_ids', generation=generation,
            invalid_refs=invalid,
            message='使用本任务宿主回执的 host_observation_id；不要提交 lab intent/receipt、失败或其他任务的引用。'
                    if successful else '使用本任务宿主回执的 host_observation_id；不要提交 lab intent/receipt 或其他任务的引用。')
    return [calls[ref] for ref in refs]


def source_revision(store, task_id):
    state = environment_for(store, task_id)
    return state['material_generation'] if state else 0


def environment_epoch(store, task_id):
    grant = store._repo.load('lab_authorizations', task_id)
    if not grant:
        return 0
    node = grant[0]['node']
    readiness_operations = {(row.get('result') or {}).get('operation_id') for _, row, _ in
                            store._repo.list_collection('host_tool_calls', task_id=task_id)
                            if row.get('name') == 'plumb_lab_verify'}
    changes = [row['created_at'] for _, row, _ in store._repo.list_collection('lab_operations')
               if row.get('resource') == [node['host'], node['port']]
               and row['operation'] in ('run', 'prepare', 'upload', 'bootstrap')
               and row.get('operation_id') not in readiness_operations
               and row.get('operation_effect', {}).get('classification') not in ('source_read', 'runtime_observation')]
    return max(changes, default=0)


def unchanged_source_identity(store, row):
    row_identity = row.get('source_identity')
    if not isinstance(row_identity, dict):
        return False
    paths = {scope for scope in row.get('source_scope', ()) if isinstance(scope, str)}
    if not paths:
        return False
    latest_by_path = {}
    for ref, call in host_observations(store, row['task_id']).items():
        path = call.get('arguments', {}).get('path')
        if not isinstance(path, str) or path not in paths:
            continue
        identity = call.get('result', {}).get('material', {}).get('source_identity')
        if not isinstance(identity, dict):
            continue
        _, _, suffix = str(ref).rpartition('-')
        seq = int(suffix) if suffix.isdigit() else 0
        stamp = (float(call.get('observed_at') or call.get('recorded_at') or 0.0), seq)
        previous = latest_by_path.get(path)
        if previous is None or stamp >= previous[0]:
            latest_by_path[path] = (stamp, identity)
    if not latest_by_path:
        return False
    return any(identity == row_identity for _stamp, identity in latest_by_path.values())


def prerequisite_current(store, row):
    if row['action_kind'] in DIAGNOSTICS and lead_managed({'deployment_policy': policy_for(store, row['task_id'])}):
        return True
    if row.get('input_material_generation', 0) != source_revision(store, row['task_id']):
        if not unchanged_source_identity(store, row):
            return False
    return (row['action_kind'] not in DIAGNOSTICS or
            row.get('environment_mutation_epoch', 0) >= environment_epoch(store, row['task_id']))


def _current_prerequisite(store, call):
    if call['name'] not in ('plumb_prerequisite_execute', 'plumb_prerequisite_request'):
        return True
    if call['name'] == 'plumb_prerequisite_request' and (
            call['result'].get('status') != 'succeeded' or call['result'].get('fixed_action_completed') is not True):
        return False
    identifier = call['result'].get('request_id')
    loaded = store._repo.load(PREREQ_COLLECTION, identifier) if identifier else None
    return bool(loaded and loaded[0]['status'] == 'satisfied' and prerequisite_current(store, loaded[0]))
