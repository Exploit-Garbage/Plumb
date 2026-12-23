"""Explain cleanup fences from existing receipts without changing their ownership."""

from plumb.kernel.clock import SystemClock
from plumb.kernel.lab_blockers import cleanup_dependency_blockers, lifecycle_summary
from plumb.kernel.operation_lifecycle import operation_lifecycles, stopping_cause
from plumb.kernel.runtime_failures import execution_failures


RECOVERY_MEANING = ('仅做清理核对的恢复不会自动继续研究；清理确认前不能释放执行所有权。'
                    '继续研究需要另行请求，明确停止的任务不能复用原授权。')
HELD_WORK = '当前处于停止与清理阶段；running 记录保留执行所有权，不代表仍在研究。'


def cleanup_status(store, task, failures=None, *, now=None):
    return cleanup_projection(store, task, failures, now=now)['cleanup']


def _unconfirmed_lab_operations(store, task_id):
    try:
        rows = store._repo.list_collection('lab_operations', task_id=task_id, cleanup_confirmed=False)
    except TypeError:
        rows = store._repo.list_collection('lab_operations', task_id=task_id)
    return [row for _, row, _ in rows if row.get('cleanup_confirmed') is False]


def cleanup_projection(store, task, failures=None, *, now=None):
    now = SystemClock().now() if now is None else now
    failures = execution_failures(store, task.task_id, now=now) if failures is None else failures
    pending = [row for row in failures if row['retry_state'] == 'cleanup_pending']
    own = _unconfirmed_lab_operations(store, task.task_id)
    blockers = cleanup_dependency_blockers(store, task.task_id)
    peers = [row for row in blockers if row['task_id'] != task.task_id]
    facts = operation_lifecycles(store, own + peers, now=now, failures={task.task_id: failures})
    unresolved = [row for row in facts if row['state'] not in ('active', 'settled')]
    own = [row for row in unresolved if row['operation']['task_id'] == task.task_id]
    dependencies = [row for row in unresolved if row['operation']['task_id'] != task.task_id]
    cause = _owned_cause(store, task, own, pending)
    projection = {'cleanup': None, 'work_reasons': _work_reasons(own, pending, cause),
                  'operation_states': {row['operation']['operation_id']: row for row in facts},
                  'node_wait_reason': _node_wait_reason(facts, blockers), 'failures': failures}
    owned_cleanup = bool(own or pending)
    if not owned_cleanup and not dependencies:
        return projection
    blocked = bool(pending or dependencies or any(row['state'] != 'stopping' for row in own))
    projection['cleanup'] = {'blocked': blocked, 'dependency_only': not owned_cleanup,
            **(cause if owned_cleanup else _dependency_cause()),
            'operations': [_operation(row['operation']) for row in own + dependencies],
            'session_ids': [row['session_id'] for row in pending],
            'ownership_note': _ownership_note(cause, owned_cleanup),
            'recovery': (RECOVERY_MEANING if owned_cleanup else
                         '须先核对所属任务的节点清理；确认清理不会自动继续本任务。')}
    return projection


def _node_wait_reason(facts, blockers):
    identifiers = {row['operation_id'] for row in blockers}
    return lifecycle_summary([row for row in facts if row['operation']['operation_id'] in identifiers])


def _dependency_cause():
    return {'cause': 'node_cleanup_dependency',
            'reason': '同一实验节点上其他任务的操作清理未确认；本任务的节点调用受阻。'}


def _ownership_note(cause, owned_cleanup):
    if not owned_cleanup:
        return '旧操作仍归属于原任务；本任务的工单与会话按自身记录显示，不承担旧操作的清理所有权。'
    if cause['cause'] in ('pause', 'operator_stop', 'unconfirmed'):
        return HELD_WORK
    if cause['cause'] == 'ownership_unknown':
        return '执行归属或清理结果尚待核对；任务仍按持久状态显示，原记录继续保留执行所有权。'
    return '操作或会话清理未确认；任务仍按持久状态显示，等待故障与清理结算；running 记录保留执行所有权。'


def _operation(row):
    fields = ('operation_id', 'task_id', 'operation', 'status', 'node_id', 'work_order_id',
              'session_id', 'error', 'receipt_evidence_id', 'intent_evidence_id')
    return {key: row[key] for key in fields if key in row}


def _owned_cause(store, task, facts, pending):
    from plumb.kernel.pause import pause_details

    pause = pause_details(store, task) if task.status in ('pausing', 'paused') else None
    pause_source = pause.get('source') if isinstance(pause, dict) else None
    failed_fact = next((row for row in facts if row.get('state') == 'failed_cleanup'), None)
    if failed_fact is not None and pause_source in ('unrecorded', 'lab_cleanup_unconfirmed'):
        op_id = (failed_fact.get('operation') or {}).get('operation_id') or ''
        detail = failed_fact.get('reason') or (
            f'实验节点操作 {op_id} 清理回执未确认。' if op_id else '实验节点命令清理回执未确认。'
        )
        return {'cause': 'execution_failure', 'reason': detail}
    if cause := stopping_cause(store, task):
        return cause
    if pending or failed_fact is not None:
        return {'cause': 'execution_failure',
                'reason': '执行故障后的清理尚未确认；没有用户停止请求记录。'}
    if facts:
        first = next((row for row in facts if row['state'] == 'ownership_unknown'), facts[0])
        return {key: first[key] for key in ('cause', 'reason')}
    return {'cause': 'ownership_unknown', 'reason': '执行归属或清理结果尚待核对。'}


def _work_reasons(facts, pending, cause):
    reasons = {row['operation']['work_order_id']: row['reason'] for row in facts
               if row['operation'].get('work_order_id')}
    reasons.update({row['work_order_id']: cause['reason'] for row in pending if row.get('work_order_id')})
    return reasons


def held_work_phase(task_status, work_status, phase):
    if task_status in ('cancelling', 'pausing') and work_status == 'running':
        return 'cleanup_pending'
    return phase
