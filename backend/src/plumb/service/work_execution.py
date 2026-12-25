"""Current control and correction ownership, separate from rejected delivery facts."""

from plumb.service.cleanup_progress import HELD_WORK, cleanup_projection, held_work_phase
from plumb.kernel.clock import SystemClock
from plumb.kernel.store import list_task_events


def work_execution_context(store, task_id, *, now=None, failures=None):
    now = SystemClock().now() if now is None else now
    task = store.load_task(task_id)
    cleanup = cleanup_projection(store, task.record, failures, now=now)
    sessions = (
        store.list_sessions_for_task(task_id)
        if hasattr(store, 'list_sessions_for_task')
        else [row for _, row, _ in store._repo.list_collection('sessions', task_id=task_id)]
    )
    latest = {}
    for row in sessions:
        key = row['work_order_id']
        order = (row.get('delivery_round', 0), row.get('format_revision', 0))
        previous = latest.get(key, {})
        if order >= (previous.get('delivery_round', 0), previous.get('format_revision', 0)):
            latest[key] = row
    formats = {key: row for key, row, _ in store._repo.list_collection('delivery_formats', task_id=task_id)}
    if task.record.status == 'blocked':
        blocker_events = list_task_events(store, task_id, kinds=('executor_capability_blocked',))
        blockers = [row for row in blocker_events if row.get('kind') == 'executor_capability_blocked'
                    and row.get('task_revision') == task.revision]
    else:
        blockers = []
    return {'task': task.record, 'latest': latest, 'formats': formats,
            'sessions': {row['session_id']: row for row in sessions},
            'capability_blocker': blockers[-1] if blockers else None,
            'now': now, 'cleanup': cleanup['cleanup'],
            'cleanup_work_reasons': cleanup['work_reasons'],
            'node_wait_reason': cleanup['node_wait_reason'],
            'operation_states': cleanup['operation_states'], 'failures': cleanup['failures']}


def effective_work_status(context, work, phase, reason, *, admission=None):
    status = context['task'].status
    cleanup = context['cleanup'] or {}
    owned_cleanup = work.work_order_id in {row.get('work_order_id') for row in cleanup.get('operations', [])}
    owned_cleanup |= any(context['sessions'].get(key, {}).get('work_order_id') == work.work_order_id
                         for key in cleanup.get('session_ids', []))
    if owned_cleanup:
        return {'phase': 'cleanup_pending',
                'wait_reason': context['cleanup_work_reasons'].get(work.work_order_id, cleanup['reason'])}
    if held_work_phase(status, work.status, phase) == 'cleanup_pending':
        return {'phase': 'cleanup_pending', 'wait_reason': HELD_WORK}
    if phase in ('accepted', 'completed', 'replaced', 'stage_recorded', 'cancelled', 'skipped'):
        return {'phase': phase, 'wait_reason': reason}
    if status in ('paused', 'pausing', 'cancelled', 'cancelling', 'failed', 'blocked'):
        return _held_status(context, phase, reason, admission)
    if work.status == 'running' and (correction := _correction_status(context, work)):
        return correction
    if work.waiting_for == 'format_repair' and phase not in ('paused', 'cancelled', 'failed'):
        return {'phase': 'format_repair', 'wait_reason': '等待交付纠正会话。'}
    if work.waiting_for == 'lab_cleanup' and context['node_wait_reason']:
        reason = context['node_wait_reason']
    return {'phase': phase, 'wait_reason': reason}


def _held_status(context, phase, reason, admission):
    status = context['task'].status
    blocker = context['capability_blocker']
    if status == 'blocked' and blocker:
        return {'phase': 'blocked', 'wait_reason': '任务能力准入受阻：' + blocker['reason'],
                'task_blocker': {key: blocker[key] for key in ('task_id', 'task_revision', 'reason', 'capability_failures')
                                 if key in blocker}}
    if status == 'blocked' and phase in ('blocked', 'format_blocked'):
        return {'phase': phase, 'wait_reason': reason}
    messages = {'blocked': '任务已阻塞，当前工单暂停调度。', 'failed': '任务已失败，当前工单停止调度。',
                'paused': '任务已暂停。', 'pausing': '任务正在暂停并核对清理。',
                'cancelled': '任务已停止。', 'cancelling': '任务正在停止并核对清理。'}
    detail = ' ' + admission['reason'] if admission else ''
    return {'phase': status, 'wait_reason': messages[status] + detail}


def _correction_status(context, work):
    latest = context['latest'].get(work.work_order_id, {})
    identity = latest.get('logical_delivery_id') or latest.get('session_id')
    state = context['formats'].get(identity, {})
    if not latest.get('repair_of_session_id'):
        return None
    # A format queue entry or a stale historical Session does not prove current ownership.
    owned = (state.get('state') == 'running' and state.get('current_session_id') == latest['session_id']
             and latest.get('repair_of_session_id') == state.get('source_session_id')
             and latest.get('work_order_id') == state.get('work_order_id') == work.work_order_id
             and latest.get('delivery_round') == state.get('delivery_round')
             and latest.get('format_revision') == state.get('format_revision'))
    leased = (owned and latest['status'] == 'running' and latest.get('lease_owner')
              and latest.get('lease_expires_at') is not None and context['now'] <= latest['lease_expires_at'])
    return {'phase': 'format_repair_running' if leased else 'format_repair',
            'wait_reason': '交付纠正会话正在执行。' if leased else '交付纠正会话尚待结算，等待核对执行与清理状态。'}
