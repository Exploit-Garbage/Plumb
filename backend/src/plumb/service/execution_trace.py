"""A read-only, replayable view of expert calls and their recorded dependencies."""

from collections import defaultdict

from plumb.kernel.store import list_task_events
from plumb.service.trace_calls import call_view, sequence
from plumb.service.trace_relations import trace_relations, work_view
from plumb.service.research_timing import timing_projection


def task_trace(store, evidence, task_id):
    stored = store.load_task(task_id)
    if stored is None:
        raise LookupError(f'Task {task_id} does not exist.')
    task = stored.record
    raw_sessions = (
        store.list_sessions_for_task(task_id)
        if hasattr(store, 'list_sessions_for_task')
        else list(_records(store, 'sessions', task_id).values())
    )
    sessions = sorted(raw_sessions, key=lambda row: sequence(row['session_id']))
    works = {row.record.work_order_id: row.record for row in store.list_work_orders(task_id)}
    agents = _records(store, 'agents', task_id)
    plan_events = list_task_events(store, task_id, kinds=('plan',))
    attempt_events = list_task_events(store, task_id, has_attempt=True)
    facts = _facts(store, task_id, attempt_events)
    calls = [call_view(row, works.get(row['work_order_id']), agents.get(row.get('agent_id')),
                       facts, evidence) for row in sessions]
    relations, planners, reused = trace_relations(works, sessions, plan_events)
    return {
        'schema': 'expert-trace/v1', 'task_id': task_id, 'task_status': task.status,
        'simulation': True, 'calls': calls,
        'work_orders': [work_view(work, planners, reused) for work in works.values()],
        'relations': relations, 'summary': _summary(calls),
        'research_timing': timing_projection(store, task_id),
        'timing_note': '登记时间不是执行器开始时间；执行耗时包含工具与服务商等待。'
                       '并行调用的累计执行耗时不等于任务总耗时，也不等于可节省时间。'
                       '缺失耗时保持未知；已结算账本优先，仅缺结算行时显示运行回执中的耗时。',
        'scope_note': '每行对应一个已登记的任务研究 Session，包含 Leader、专家及未启动的尝试；'
                      '模型会话与机械执行按 invocation_kind 区分。执行观测须有调用事实，不能只凭登记判定。'
                      '独立对话轮次和执行器原生子代理不单列为本表专家调用。'
                      '历史 Leader 到工单的来源未记录时保持未知，不按顺序推断。',
    }


def _records(store, collection, task_id):
    return {identifier: body for identifier, body, _revision
            in store._repo.list_collection(collection, task_id=task_id)}


def _facts(store, task_id, events):
    deliveries = defaultdict(list)
    rows = (
        store.list_deliveries_for_task(task_id)
        if hasattr(store, 'list_deliveries_for_task')
        else [(identifier, body) for identifier, body, _rev in store._repo.list_collection('deliveries', work_order_task_id=task_id)]
    )
    for identifier, body in sorted(rows, key=lambda row: sequence(row[0])):
        deliveries[body['session_id']].append({**body, 'delivery_id': identifier})
    return {
        'deliveries': deliveries, 'failures': _records(store, 'runtime_failures', task_id),
        'accounting': _records(store, 'session_accounting', task_id),
        'usage': _records(store, 'usage_records', task_id),
        'attempt_events': {row['session_id']: row for row in events
                           if row.get('session_id') and row.get('attempt') is not None},
    }


def _summary(calls):
    grouped = defaultdict(list)
    for call in calls:
        grouped[(call['expert_id'], call['role'])].append(call)
    experts = [{'expert_id': expert, 'role': role, **_counts(rows)}
               for (expert, role), rows in grouped.items()]
    experts.sort(key=lambda row: (row['known_elapsed_s_sum'] is None,
                                 -(row['known_elapsed_s_sum'] or 0), row['expert_id'] or '', row['role']))
    measured = sorted((row for row in calls if row['elapsed_s'] is not None),
                      key=lambda row: (-row['elapsed_s'], sequence(row['session_id'])))
    return {**_counts(calls), 'expert_totals': experts,
            'slowest_calls': [{key: row[key] for key in ('session_id', 'expert_id', 'role', 'elapsed_s')}
                             for row in measured]}


def _counts(calls):
    elapsed = [row['elapsed_s'] for row in calls if row['elapsed_s'] is not None]
    return {
        'call_count': len(calls), 'known_elapsed_s_sum': sum(elapsed) if elapsed else None,
        'model_session_count': sum(row['invocation_kind'] == 'model' for row in calls),
        'mechanical_session_count': sum(row['invocation_kind'] == 'mechanical' for row in calls),
        'elapsed_missing_count': len(calls) - len(elapsed),
        'usage_missing_count': sum(row['usage'] is None for row in calls),
        'observed_execution_count': sum(row['execution_state'] == 'observed' for row in calls),
        'unstarted_count': sum(row['execution_state'] == 'not_started' for row in calls),
        'unknown_start_count': sum(row['execution_state'] == 'unknown' for row in calls),
    }
