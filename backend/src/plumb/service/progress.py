"""Public progress projected from durable plans, sessions, and delivery verdicts."""

from collections import defaultdict

from plumb.kernel.research_admission import work_admission
from plumb.workflow.conductor.impact import admission_read_scope
from plumb.service.checkpoint_progress import checkpoint_recoveries
from plumb.service.work_status import current_delivery, work_phase, helper_facts_available
from plumb.service.operation_progress import legacy_operation_events
from plumb.kernel.external_input import pending_requests
from plumb.service.work_execution import effective_work_status, work_execution_context
from plumb.service.work_links import linked_work_status

_PROGRESS_CORE_KINDS = ('environment_progress', 'plan')
_PROGRESS_EVENT_KINDS = ('environment_progress', 'plan', 'host_tool')


_ENVIRONMENT_FIELDS = ('id', 'stage', 'phase', 'expert_id', 'work_order_id', 'text',
                       'observations', 'blockers', 'evidence_ids', 'operation')
_PREPARATION_PURPOSES = {
    'material_identification': '确认安装包、产品版本和远程平台，判断哪些材料已经可读。',
    'material_preparation': '在 ECS 上按需解包并读取实际文件，保留原始安装包。',
    'install_docs': '根据产品版本和平台查阅安装说明，确定安装或复用步骤。',
    'deployment': '在 ECS 上执行已确定的安装或复用步骤，随后核验服务。',
    'readiness': '检查目标服务进程、监听端口和健康接口，确认能否开始动态研究。',
    'compatibility': '核对产品运行要求与目标环境，检查兼容性并记录所需准备。',
    'environment_repair': '处理已记录的环境或依赖阻塞，完成后仍需部署并验证服务。',
}


def _list_progress_events(store, task_id):
    try:
        return store.list_events(
            task_id, kinds=_PROGRESS_EVENT_KINDS, tool='plumb_environment_record',
        )
    except TypeError:
        try:
            return store.list_events(task_id, kinds=_PROGRESS_EVENT_KINDS)
        except TypeError:
            return store.list_events(task_id)


def task_progress(store, task_id, *, execution=None):
    with admission_read_scope(store, task_id):
        return _task_progress_impl(store, task_id, execution=execution)


def _task_progress_impl(store, task_id, *, execution=None):
    execution = work_execution_context(store, task_id) if execution is None else execution
    task = execution['task']
    events = _list_progress_events(store, task_id)
    operations = legacy_operation_events(store, task_id, events)
    rows = _environment_progress(events, operations, task.status)
    owned = {row['stage'] for row in rows if row['phase'] == 'planned' and row.get('work_order_id')}
    rows = [row for row in rows if row.get('work_order_id') or row['phase'] != 'planned'
            or row['stage'] not in owned]
    rows_by_work = defaultdict(list)
    for row in rows:
        work_id = row.get('work_order_id')
        if work_id:
            rows_by_work[work_id].append(row)
    deliveries = store.latest_deliveries_for_task(task_id)
    requests = pending_requests(store, task_id)
    work_orders = [stored.record for stored in store.list_work_orders(task_id)]
    successors = {work.replacement_of: work.work_order_id for work in work_orders if work.replacement_of}
    failures = {row['work_order_id']: row for row in execution['failures']
                if row['retry_state'] not in ('resolved', 'superseded')}
    for work in work_orders:
        delivery = current_delivery(work, deliveries.get(work.work_order_id))
        effective = _effective_progress(store, execution, work, delivery, successors)
        phase = effective['phase']
        stage = _work_stage(work)
        checkpoints = rows_by_work.get(work.work_order_id, ())
        outcome = _environment_outcome(work, delivery, checkpoints)
        if _checkpoint_covers(checkpoints, work.work_order_id, stage, phase, outcome):
            continue
        row = {'id': f'{work.work_order_id}:{phase}:{work.attempts}', 'phase': phase,
               'source': 'work_order',
               'expert_id': work.expert_id, 'work_order_id': work.work_order_id,
               'attempt': work.attempts,
               'goal': _PREPARATION_PURPOSES.get(stage, work.goal),
               'text': failures.get(work.work_order_id, {}).get('reason') or _detail(delivery),
               **effective, 'delivery_reason': _detail(delivery),
               'stage': stage, 'environment_outcome': outcome,
               **delivery_observations(delivery),
               **_external_details(requests.get(work.work_order_id)),
               **({'blockers': delivery['output'].get('open_items', [])} if outcome == 'blocked' else {})}
        _mark_duplicate_start(checkpoints, row)
        rows.append(row)
    experts = {work.work_order_id: work.expert_id for work in work_orders}
    if cleanup := execution['cleanup']:
        rows.append({'id': f'{task_id}:cleanup', 'phase': 'cleanup_pending', 'stage': 'cleanup',
                     'text': cleanup['reason'], 'cleanup_pending': cleanup})
    return rows + checkpoint_recoveries(events, experts)


def _effective_progress(store, execution, work, delivery, successors):
    phase, reason = work_phase(work, delivery), work.wait_reason
    admission = work_admission(store, work)
    if admission:
        phase = 'paused' if work.status == 'paused' else 'research_input'
        reason = admission['reason']
    if helper_facts_available(store, work):
        phase = 'stage_recorded'
    linked = linked_work_status(store, work, phase, reason, execution,
                                successor=successors.get(work.work_order_id))
    return {**linked, **effective_work_status(execution, work, linked['phase'],
                                             linked['wait_reason'], admission=admission),
            'admission': admission}


def _environment_progress(events, operations, task_status):
    rows = []
    for event in events:
        if event.get('kind') == 'environment_progress':
            row = {field: event[field] for field in _ENVIRONMENT_FIELDS if field in event}
            row['source'] = 'environment_progress'
            row.update(operations.get(event['id'], {}))
            if row['phase'] == 'running' and row['stage'] in ('execution', 'readiness'):
                row['evidence_ids'] = []  # A start event has no result evidence yet.
            if row['phase'] == 'running' and task_status in ('cancelling', 'pausing'):
                row['historical'] = True
            if row['phase'] in ('planned', 'running') and row['stage'] in _PREPARATION_PURPOSES:
                row['text'] = _PREPARATION_PURPOSES[row['stage']]
            rows.append(row)
        elif event.get('kind') == 'plan':
            rows.append(_plan_progress(event))
    return rows


def _mark_duplicate_start(rows, dispatch):
    if dispatch['phase'] != 'running' or dispatch['stage'] in ('execution', 'readiness'):
        return
    for row in rows:
        if (row.get('source') == 'environment_progress' and row['phase'] == 'running'
                and row.get('work_order_id') == dispatch['work_order_id']
                and row['stage'] == dispatch['stage']):
            row['dispatch_duplicate'] = True


def _external_details(request):
    if not request:
        return {}
    return {'external_input': request,
            'evidence_ids': list(dict.fromkeys(ref for row in request['requests'] for ref in row['evidence_refs']))}


def _plan_progress(event):
    accepted, rejected = event['accepted'], event['rejected']
    text = (f'宿主计划评估：接纳 {accepted} 项，未接纳 {rejected} 项。'
            if accepted else f'本次提议没有新增获准执行的工作（未接纳 {rejected} 项），已有工单继续按状态推进。')
    reasons = list(dict.fromkeys(event.get('rejection_reasons', [])))
    if reasons:
        text += '\n未接纳原因：' + '\n'.join(reasons)
    return {'id': event['id'], 'stage': 'planning', 'phase': 'plan_decided', 'text': text}


def _checkpoint_covers(rows, work_id, stage, phase, outcome):
    if phase == 'running':
        return False  # Checkpoints have no attempt identity and cannot stand in for a new dispatch.
    if outcome in ('blocked', 'repair_recorded', 'awaiting_readiness'):
        return False
    if stage not in _PREPARATION_PURPOSES:
        return False
    checkpoints = [row for row in rows if row.get('work_order_id') == work_id]
    return any(row['stage'] == stage and row['phase'] == phase or
               phase == 'accepted' and row['phase'] in ('completed', 'ready') for row in checkpoints)


def _environment_outcome(work, delivery, rows):
    if not work.research_stage.startswith('lab:environment') or not delivery:
        return ''
    if delivery.get('disposition') != 'accepted':
        return ''
    checkpoints = [row for row in rows if row.get('work_order_id') == work.work_order_id]
    last = checkpoints[-1] if checkpoints else {}
    if delivery['output'].get('status') == 'blocked' or last.get('phase') in ('blocked', 'failed', 'static_only'):
        return 'blocked'
    # A completed Delivery can describe a blocker or a successful repair. Only the
    # host readiness checkpoint establishes a running service, even for deployment work.
    if last.get('stage') == 'readiness' and last.get('phase') == 'ready':
        return 'ready'
    if work.expert_id == 'env_doctor' and not work.research_stage.endswith(':material_preparation'):
        return 'repair_recorded'
    return 'awaiting_readiness' if _work_stage(work) == 'deployment' else 'recorded'


def _detail(delivery):
    if delivery is None:
        return ''
    return delivery.get('reason', '')


def _work_stage(work):
    if work.research_stage.startswith('lab:environment:'):
        phase = work.research_stage.rsplit(':', 1)[1]
        return {'identification': 'material_identification', 'planner': 'install_docs',
                'planning': 'install_docs'}.get(phase, phase)
    if work.research_stage == 'lab:environment':
        return {'env_doctor': 'environment_repair', 'deployment_engineer': 'deployment',
                'predeploy_planner': 'install_docs'}.get(work.expert_id, 'environment_repair')
    return 'research'


def delivery_observations(delivery):
    if not delivery or delivery.get('disposition') != 'accepted':
        return {}
    output = delivery['output']
    references = list(dict.fromkeys(ref for item in output.get('goal_coverage', [])
                                   for ref in item.get('evidence_ref', [])))
    references = list(dict.fromkeys([*references, *[
        citation['evidence_id'] for item in output.get('research_assessments', [])
        for citation in item.get('citations', [])]]))
    if not references:
        return {}
    findings = output.get('findings', [])
    if not findings and output.get('research_summary'):
        findings = [output['research_summary']]
    return {'observations': findings, 'evidence_ids': references}
