"""Read current blocking responsibilities without changing research or control state."""

from plumb.kernel.external_input import (
    SCOPE_CONTROLLER_CONFIG_OPTIONAL, pending_requests, work_external_input_scope,
)
from plumb.kernel.host_waits import pending_host_waits
from plumb.kernel.runtime_prerequisites import pending_gap_requests
from plumb.kernel.work_replacement import replacements


def current_work(store, task_id, latest):
    works = store.list_work_orders(task_id)
    authors = {row.record.work_order_id: row.record for row in works}
    successors = replacements(store, task_id)
    try:
        corr_events = store.list_events(task_id, kinds=('expert_exit_review_correction_requested',))
    except TypeError:
        corr_events = store.list_events(task_id)
    corrections = {event['supersedes_review_work_order_id']: event['review_work_order_id']
                   for event in corr_events
                   if event.get('kind') == 'expert_exit_review_correction_requested'}
    current, historical = [], []
    for stored in works:
        work = stored.record
        author = authors.get(work.exit_review_for)
        source_id = _author_source(store, author) if author else None
        reviewed_id = work.exit_review_delivery or work.parent_delivery
        changed = source_id and reviewed_id and source_id != reviewed_id
        if not author or (author.work_order_id not in successors
                          and work.exit_review_attempt == author.attempts and not changed
                          and work.work_order_id not in corrections):
            current.append(stored)
            continue
        historical.append({'work_order_id': work.work_order_id, 'status': work.status,
            'source_work_order_id': author.work_order_id, 'source_attempt': work.exit_review_attempt,
            'current_source_attempt': author.attempts, 'superseded_by': corrections.get(work.work_order_id),
            'current_source_work_order_id': _successor(author.work_order_id, successors),
            'reviewed_source_delivery_id': reviewed_id, 'current_source_delivery_id': source_id,
            'reason': latest.get(work.work_order_id, {}).get('reason', work.wait_reason)})
    return current, historical


def _author_source(store, author):
    deliveries = store.list_deliveries_for_work_order(author.work_order_id)
    source = next((row for row in reversed(deliveries)
                   if row.get('attempt', author.attempts) == author.attempts
                   and row.get('disposition') in ('review_required', 'accepted')), None)
    return (source.get('source_delivery_id') or source['delivery_id']) if source else None


def continuation_state(store, task_id):
    task = store.load_task(task_id).record
    stopped = any(row.get('disposition') == 'stopped'
                  for row in store.list_decisions(task_id, author='operator'))
    base = {'automatic_resume': False, 'requires_operator_request': True,
            'execution_rechecked_on_request': True}
    if stopped or task.status == 'cancelled':
        return {**base, 'action': 'new_task', 'command': None,
                'reason': '任务已明确停止；原授权不可复用，需新建有授权的任务。'}
    if task.status not in ('paused', 'pausing', 'blocked', 'cancelling'):
        return {**base, 'action': 'unavailable', 'command': None,
                'reason': f'当前任务状态为 {task.status}；此快照不授予继续执行权限。'}
    cleanup = _cleanup_refs(store, task_id)
    if cleanup or task.status in ('pausing', 'cancelling'):
        return {**base, 'action': 'cleanup_required', 'command': None, 'condition_refs': cleanup,
                'reason': '先由现有恢复入口核对执行归属与清理；确认后仍需明确请求继续。'}
    peer_cleanup = _peer_cleanup_refs(store, task_id)
    if task.status in ('paused', 'blocked'):
        return {**base, 'action': 'request_continue', 'command': '/continue',
                **({'peer_cleanup_dependency': peer_cleanup} if peer_cleanup else {}),
                'reason': (
                    '共享实验节点存在归属其他任务的未确认清理，需先核对所属任务的节点清理；确认清理后可明确请求 /continue。'
                    if peer_cleanup else
                    '补齐对应条件后可明确请求 /continue；宿主将重新核对授权、材料和清理门。'
                )}


def _peer_cleanup_refs(store, task_id):
    from plumb.kernel.lab_blockers import cleanup_dependency_blockers

    return [row for row in cleanup_dependency_blockers(store, task_id)
            if row.get('task_id') != task_id]


def _cleanup_refs(store, task_id):
    sessions = [row.record.session_id for row in store.list_inflight_sessions()
                if row.record.task_id == task_id]
    resources = [identifier for identifier, row, _ in
                 store._repo.list_collection('application_resources', task_id=task_id)
                 if not row.get('cleanup_confirmed', False)]
    operations = [identifier for identifier, row, _ in
                  store._repo.list_collection('lab_operations', task_id=task_id)
                  if not row.get('cleanup_confirmed', False)]
    return {key: value for key, value in (
        ('session_ids', sessions), ('application_resource_ids', resources),
        ('lab_operation_ids', operations)) if value}


def blocking_state(store, task_id, *, publication=None):
    latest = store.latest_deliveries_for_task(task_id)
    works, reviews = current_work(store, task_id, latest)
    successors = replacements(store, task_id)
    current = {row.record.work_order_id: row.record for row in works
               if row.record.work_order_id not in successors
               and row.record.status not in ('completed', 'cancelled', 'skipped')}
    blockers = _prerequisites(store, task_id, current)
    blockers.extend(_external(store, task_id, current, blockers))
    blockers.extend(_runtime(store, task_id, current))
    blockers.extend(_host_waits(store, task_id, current))
    blockers.extend(_work_reason(store, work, latest.get(identifier)) for identifier, work in current.items()
                    if _needs_work_reason(work, blockers))
    continuation = continuation_state(store, task_id)
    blockers.extend(_control(store, task_id, continuation, publication=publication))
    history = [{'work_order_id': row.record.work_order_id, 'status': row.record.status,
                'reason': row.record.wait_reason, 'superseded_by': successors[row.record.work_order_id],
                'current_work_order_id': _successor(row.record.work_order_id, successors)}
               for row in works if row.record.work_order_id in successors]
    required = [row['resume_condition'] for row in blockers if row['required'] and row['resume_condition']]
    task = store.load_task(task_id)
    return {'task_status': task.record.status, 'task_revision': task.revision,
            'source_refs': _source_refs(store, task_id, latest),
            'current_blockers': blockers, 'historical_work': history, 'historical_reviews': reviews,
            'report_publication': report_publication_state(store, task_id),
            'resume_conditions': list(dict.fromkeys(required)), 'continuation': continuation,
            'resume_command': continuation['command']}


def _source_refs(store, task_id, latest):
    from plumb.kernel.port_publication import current_dag_epoch

    # New accepted results can change the files while leaving every blocking reason unchanged.
    # Read durable identities and revisions; publishing the snapshot never changes this basis.
    collections = ('work_orders', 'port_packets', 'vuln_ledger', 'sessions',
                   'lab_operations', 'application_resources', 'decisions')
    refs = {name: sorted([identifier, revision] for identifier, _, revision in
                        store._repo.list_collection(name, task_id=task_id)) for name in collections}
    refs['deliveries'] = sorted([work_id, row['delivery_id']] for work_id, row in latest.items())
    refs['dag_epoch'] = current_dag_epoch(store, task_id)
    refs['final_output'] = sorted([identifier, revision] for identifier, _, revision in
        store._repo.list_collection('events', task_id=task_id, kinds=('product_final_output',)))
    return refs


def _successor(identifier, successors):
    while identifier in successors:
        identifier = successors[identifier]
    return identifier


def _blocker(work_id, code, category, reason, owner, condition, *, refs=None, required=True):
    return {'work_order_id': work_id, 'code': code, 'category': category, 'reason': reason,
            'owner': owner, 'resume_condition': condition, 'condition_refs': refs or {},
            'required': required}


def _prerequisites(store, task_id, works):
    from plumb.persistence.environment_state import prerequisite_current
    from plumb.workflow.prerequisites import _is_optional_degraded_tool_blocker

    result = []
    for identifier, row, _ in store._repo.list_collection('prerequisite_requests', task_id=task_id):
        work_id = row.get('consumer_work_order_id', '')
        if row.get('superseded_by') or work_id and work_id not in works:
            continue
        stale = not prerequisite_current(store, row)
        if (row['status'] == 'satisfied' and not stale
                or row['status'] == 'stale' and row.get('blocker_code') == 'capability_provisioned'):
            continue
        optional = (_is_optional_degraded_tool_blocker(row, works[work_id]) if work_id else
                    row.get('optional_for_degraded_progress') is True)
        owner = 'controller_config_admin' if optional or row.get('blocker_scope') == 'controller_config' else 'upstream_work_owner'
        code = 'input_changed' if stale else row.get('blocker_code') or 'prerequisite_' + row['status']
        condition = ('材料或环境已变化，由前置责任方重新取得绑定观测。' if stale else
                     row.get('resume_condition') or '由前置责任方补齐原工单要求的材料或观测。')
        result.append(_blocker(work_id, code,
            'controller_config_optional' if optional else 'prerequisite',
            row.get('reason') or row.get('resume_condition', ''), owner,
            condition,
            refs={'request_id': row.get('request_id', identifier),
                  'producer_work_order_id': row.get('producer_work_order_id', ''),
                  'action_kind': row.get('action_kind', '')}, required=not optional))
    return result


def _needs_work_reason(work, blockers):
    if not work.waiting_for and work.status not in ('blocked', 'failed', 'paused'):
        return False
    rows = [row for row in blockers if row['work_order_id'] == work.work_order_id]
    represented = {'external_input': 'external_input', 'runtime_prerequisite_gap': 'runtime_prerequisite',
                   'host_control': 'host_control'}
    if work.waiting_for in represented:
        category = represented[work.waiting_for]
        return not any(row['code'] == category or row['category'] == category for row in rows)
    if work.waiting_for in ('prerequisite', 'prerequisite_blocked', 'dependency', 'dependency_blocked'):
        return not rows
    if work.waiting_for in ('', 'blocked'):
        return not rows
    # An optional tool request cannot hide a separate current material or protocol failure.
    return True


def _external(store, task_id, works, prerequisites):
    result = []
    conditions = {row['condition_refs']['request_id']: row['resume_condition'] for row in prerequisites}
    for work_id, event in sorted(pending_requests(store, task_id).items()):
        if work_id not in works:
            continue
        scope = work_external_input_scope(store, task_id, work_id)
        optional = scope['dependency_scope'] == SCOPE_CONTROLLER_CONFIG_OPTIONAL
        requests = event.get('requests') or ()
        reason = '；'.join(f"{row['reason']}（需要：{row['required_input']}）" for row in requests)
        reason = reason or event.get('reason') or works[work_id].wait_reason
        linked = scope.get('linked_prerequisite_ids') or ()
        condition = '；'.join(dict.fromkeys([
            *(conditions[key] for key in linked if key in conditions),
            *(row['required_input'] for row in requests),
        ])) or reason
        if optional and not condition and scope.get('missing_controller_tools'):
            condition = '配置 ' + ', '.join('preparation_tools.' + tool for tool in scope['missing_controller_tools'])
        result.append(_blocker(work_id, 'external_input', scope['dependency_scope'], reason,
            'controller_config_admin' if optional else 'operator_external_input', condition,
            refs={'request_id': event.get('request_id', ''), 'linked_prerequisite_ids': list(linked)},
            required=not optional))
    return result


def _runtime(store, task_id, works):
    result = []
    for work_id, event in pending_gap_requests(store, task_id).items():
        if work_id not in works:
            continue
        for gap in event.get('gaps', ()):
            result.append(_blocker(work_id, gap['condition_kind'], 'runtime_prerequisite',
                event.get('reason') or gap.get('observed_state', ''),
                gap.get('suggested_owner_expert_id') or 'lead_research',
                (event.get('reason', '') + '；解除条件：' + gap['minimum_unlock_condition']).lstrip('；'),
                refs={'request_id': event['request_id'], 'gap_id': gap['gap_id'],
                      'target_instance_ref': gap.get('target_instance_ref', ''),
                      'evidence_refs': list(gap.get('evidence_refs', ())) }))
    return result


def _host_waits(store, task_id, works):
    from plumb.kernel.host_refusals import refusal_for

    result = []
    for work_id, event in pending_host_waits(store, task_id).items():
        if work_id not in works:
            continue
        for request in event['requests']:
            refusal = refusal_for(store, task_id, request['refusal_id'])
            result.append(_blocker(work_id, refusal['code'], 'host_control', refusal['reason'],
                refusal['owner'], '宿主解除回执指明的条件后，按原合同重新核对准入。',
                refs={'refusal_id': request['refusal_id'], **refusal['condition_refs']}))
    return result


def _work_reason(store, work, delivery):
    from plumb.kernel.material_input_state import current_input_blocker

    if material := current_input_blocker(store, work):
        return {'work_order_id': work.work_order_id, 'required': True, **material}
    if delivery and delivery.get('attempt', work.attempts) != work.attempts:
        delivery = None
    reason = work.wait_reason or (delivery or {}).get('reason') or '当前工单尚未完成原验收。'
    code = work.waiting_for or work.status
    incomplete_upstream = [
        dep_id for dep_id in work.depends_on
        if (dep := store.load_work_order(dep_id)) is None or dep.record.status != 'completed'
    ]
    refs = {
        'attempt': work.attempts,
        'executed': work.attempts > 0,
        'waiting_for': work.waiting_for,
        'upstream_work_order_ids': list(work.depends_on),
        'incomplete_upstream_work_order_ids': incomplete_upstream,
    }
    if code == 'dependency' and not incomplete_upstream:
        return _blocker(
            work.work_order_id,
            'environment_gate',
            'environment_readiness',
            reason,
            'host_coordinator',
            f'宿主环境或材料准入门满足后自动放行调度（当前门禁：{reason}）。',
            refs=refs,
        )
    category, owner, condition = _work_condition(work, code)
    return _blocker(work.work_order_id, code, category, reason, owner, condition, refs=refs)


def _work_condition(work, code):
    if code in ('static_materials_unavailable', 'material_inputs_unavailable'):
        return ('material_contract', 'host_material_binding',
                '宿主按原材料合同核对可用来源；材料条件变化后重新评估当前工单，不以新工单重置同一故障。')
    if code in ('format_repair', 'format_blocked', 'exit_review_format_blocked', 'host_control'):
        return ('control_protocol', 'host_coordinator', '宿主修复当前协议或控制条件，保留原合同与审核责任。')
    if code in ('dependency', 'dependency_blocked', 'prerequisite_blocked', 'exit_gate_review'):
        return ('upstream_responsibility', 'upstream_work_owner', '等待所绑定的上游或精确独审责任结算。')
    if code in ('lab_cleanup', 'cleanup_pending'):
        return ('execution_cleanup', 'host_coordinator', '按执行归属核对清理回执，确认后重新核对准入。')
    if code == 'paused':
        return ('operator_control', 'operator', '用户明确请求继续后，按原合同重新核对准入。')
    return ('research_unresolved', work.expert_id, '由当前研究责任方说明原标准的未决条件与下一步；未执行不算阴性。')


def _control(store, task_id, continuation, *, publication=None):
    from plumb.workflow.conductor.planning_status import blocked_problem

    task = store.load_task(task_id).record
    result = []
    problem = blocked_problem(store, task_id)
    if problem and task.status != 'completed':
        if problem.get('failure_kind') == 'empty_model_output':
            result.append(_blocker('', 'empty_model_output', 'executor_runtime',
                'Lead 模型空响应（正常结束但无有效结构化输出）：' + problem['reason'], 'host_coordinator',
                '模型正常结束轮次但未返回有效结构化输出，自动换新线程重试已耗尽；确认模型服务商状态后可执行 /continue 重试。',
                refs={'planning_problem': problem}))
        elif problem.get('failure_kind') == 'malformed_model_output':
            result.append(_blocker('', 'malformed_model_output', 'executor_runtime',
                'Lead 模型输出 JSON 损坏且格式修复无法证明语义完整保留：' + problem['reason'], 'host_coordinator',
                '上游模型返回了无法无损修复的损坏 JSON，自动换新线程重试已耗尽；确认模型服务商/网关稳定后可执行 /continue 重试。',
                refs={'planning_problem': problem}))
        else:
            result.append(_blocker('', problem['failure_kind'], 'control_protocol',
                'Lead 规划阻塞：' + problem['reason'], 'host_coordinator',
                'Lead 规划阻塞：' + problem['reason'] + '；宿主修复协议后按原准入重新评估。',
                refs={'planning_problem': problem}))
    if task.status in ('paused', 'pausing', 'cancelled', 'cancelling'):
        from plumb.kernel.pause import pause_details

        pdetail = pause_details(store, task) if task.status in ('paused', 'pausing') else None
        psource = pdetail.get('source') if isinstance(pdetail, dict) else None
        if psource == 'lab_cleanup_unconfirmed':
            result.append(_blocker('', 'task_' + task.status, 'execution_cleanup',
                pdetail.get('reason') or ('任务控制状态：' + task.status),
                'host_coordinator', continuation['reason']))
        else:
            result.append(_blocker('', 'task_' + task.status, 'operator_control',
                '任务控制状态：' + task.status, 'operator', continuation['reason']))
    if continuation['action'] == 'cleanup_required':
        result.append(_blocker('', 'cleanup_unconfirmed', 'execution_cleanup', continuation['reason'],
            'host_coordinator', '核对所列执行归属及清理回执，未知清理保持阻塞。',
            refs=continuation.get('condition_refs')))
    if continuation.get('peer_cleanup_dependency'):
        peer_ops = continuation['peer_cleanup_dependency']
        peer_tasks = sorted({str(op.get('task_id') or '') for op in peer_ops if op.get('task_id')})
        result.append(_blocker('', 'node_cleanup_dependency', 'node_cleanup_dependency',
            f'共享实验节点存在归属其他任务（{", ".join(peer_tasks) or "peer"}）的未确认清理操作，本任务不承担其清理所有权。',
            'peer_task_owner', '须先核对所属任务的节点清理；确认清理不会自动继续本任务。',
            refs={'operations': peer_ops}))
    if task.status == 'blocked' and not problem:
        decisions = [row for row in store.list_decisions(task_id, author='kernel')
                     if row.get('disposition') == 'blocked' and not row.get('work_order_id') and row.get('reason')]
        if decisions:
            result.append(_blocker('', 'task_blocked', 'task_control', decisions[-1]['reason'],
                'host_coordinator', '按当前阻塞原因重新核对研究与交付责任；事实快照不解除执行门。'))
    report_pub = report_publication_state(store, task_id)
    if report_pub.get('status') == 'failed':
        result.append(_blocker('', 'report_publication_failed', 'delivery_publication', report_pub['reason'],
            'host_coordinator', '宿主修复文件发布并按原来源重试；报告与原 Goal 的验收结论不因此改写。',
            refs=report_pub))
    from plumb.kernel.publication_status import blocking_packaging_diagnostics, publication_status

    zero_day_pub = (
        publication
        if isinstance(publication, dict)
        else publication_status(store, task_id, include_basis=False)
    )
    z_status = zero_day_pub.get('status')
    z_blocking = blocking_packaging_diagnostics(zero_day_pub.get('diagnostics') or ())
    if z_status == 'failed' or (z_status in ('blocked', 'partial') and z_blocking):
        z_reason = str(zero_day_pub.get('reason') or '') or '; '.join(
            dict.fromkeys(str(r.get('reason') or '') for r in z_blocking if r.get('reason'))
        )
        result.append(_blocker(
            '',
            'zero_day_publication_failed' if z_status == 'failed' else 'zero_day_publication_blocked',
            'delivery_publication',
            z_reason or '0day 导出受阻。',
            'host_coordinator',
            '核对 0day 导出诊断并按规范路径/来源重跑发布；报告与原 Goal 的验收结论不因此改写。',
            refs=zero_day_pub,
        ))
    return result


def report_publication_state(store, task_id):
    events = store.list_events(task_id, kinds=(
        'research_report_publication_failed', 'research_report_publication_succeeded'))
    if not events:
        return {'status': 'unobserved'}
    event = events[-1]
    return {'status': 'failed' if event['kind'].endswith('_failed') else 'published',
            **{key: event[key] for key in ('reason', 'error_type', 'recovered_failure_id',
                                         'original_goal_settlement_unchanged')
               if key in event}}
