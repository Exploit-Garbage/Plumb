"""The same current research admission is used by claims and public wait details."""


def research_wait_reason(store, work, *, now=None):
    refusal = research_wait_refusal(store, work, now=now)
    return refusal['reason'] if refusal else ''


def research_wait_refusal(store, work, *, now=None):
    from plumb.kernel.format_recovery import local_format_continuation_pending
    from plumb.kernel.impact_basis import hard_wait, hard_wait_strict, is_kernel_auto_work
    from plumb.kernel.orchestration_ports import get_orchestration_ports
    from plumb.kernel.repair_admission import delegated_repair_reason
    from plumb.kernel.research_contract import enabled

    ports = get_orchestration_ports()
    if local_format_continuation_pending(store, work) and (
        not enabled(store, work.task_id) or not hard_wait(store, work.task_id)
    ):
        return None
    if refusal := ports.repair_hold_refusal(store, work):
        if shared := _shared_hold(store, refusal):
            return shared
    if reason := delegated_repair_reason(store, work):
        return _decision_wait('delegated_repair_pending', reason)
    if is_kernel_auto_work(work) and (not enabled(store, work.task_id) or not hard_wait_strict(store, work.task_id)):
        return None
    if not ports.dispatch_guard(store, work, now=now):
        return _decision_wait('planning_input_pending',
                              '等待 Lead 判断当前输入的影响，或完成对应环境调查/复验的精确准入。')
    return None


def research_admission_waits(store, task_id, *, include_paused=False):
    states = ('pending', 'paused') if include_paused else ('pending',)
    return [{'work_order_id': row.record.work_order_id, 'admission': refusal}
            for row in store.list_work_orders(task_id)
            if row.record.status in states and (refusal := work_admission(store, row.record))]


def work_admission(store, work):
    """Explain queued/paused work without applying a new planning gate to an in-flight author."""
    if work.status not in ('pending', 'paused') or work.waiting_for == 'format_repair':
        return None
    return research_wait_refusal(store, work)


def _decision_wait(code, reason):
    return {'code': code, 'reason': reason, 'condition_refs': {},
            'automatic_wait': False, 'wake_source': None}


def _shared_hold(store, refusal):
    from plumb.kernel.orchestration_ports import get_orchestration_ports

    ports = get_orchestration_ports()
    hold = next((row for row in ports.active_holds(store)
                 if row['hold_id'] == refusal['condition_refs']['hold_id']), None)
    if hold is None:
        return None  # A concurrent owner settled between the two read projections.
    owner = store.load_task(hold['task_id']).record
    activity = ports.hold_activity(store, hold)
    automatic = any(activity.values())
    source = {key: hold[key] for key in ('hold_id', 'task_id', 'work_order_id', 'session_id')}
    source['task_status'] = owner.status
    reason = (f"共享节点受 {hold['hold_id']} 保护，归属 {hold['task_id']}/{hold['work_order_id']}"
              f"/{hold['session_id']}，原任务状态 {owner.status}。")
    reason += ('等待在途责任会话或节点操作完成并重新核对准入。' if automatic else
               '当前无可证明的自动唤醒；须由宿主核对原归属、提交和清理证据，保留未解除的保护。')
    return {**refusal, 'reason': reason, 'condition_refs': source,
            'automatic_wait': automatic, 'wake_source': activity if automatic else None}
