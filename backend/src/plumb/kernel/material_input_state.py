"""Project and re-evaluate the existing material wait on its current work responsibility."""

from dataclasses import replace

from plumb.kernel.store import Stored

BLOCK_KINDS = ('static_audit_inputs_blocked', 'product_material_inputs_blocked', 'port_inputs_blocked')
INFLIGHT_STATIC_WAIT = 'inflight_static_audit'
MATERIAL_WAITS = (
    'static_materials_unavailable',
    'product_materials_unavailable',
    'port_inputs_unavailable',
    INFLIGHT_STATIC_WAIT,
)


class MaterialInputProblem(ValueError):
    def __init__(self, reason, *, code='material_input_unavailable', condition_refs=(), resume_condition=''):
        super().__init__(reason)
        self.code = code
        self.condition_refs = list(condition_refs)
        self.resume_condition = resume_condition or reason


def block_material_input(store, ids, stored, *, kind, waiting_for, reason, problem=None, status='blocked'):
    work = stored.record
    facts = {'code': getattr(problem, 'code', waiting_for), 'category': 'material_contract',
             'owner': 'host_material_binding', 'reason': reason,
             'resume_condition': getattr(problem, 'resume_condition', '') or reason,
             'condition_refs': getattr(problem, 'condition_refs', [])}
    previous = current_input_blocker(store, work)
    if (work.status == status and work.waiting_for == waiting_for
            and work.wait_reason == reason and previous == facts):
        return
    blocked = replace(work, status=status, waiting_for=waiting_for, wait_reason=reason)
    store.save_work_order(Stored(blocked, stored.revision))
    store.append_event(ids.mint('evt'), {'kind': kind, 'task_id': work.task_id,
        'work_order_id': work.work_order_id, **facts, 'simulation': True})


def current_input_blocker(store, work):
    if work.waiting_for not in MATERIAL_WAITS:
        return None
    rows = store.list_events(work.task_id, kinds=BLOCK_KINDS)
    event = next((row for row in reversed(rows) if row['work_order_id'] == work.work_order_id), {})
    return {'code': event.get('code', work.waiting_for), 'category': 'material_contract',
            'owner': event.get('owner', 'host_material_binding'),
            'reason': work.wait_reason or event.get('reason', ''),
            'resume_condition': event.get('resume_condition', '') or work.wait_reason,
            'condition_refs': event.get('condition_refs', [])}


def reconcile_material_inputs(store, evidence, ids, task_id, *, reason):
    from plumb.kernel.product_material_admission import bind_product_material_inputs
    from plumb.kernel.work_replacement import replacements

    task = store.load_task(task_id)
    if task is None or task.record.status != 'running':
        return ()
    replaced = replacements(store, task_id)
    active = {row.record.work_order_id for row in store.list_inflight_sessions()}
    rearmed = []
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if (work.status not in ('blocked', 'waiting') or work.waiting_for not in MATERIAL_WAITS
                or work.attempts or work.work_order_id in replaced or work.work_order_id in active):
            continue
        if evidence is None and work.waiting_for != INFLIGHT_STATIC_WAIT:
            continue
        bound = bind_product_material_inputs(store, evidence, ids, stored)
        if bound is None:
            continue
        pending = replace(bound, status='pending', waiting_for='', wait_reason='', wait_generation=None)
        store.save_work_order(Stored(pending, stored.revision))
        store.append_event(ids.mint('evt'), {'kind': 'material_inputs_rearmed', 'task_id': task_id,
            'work_order_id': work.work_order_id, 'reason': reason, 'simulation': True})
        rearmed.append(work.work_order_id)
    return tuple(rearmed)


def reconcile_on_static_producer_exit(store, evidence, ids, work, *, reason):
    """Re-evaluate waiting/blocked consumers (e.g. report_writer) whenever a static audit
    producer leaves PENDING/RUNNING via any terminal or blocked/cancelled/waiting state."""
    from plumb.kernel.port_bus import is_static_candidate_producer

    if work is None or work.exit_review_for or not is_static_candidate_producer(work.expert_id):
        return ()
    if work.status in ('pending', 'running'):
        return ()
    return reconcile_material_inputs(store, evidence, ids, work.task_id, reason=reason)
