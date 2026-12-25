"""Keep known node cleanup dependencies ahead of new expert ownership."""

from dataclasses import replace

from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.contracts.prerequisite import COLLECTION, PHASE
from plumb.kernel import statuses
from plumb.kernel.lab_blockers import blocker_summary, cleanup_dependency_blockers
from plumb.kernel.review_scope import assigned_evidence_review
from plumb.kernel.store import Stored


NODE_PHASES = frozenset({'deployment', 'compatibility', 'material_preparation', 'identification'})


def admission_blockers(store, task_id):
    return cleanup_dependency_blockers(store, task_id)


def needs_node(store, work):
    from plumb.contracts.deployment_policy import is_deployment_execution_work

    if (assigned_evidence_review(store, work) or work.operation == 'execute_fixture'
            or local_correction(store, work)):
        return False
    if work.research_stage == PHASE or work.research_stage.startswith('lab:dynamic'):
        return True
    if is_deployment_execution_work(work):
        return True
    parts = work.research_stage.split(':')
    if parts[:2] == ['lab', 'environment'] and len(parts) > 2 and parts[2] in NODE_PHASES:
        return True
    return any(_remote_requirement(store, requirement) for requirement in work.material_requirements
               if requirement['request_id'])


def local_correction(store, work):
    return any(row['state'] in ('pending', 'running') for _, row, _ in
               store._repo.list_collection('delivery_formats', work_order_id=work.work_order_id))


def _remote_requirement(store, requirement):
    from plumb.kernel.prerequisites import current

    request = store._repo.load(COLLECTION, requirement['request_id'])[0]
    if request['status'] != 'satisfied' or not current(store, request):
        return True
    if requirement['representation'] == 'observation':
        return False
    # Derived text is already stored locally. A remote path receipt alone still needs the node.
    readable = [fact for fact in request['capabilities']
                if fact['representation'] == requirement['representation'] and fact.get('readable_text')
                and (fact['source_scope'] in requirement['source_scope']
                     or fact.get('path') in requirement['source_scope'])]
    scopes = {path for fact in readable for path in (fact['source_scope'], fact.get('path'))}
    coverage = {item for fact in readable for item in fact['coverage']}
    return not set(requirement['source_scope']) <= scopes or not set(requirement['coverage']) <= coverage


def local_work_available(store, task_id):
    return any(dispatch_ready(store, row.record) and not needs_node(store, row.record)
               for row in store.list_pending_work_orders(task_id))


def record_blockers(store, ids, task_id, rows, *, work_order_id=''):
    prior = [event for event in store.list_events(task_id, kinds=('lab_cleanup_admission_blocked',))
             if event.get('kind') == 'lab_cleanup_admission_blocked'
             and event.get('work_order_id', '') == work_order_id]
    if prior and prior[-1]['blocking_operations'] == rows:
        return
    store.append_event(ids.mint('evt'), {'task_id': task_id,
        'kind': 'lab_cleanup_admission_blocked', 'work_order_id': work_order_id,
        'reason': blocker_summary(rows, store=store), 'blocking_operations': rows,
        'process_started': False, 'turn_start_attempted': False, 'simulation': True})


def hold_node_candidate(store, ids, stored):
    work = stored.record
    if not needs_node(store, work) or not (rows := admission_blockers(store, work.task_id)):
        return False
    reason = blocker_summary(rows, store=store)
    if work.waiting_for != 'lab_cleanup' or work.wait_reason != reason:
        store.save_work_order(Stored(replace(work, waiting_for='lab_cleanup', wait_reason=reason), stored.revision))
    record_blockers(store, ids, work.task_id, rows, work_order_id=work.work_order_id)
    return True


def block_idle_task(store, ids, task_id, *, required=False, evidence=None):
    from plumb.kernel.dialogue_admission import input_wait_reason
    from plumb.kernel.task_blocking import block_task as block

    if store.load_task(task_id).record.status != statuses.RUNNING:
        return ''
    if input_wait_reason(store, task_id):
        return ''
    if any(row.record.task_id == task_id for row in store.list_inflight_sessions()):
        return ''
    held = any(row.record.waiting_for == 'lab_cleanup' for row in store.list_pending_work_orders(task_id))
    if not (required or held) or local_work_available(store, task_id):
        return ''
    rows = admission_blockers(store, task_id)
    if not rows:
        return ''
    reason = blocker_summary(rows, store=store)
    record_blockers(store, ids, task_id, rows)
    from plumb.kernel.limited_report import ensure_request

    if ensure_request(store, ids, evidence, task_id, reason):
        return ''
    block(store, ids, task_id, reason)
    return reason
