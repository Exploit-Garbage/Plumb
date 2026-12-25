"""Single-expert debug runs over the normal kernel session and Delivery gates."""

from plumb.contracts.authorization import Authorization, SIMULATION_ONLY
from plumb.contracts.budget import Budget
from plumb.kernel import statuses
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.records import (
    ACCEPTANCE_SCOPE_DELIVERY_REPAIR, ACCEPTANCE_SCOPE_RESEARCH, WorkOrder,
)
from plumb.kernel.store import Stored
from plumb.kernel.taskpack_builder import find_expert_entry
from plumb.service.scheduler import task_dispatch_lock


def start(service, *, expert_id, prompt, scope, read_roots=(), from_task=None, from_expert=None,
          lab_observation=None, assigned_baselines=(), delivery_repair=False):
    """Create one authorized task and one explicitly selected expert work order."""
    if not isinstance(expert_id, str) or not expert_id.strip():
        raise ValueError('Expert id must not be empty.')
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError('Prompt must not be empty.')
    report = service._kernel.mount_report()
    find_expert_entry(report, expert_id)
    if (from_task is None) != (from_expert is None):
        raise ValueError('--from-task and --from-expert must be provided together.')
    if delivery_repair and from_task is None:
        raise ValueError('Delivery repair requires --from-task and --from-expert '
                         'so the host can freeze an authoritative source snapshot.')
    source_refs, source_context = (), None
    if from_task is not None:
        source = service._require_task(from_task).record
        if source.product_id != service._kernel._product_id:
            raise ValueError('Accepted debug inputs must belong to the current product.')
    task_id = service._ids.mint('task')
    authorization = Authorization(
        task_id=task_id, scope=scope, budget=Budget.unbounded(),
        mode=SIMULATION_ONLY, read_roots=read_roots,
        lab_observation=lab_observation,
    )
    service._start_authorized(authorization, prompt)
    if from_task is not None:
        from plumb.service.accepted_inputs import copy_delivery

        source_refs, source_context = copy_delivery(
            service._store, service._evidence, service._ids,
            source_task_id=from_task, target_task_id=task_id, expert_id=from_expert,
        )
    work = _work(service, authorization, prompt, expert_id, source_refs, source_context,
                 assigned_baselines=assigned_baselines, delivery_repair=delivery_repair)
    _record_work(service, work, source_context)
    return {
        **service.status(task_id), 'debug': True, 'expert_id': expert_id,
        'work_order_id': work.work_order_id, 'input_refs': list(source_refs),
    }


def _work(service, authorization, prompt, expert_id, source_refs, source_context, *,
          assigned_baselines, delivery_repair):
    work = WorkOrder(
        work_order_id=service._ids.mint('wo'), task_id=authorization.task_id, goal=prompt,
        # delivery/v3 freezes per-session criterion IDs from WorkOrder.acceptance.
        # A normal ad-hoc debug run has no Lead to freeze criteria, so its explicit
        # instruction is the single source criterion.  Without it every normal debug
        # Delivery would be structurally unauditable under kernel audit acceptance.
        acceptance=REPAIR_ACCEPTANCE if delivery_repair else (prompt,),
        expert_id=expert_id, operation='research', inputs=source_refs,
        targets=authorization.read_roots,
        input_media=tuple(sorted((source_context or {}).get('input_media', {}).items())),
        # An ad-hoc debug run is an ordinary Delivery.  A non-empty research_stage would
        # activate the fixed-input source-research contract and hide accepted task context.
        research_stage='',
        artifact_contract=_artifact_contract(source_context, assigned_baselines,
                                               delivery_repair=delivery_repair),
        acceptance_scope=ACCEPTANCE_SCOPE_DELIVERY_REPAIR if delivery_repair else ACCEPTANCE_SCOPE_RESEARCH,
    )
    return work



def _artifact_contract(source_context, assigned_baselines, *, delivery_repair):
    contract = {'static_audit': {
        'assigned_baseline_identities': _assigned_baseline_objects(assigned_baselines),
    }}
    if delivery_repair:
        snapshot = (source_context or {}).get('repair_source_snapshot')
        if not isinstance(snapshot, dict):
            raise ValueError('Delivery repair has no host source snapshot.')
        contract['delivery_repair_source'] = snapshot
    return contract

REPAIR_ACCEPTANCE = (
    'The repaired delivery contains exactly the host-fixed source artifact set.',
    'Content outside the allowed repair scope remains identical to the host source snapshot.',
    'The specified repaired content and metadata satisfy the repair contract.',
)


def _record_work(service, work, source_context):
    with service._store.transaction() as store:
        store.create_work_order(work)
        store.append_event(service._ids.mint('evt'), {
            'kind': 'debug_expert_started', 'task_id': work.task_id,
            'work_order_id': work.work_order_id, 'expert_id': work.expert_id,
            'prompt': work.goal, 'simulation': True,
        })
        store.append_decision(service._ids.mint('dec'), {
            'by': 'operator', 'task_id': work.task_id, 'work_order_id': work.work_order_id,
            'disposition': 'debug_expert_started', 'expert_id': work.expert_id,
        })
        if source_context:
            store.append_event(service._ids.mint('evt'), {
                'kind': 'debug_expert_inputs_bound', 'task_id': work.task_id,
                'work_order_id': work.work_order_id, **source_context, 'simulation': True,
            })


def run(service, task_id):
    """Drain only the debug task's explicit work order; the Conductor is never called."""
    service._require_task(task_id)
    if not any(event.get('kind') == 'debug_expert_started'
               for event in service._store.list_events(task_id, kinds=('debug_expert_started',))):
        raise ValueError('Task was not created through the single-expert debug entrypoint.')
    with task_dispatch_lock(service._store, task_id):
        if service._store.load_task(task_id).record.status == statuses.RUNNING:
            service.reset_provider_quota_circuit()
        while True:
            result = service._kernel.run_round(task_id, prepare_environment=False)
            if execution_block_reason(service._store, task_id):
                break
            pending = service._store.list_pending_work_orders(task_id)
            if not pending and not service._kernel.has_active(task_id):
                break
            if pending and not service._kernel.has_active(task_id) and not result.dispatched:
                raise RuntimeError('Debug expert work is waiting for an unresolved prerequisite.')
        _finish_task(service, task_id)
    return service.report(task_id)


def _finish_task(service, task_id):
    with service._store.transaction() as store:
        task = store.load_task(task_id)
        works = store.list_work_orders(task_id)
        if task.record.status != statuses.RUNNING or not works:
            return

        # A blocked work order with an explicit replacement has been superseded.
        # Keep the historical row for audit, but do not let it decide the final
        # task status after its successor has reached a terminal outcome.
        replaced_ids = {row.record.replacement_of for row in works if row.record.replacement_of}
        active_works = [row for row in works
                        if row.record.work_order_id not in replaced_ids]
        if any(row.record.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING)
               for row in active_works):
            return
        status = (statuses.COMPLETED
                  if all(row.record.status == statuses.COMPLETED for row in active_works)
                  else statuses.BLOCKED)
        store.save_task(Stored(task.record.with_status(status), task.revision))


def _assigned_baseline_objects(assigned_baselines):
    """Normalize operator-declared split/repair studies to unioned full-baseline scope."""
    objects = []
    for value in assigned_baselines:
        if isinstance(value, dict):
            key, identifier = value.get('key'), value.get('identifier')
        elif isinstance(value, str) and '|' in value:
            key, _, identifier = value.partition('|')
        else:
            raise ValueError(
                '--assigned-baseline requires a JSON {"key":"...","identifier":"..."} '
                'or joined "key|identifier" value.')
        if not isinstance(key, str) or not key.strip() or not isinstance(identifier, str) or not identifier.strip():
            raise ValueError('An assigned baseline key and identifier must both be nonempty.')
        objects.append({'key': key.strip(), 'identifier': identifier.strip()})
    return objects
