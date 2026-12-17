"""Hold shared consumers before an admitted environment change, through repair settlement."""

import json
from pathlib import PurePath

from plumb.contracts.host_tools import grant_for
from plumb.kernel.environment_responsibility import bindings, node_identity
from plumb.kernel.effective_tags import (
    PUBLIC_INTELLIGENCE_ONLY, STATIC_MATERIAL_DEPENDENT,
    effective_tags_for, is_environment_changing, runtime_environment_sensitive,
)
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.repair_admission import current_routes, delegated_repair_reason
from plumb.kernel.research_contract import enabled
from plumb.kernel.review_scope import local_evidence_review
from plumb.service.lab_effects import (
    PARALLEL_READ_SIDE_CLASSIFICATIONS, fixed_read_plan, operation_effect, run_effect,
)

HELD = 'environment_change_held'
RELEASED = 'environment_change_released'
FIXED_OBSERVATIONS = frozenset(('plumb_session_read', 'plumb_observations', 'plumb_lab_read',
    'plumb_lab_inspect', 'plumb_lab_observe', 'plumb_lab_verify', 'plumb_environment_record',
    'plumb_artifact_submit', 'plumb_artifact_submit_batch'))
CHANGING_TOOLS = frozenset(('plumb_lab_run', 'plumb_lab_prepare', 'plumb_lab_upload',
                            'plumb_prerequisite_execute', 'plumb_prerequisite_request'))
PARALLEL_SAFE_OPERATIONS = frozenset(('inspect', 'read', 'material'))
PARALLEL_SAFE_CLASSIFICATIONS = PARALLEL_READ_SIDE_CLASSIFICATIONS
_STOPPING_OR_TERMINAL_TASK_STATUSES = frozenset((
    'cancelling', 'cancelled', 'pausing', 'paused',
    'completed', 'failed', 'budget_exhausted', 'blocked',
))
_TERMINAL_TASK_STATUSES = frozenset((
    'completed', 'cancelled', 'failed', 'budget_exhausted', 'blocked',
))


class ActionAdmissionError(ValueError):
    def __init__(self, cause):
        super().__init__(cause['reason'])
        self.cause = cause


def _refusal(code, reason, *, owner='host_coordinator', retryable=False, **refs):
    return {'code': code, 'owner': owner, 'reason': reason,
            'retryable': retryable, 'condition_refs': refs}


def active_holds(store):
    # Holds protect shared nodes across Tasks; filter their kinds, never their owner Task.
    events = store._repo.list_collection('events', kinds=(HELD, RELEASED))
    if not events:
        return []
    released = {row['hold_id'] for _, row, _ in events if row['kind'] == RELEASED}
    return [row for _, row, _ in events if row['kind'] == HELD and row['hold_id'] not in released]


def repair_hold_reason(store, work, *, remote_action=False):
    refusal = repair_hold_refusal(store, work, remote_action=remote_action)
    return refusal['reason'] if refusal else ''


def _parallel_environment_safe(work):
    tags = set(effective_tags_for(work)) | set(getattr(work, 'effective_tags', ()) or ())
    if runtime_environment_sensitive(work):
        return False
    # Static audit work should run beside a shared hold. Source reads and the bounded
    # lab process are already host-proven read-side actions; they cannot invalidate the
    # target environment, and they must not cancel one another on a shared node.
    return STATIC_MATERIAL_DEPENDENT in tags or PUBLIC_INTELLIGENCE_ONLY in tags


def _hold_consumer_conflicts(store, work):
    return runtime_environment_sensitive(work) or (
        not _parallel_environment_safe(work) and not _local_consumer(store, work)
    )


def repair_hold_refusal(store, work, *, remote_action=False):
    if not remote_action and _local_consumer(store, work):
        return None
    if _parallel_environment_safe(work):
        return None
    node = node_identity(store, work.task_id)
    for hold in active_holds(store):
        if not _same_resource(hold['node'], node) or (hold['task_id'], hold['work_order_id']) == (work.task_id, work.work_order_id):
            continue
        return _refusal('shared_environment_hold',
            '共享环境正在由已授权负责人调查变更；本工单等待原动作清理和环境复核。',
            retryable=True, hold_id=hold['hold_id'])
    return None


def repair_session_held(store, task_id, session_id, *, session=None):
    holds = active_holds(store)
    if not holds:
        return False
    if session is None:
        loaded_session = store.load_session(session_id)
        session_record = loaded_session.record if loaded_session else None
    else:
        session_record = session.record if hasattr(session, 'record') else session
    if not session_record or session_record.task_id != task_id:
        return False
    work_order_id = session_record.work_order_id
    peer_holds = [hold for hold in holds
                  if (hold['task_id'], hold['work_order_id']) != (task_id, work_order_id)]
    if not peer_holds:
        return False
    work = store.load_work_order(work_order_id)
    if not work or work.record.task_id != task_id:
        return False
    # An owner's own hold is not a reason to cancel its own recovery work. Historical
    # settlement obligations stay frozen, but they are bound to the original affected session;
    # an extractor/public-intelligence consumer only waits when it was explicitly recorded
    # as affected. Other work uses the conservative runtime/shared-node conflict check.
    for hold in peer_holds:
        if any(consumer['session_id'] == session_id and consumer['task_id'] == task_id
               for consumer in hold['affected_consumers']):
            return True
    if _parallel_environment_safe(work.record) or not _hold_consumer_conflicts(store, work.record):
        return False
    node = node_identity(store, task_id)
    if node is None:
        return False
    return any(_same_resource(node, hold['node']) for hold in peer_holds)


def hold_wait_has_activity(store, work):
    refusal = repair_hold_refusal(store, work)
    if refusal is None:
        return False
    hold = next((row for row in active_holds(store)
                 if row['hold_id'] == refusal['condition_refs']['hold_id']), None)
    if hold is None:
        return False  # Another coordinator released it after the admission read.
    return any(hold_activity(store, hold).values())


def hold_activity(store, hold):
    """The same concrete wake sources feed the scheduler and its read-only explanation."""
    owners = {(hold['task_id'], hold['work_order_id'])}
    owners.update((row['task_id'], row['work_order_id']) for row in hold['affected_consumers'])
    inflight = [row.record for row in store.list_inflight_sessions()]
    resource = [hold['node']['host'], hold['node']['port']]
    sessions = {row.session_id for row in inflight}
    return {'session_ids': sorted(row.session_id for row in inflight
                                  if (row.task_id, row.work_order_id) in owners),
            'operation_ids': sorted(
                key for key, row, _ in store._repo.list_collection('lab_operations', status='running')
                if row.get('resource') == resource and row.get('status') == 'running'
                and row.get('session_id') in sessions)}


def _local_consumer(store, work):
    from plumb.kernel.lab_admission import local_correction
    from plumb.kernel.limited_report import request_for_work

    correction = local_correction(store, work) and all(
        row.record.repair_of_session_id for row in store.list_inflight_sessions()
        if (row.record.task_id, row.record.work_order_id) == (work.task_id, work.work_order_id))
    if not (local_evidence_review(store, work) or request_for_work(store, work) or correction
            or _frozen_local_consumer(store, work)):
        return False
    node = node_identity(store, work.task_id)
    resource = [node['host'], node['port']] if node else None
    # A local continuation never erases an older owned remote cleanup obligation.
    operations = store._repo.list_collection('lab_operations', task_id=work.task_id,
                                             work_order_id=work.work_order_id)
    return not any(row.get('resource') == resource
                   and (row.get('status') == 'running' or row.get('cleanup_confirmed') is not True)
                   for _, row, _ in operations)


def _frozen_local_consumer(store, work):
    if work.research_stage != 'lab:static':
        return False
    if work.inputs and not work.material_requirements:
        return True
    if (grant_for(store, work.task_id) or {}).get('remote_target'):
        return False
    roots = [PurePath(path) for path in work.targets]
    return bool(work.material_requirements and roots and all(
        row.get('access') == 'direct' and all(any(PurePath(path).is_relative_to(root) for root in roots)
                                             for path in row['source_scope'])
        for row in work.material_requirements))



def _same_resource(left, right):
    return bool(left and right and (left['host'], left['port']) == (right['host'], right['port']))


def prepare_repair_action(store, ids, work, name, args, call_id, *, session_id,
                          fixed_diagnostic=False, effect=None):
    refusal = prepare_repair_refusal(store, ids, work, name, args, call_id,
                                    session_id=session_id, fixed_diagnostic=fixed_diagnostic,
                                    effect=effect)
    return refusal['reason'] if refusal else ''


def prepare_repair_refusal(store, ids, work, name, args, call_id, *, session_id,
                           fixed_diagnostic=False, effect=None):
    """Call in a transaction which commits even when the returned reason is nonempty."""
    if not enabled(store, work.task_id):
        return None
    if node_identity(store, work.task_id) is None:
        return None
    from plumb.service.environment_hold_settlement import reconcile_holds

    reconcile_holds(store, ids, work.task_id)
    if refusal := repair_action_refusal(store, work, name, args, call_id, session_id=session_id,
                                        require_hold=False, fixed_diagnostic=fixed_diagnostic,
                                        effect=effect):
        return refusal
    if not _requires_environment_hold(store, work, name, args,
                                      fixed_diagnostic=fixed_diagnostic, effect=effect):
        return None
    node = node_identity(store, work.task_id)
    for peer_hold in active_holds(store):
        if (_same_resource(peer_hold['node'], node)
                and (peer_hold['task_id'], peer_hold['work_order_id'])
                    != (work.task_id, work.work_order_id)):
            return _refusal('shared_environment_hold',
                '共享环境正在由已授权负责人调查变更；本工单等待原动作清理和环境复核。',
                retryable=True, hold_id=peer_hold['hold_id'])
    hold = _own_hold(store, work)
    if hold is None:
        hold = _hold(store, ids, work, name, args, call_id, session_id)
    return _consumer_cleanup_refusal(store, hold)


def repair_action_problem(store, work, name, args, call_id='', *, session_id='', require_hold=True,
                          fixed_diagnostic=False, effect=None):
    refusal = repair_action_refusal(store, work, name, args, call_id, session_id=session_id,
                                   require_hold=require_hold, fixed_diagnostic=fixed_diagnostic,
                                   effect=effect)
    return refusal['reason'] if refusal else ''


def repair_action_refusal(store, work, name, args, call_id='', *, session_id='', require_hold=True,
                          fixed_diagnostic=False, effect=None, action_checked=False):
    if not enabled(store, work.task_id):
        return None
    if node_identity(store, work.task_id) is None:
        return None
    remote = name.startswith('plumb_lab_') or name.startswith('plumb_prerequisite_')
    if reason := execution_block_reason(store, work.task_id):
        return _refusal('task_execution_stopped', reason, owner='operator')
    if refusal := repair_hold_refusal(store, work, remote_action=remote):
        return refusal
    owned = [row for row in current_routes(store, work) if not row['live_owner']]
    if not action_checked:
        from plumb.workflow.conductor.impact import action_refusal

        if refusal := action_refusal(store, work, session_id):
            return refusal
    if owned:
        if reason := delegated_repair_reason(store, work):
            return _refusal('special_permit_changed', reason)
        if not _fixed_observation(name, args, fixed_diagnostic=fixed_diagnostic) and not _delegated_action(store, work, name, args):
            return _refusal('delegated_action_denied', '调查许可不授权此动作；提交范围内已委派的精确变更，或交 Lead 扩展方案。')
    if _requires_environment_hold(store, work, name, args,
                                  fixed_diagnostic=fixed_diagnostic, effect=effect) and require_hold:
        hold = _own_hold(store, work)
        if not hold:
            return _refusal('environment_hold_missing', '环境变更须先持久登记消费者 hold 并确认在途动作清理。')
        return _consumer_cleanup_refusal(store, hold)
    return None


def _fixed_observation(name, args, *, fixed_diagnostic=False):
    if fixed_diagnostic and name in ('plumb_prerequisite_request', 'plumb_prerequisite_execute'):
        return True
    if name in FIXED_OBSERVATIONS:
        return True
    if name == 'plumb_lab_run':
        command = args.get('command') if isinstance(args, dict) else None
        return fixed_read_plan(command) is not None or run_effect(command).parallel_read_side
    return False


def _changes_environment(name, args, *, fixed_diagnostic=False, effect=None):
    if getattr(effect, 'parallel_read_side', False):
        return False
    if name in ('plumb_prerequisite_request', 'plumb_prerequisite_execute'):
        if operation_effect(name, args).parallel_read_side:
            return False
    return name in CHANGING_TOOLS and not _fixed_observation(name, args, fixed_diagnostic=fixed_diagnostic)


def _can_hold_environment(store, work, name):
    """Only environment-changing work, delegated repair owners, or explicit lab_prepare may hold."""
    if name == 'plumb_lab_prepare':
        return True
    if is_environment_changing(work):
        return True
    if current_routes(store, work):
        return True
    if any(row.get('source_work_order_id') == work.work_order_id
           for row in bindings(store, work.task_id)):
        return True
    return False


def _requires_environment_hold(store, work, name, args, *, fixed_diagnostic=False, effect=None):
    return (_changes_environment(name, args, fixed_diagnostic=fixed_diagnostic, effect=effect)
            and _can_hold_environment(store, work, name))


def _delegated_action(store, work, name, args):
    active = {row['binding_id']: row for row in bindings(store, work.task_id)}
    own = current_routes(store, work)
    return bool(own and all(any(action['tool'] == name and json.loads(action['arguments_json']) == args
                               for action in active[row['binding_id']]['change_actions']) for row in own))


def _mutating_change_call(row):
    """Classify a persisted tool call for settlement.

    A changing-tool name alone is not proof of target mutation.  If admission persisted a
    read/private/observation effect, it has no target cleanup receipt and must not stall
    release; all other classifications remain conservative cleanup obligations.
    """
    return (row.get('name') in CHANGING_TOOLS
            and (row.get('operation_effect') or {}).get('classification')
                not in PARALLEL_SAFE_CLASSIFICATIONS)


def _own_hold(store, work):
    return next((row for row in active_holds(store)
                 if (row['task_id'], row['work_order_id']) == (work.task_id, work.work_order_id)), None)


def _hold(store, ids, work, name, args, call_id, session_id):
    node = node_identity(store, work.task_id)
    affected = []
    for stored in store.list_inflight_sessions():
        session = stored.record
        if session.role != 'expert' or session.work_order_id == work.work_order_id:
            continue
        consumer = store.load_work_order(session.work_order_id).record
        if (_hold_consumer_conflicts(store, consumer)
                and not _local_consumer(store, consumer)
                and _same_resource(node_identity(store, session.task_id), node)):
            affected.append({'task_id': session.task_id, 'work_order_id': session.work_order_id,
                             'session_id': session.session_id})
    own = current_routes(store, work)
    hold = {'kind': HELD, 'task_id': work.task_id, 'work_order_id': work.work_order_id,
            'session_id': session_id, 'call_id': call_id, 'hold_id': ids.mint('environment-hold'),
            'node': node, 'tool': name, 'arguments': args, 'affected_consumers': affected,
            'route_ids': [row['route_id'] for row in own], 'simulation': True}
    store.append_event(ids.mint('evt'), hold)
    return hold


def _consumer_cleanup_reason(store, hold):
    refusal = _consumer_cleanup_refusal(store, hold)
    return refusal['reason'] if refusal else ''


def _healthy_parallel_operation(store, row):
    """Return True iff ``row`` is an active read-only/SFTP/session-private operation."""
    from plumb.kernel.operation_lifecycle import stopping_cause
    from plumb.kernel.runtime_failures import execution_failures

    if row.get('status') != 'running':
        return False
    effect = row.get('operation_effect')
    classification = effect.get('classification') if isinstance(effect, dict) else None
    if (row.get('operation') not in PARALLEL_SAFE_OPERATIONS
            and classification not in PARALLEL_SAFE_CLASSIFICATIONS):
        return False
    task_id = row.get('task_id')
    if not task_id:
        return False
    task_stored = store.load_task(task_id)
    if task_stored is None:
        return False
    task = task_stored.record
    if task.status in _STOPPING_OR_TERMINAL_TASK_STATUSES or stopping_cause(store, task) is not None:
        return False
    session_id = row.get('session_id')
    if not session_id:
        return row.get('operation') in PARALLEL_SAFE_OPERATIONS or task.status == 'running'
    session_stored = store.load_session(session_id)
    if (session_stored is None or session_stored.record.task_id != task_id
            or session_stored.record.status != 'running'):
        return False
    if any(failure.get('session_id') == session_id
           and failure.get('retry_state') not in ('resolved', 'superseded')
           for failure in execution_failures(store, task_id)):
        return False
    return True


def _consumer_cleanup_refusal(store, hold):
    for consumer in hold['affected_consumers']:
        loaded = store.load_session(consumer['session_id'])
        if loaded is not None and loaded.record.status == 'running':
            return _refusal('consumer_cleanup_pending', '环境变更已登记；等待受影响消费者取消并提交清理回执。',
                            retryable=True, hold_id=hold['hold_id'])
    resource = [hold['node']['host'], hold['node']['port']]
    operations = [row for _, row, _ in store._repo.list_collection('lab_operations', cleanup_confirmed=False)
                  if row.get('resource') == resource and row.get('work_order_id') != hold['work_order_id']]
    if any(row.get('cleanup_confirmed') is not True
           and not _healthy_parallel_operation(store, row)
           for row in operations):
        return _refusal('consumer_cleanup_pending', '共享节点仍有清理未知的动作；保留原动作归属，禁止新变更。',
                        retryable=True, hold_id=hold['hold_id'])
    return None


def record_change_admission(store, ids, work, name, args, call_id, *, session_id,
                             fixed_diagnostic=False, effect=None):
    """Call after preinvoke checks while the original readonly/private resource is held."""
    if not enabled(store, work.task_id) or not _requires_environment_hold(
            store, work, name, args, fixed_diagnostic=fixed_diagnostic, effect=effect):
        return
    hold = _own_hold(store, work)
    if hold is None:
        return
    current = [row for row in store.list_events(work.task_id, kinds=('environment_change_admitted',))
               if row.get('kind') == 'environment_change_admitted'
               and row['session_id'] == session_id and row['call_id'] == call_id]
    if current:
        if current[0]['tool'] != name or current[0]['arguments'] != args:
            raise ValueError('Environment change call identity cannot change its action.')
        return
    own = current_routes(store, work)
    store.append_event(ids.mint('evt'), {
        'kind': 'environment_change_admitted', 'task_id': work.task_id,
        'work_order_id': work.work_order_id, 'session_id': session_id, 'call_id': call_id,
        'hold_id': hold['hold_id'], 'binding_ids': sorted({row['binding_id'] for row in own}),
        'route_ids': [row['route_id'] for row in own], 'tool': name, 'arguments': args,
        'resource_acquired': True, 'simulation': True})


def release_completed_call_hold(store, ids, task_id, call_id):
    """Release an owned hold as soon as its mutating call completes with confirmed cleanup.

    Eliminates 33–90 minute session-lifetime zombie holds while preserving strict cleanup
    safety: any still-running or unconfirmed mutating call or external action retains the hold.
    """
    if not call_id:
        return []
    released = []
    for hold in active_holds(store):
        if hold['task_id'] != task_id:
            continue
        if not _hold_matches_call(store, hold, call_id):
            continue
        if any((loaded := store.load_session(consumer['session_id'])) is not None
               and loaded.record.status == 'running'
               for consumer in hold.get('affected_consumers', ())):
            continue
        if not _operation_level_cleanup_confirmed(store, hold):
            continue
        store.append_event(ids.mint('evt'), {
            **hold,
            'kind': RELEASED,
            'reason_code': 'operation_call_settled',
            'released_call_id': call_id,
            'reason': 'operation_call_settled: Environment-changing tool call finished with '
                      'confirmed cleanup and no inflight mutating calls remain.',
        })
        released.append(hold['hold_id'])
    return released


def _hold_matches_call(store, hold, call_id):
    task_id, work_id = hold['task_id'], hold['work_order_id']
    calls = [row for _, row, _ in store._repo.list_collection(
                 'host_tool_calls', task_id=task_id, work_order_id=work_id)
             if row.get('work_order_id') == work_id and row.get('call_id') == call_id]
    if not any(row.get('status') == 'finished' and _call_cleanup_confirmed(store, row) for row in calls):
        return False
    if hold.get('call_id') == call_id:
        return True
    if any(row.get('kind') == 'environment_change_admitted'
           and row.get('hold_id') == hold['hold_id']
           and row.get('call_id') == call_id
           for row in store.list_events(task_id, kinds=('environment_change_admitted',))):
        return True
    return any(_mutating_change_call(row) for row in calls)


def _operation_level_cleanup_confirmed(store, hold):
    """Confirm all mutating calls and owned external actions under ``hold`` have settled."""
    task_id, work_id = hold['task_id'], hold['work_order_id']
    sessions = [row for _, row, _ in store._repo.list_collection(
                    'sessions', task_id=task_id, work_order_id=work_id)
                if row['work_order_id'] == work_id]
    session_ids = {row['session_id'] for row in sessions}
    lab_rows = store._repo.list_collection('lab_operations', task_id=task_id, cleanup_confirmed=False)
    app_rows = store._repo.list_collection('application_resources', task_id=task_id)
    for rows in (lab_rows, app_rows):
        owned = [row for _, row, _ in rows
                 if row.get('work_order_id') == work_id or row.get('session_id') in session_ids]
        if any(row.get('cleanup_confirmed') is not True
               and not _healthy_parallel_operation(store, row)
               for row in owned):
            return False
    calls = [row for _, row, _ in store._repo.list_collection(
                 'host_tool_calls', task_id=task_id, work_order_id=work_id)
             if row.get('work_order_id') == work_id]
    mutating_calls = [row for row in calls if _mutating_change_call(row)]
    if any(row.get('status') != 'finished' for row in mutating_calls):
        return False
    if any(not _call_cleanup_confirmed(store, row) for row in mutating_calls):
        return False
    admitted = [row for row in store.list_events(task_id, kinds=('environment_change_admitted',))
                if row.get('kind') == 'environment_change_admitted' and row['hold_id'] == hold['hold_id']]
    for action in admitted:
        call = next((row for row in calls if (row['session_id'], row['call_id']) ==
                     (action['session_id'], action['call_id'])), None)
        if call is None or (_mutating_change_call(call)
                            and not _call_cleanup_confirmed(store, call)):
            return False
    return True


def release_finished_holds(store, ids, task_id):
    for hold in active_holds(store):
        if hold['task_id'] != task_id:
            continue
        loaded_task = store.load_task(task_id)
        if loaded_task is None:
            continue
        task = loaded_task.record
        loaded_work = store.load_work_order(hold['work_order_id'])
        work = loaded_work.record if loaded_work else None
        stopped = any(d.get('by') == 'operator' and d.get('disposition') == 'stopped'
                      for d in store.list_decisions(task_id))
        # Paused owners use the paused-hold settlement checks in reconcile_paused_holds.
        # Once the task itself is terminal or operator-stopped, a leftover paused work label
        # must not retain the hold forever.
        if task.status in ('paused', 'pausing'):
            continue
        if work is not None and work.status == 'paused' and task.status not in _TERMINAL_TASK_STATUSES and not stopped:
            continue
        # A hold protects a live owner, not an unresolved work-order label.  After a
        # session is blocked/finished, its work order can remain ``waiting`` while a
        # successor repair work order is materialized.  ``_owner_cleanup_confirmed``
        # already proves that no owner session is running and every remote action has
        # acknowledged cleanup, so retaining the hold here would deadlock the successor.
        if not _owner_cleanup_confirmed(store, hold):
            continue
        store.append_event(ids.mint('evt'), {**hold, 'kind': RELEASED,
            'reason': 'Owner settled and all known external actions have confirmed cleanup; current facts still apply.'})


def _owner_cleanup_confirmed(store, hold):
    task_id, work_id = hold['task_id'], hold['work_order_id']
    sessions = [row for _, row, _ in store._repo.list_collection(
                    'sessions', task_id=task_id, work_order_id=work_id)
                if row['work_order_id'] == work_id]
    if any(row['status'] == 'running' for row in sessions):
        return False
    session_ids = {row['session_id'] for row in sessions}
    lab_rows = store._repo.list_collection('lab_operations', task_id=task_id, cleanup_confirmed=False)
    app_rows = store._repo.list_collection('application_resources', task_id=task_id)
    for rows in (lab_rows, app_rows):
        owned = [row for _, row, _ in rows
                 if row.get('work_order_id') == work_id or row.get('session_id') in session_ids]
        if any(row.get('cleanup_confirmed') is not True for row in owned):
            return False
    calls = [row for _, row, _ in store._repo.list_collection(
                 'host_tool_calls', task_id=task_id, work_order_id=work_id)
             if row.get('work_order_id') == work_id]
    mutating_calls = [row for row in calls if _mutating_change_call(row)]
    if any(row['status'] != 'finished' for row in mutating_calls):
        return False
    admitted = [row for row in store.list_events(task_id, kinds=('environment_change_admitted',))
                if row.get('kind') == 'environment_change_admitted' and row['hold_id'] == hold['hold_id']]
    # A hold is persisted before submission. Once invocation was admitted, a missing
    # operation/host receipt is uncertainty, not evidence that no process was started.
    for action in admitted:
        call = next((row for row in calls if (row['session_id'], row['call_id']) ==
                     (action['session_id'], action['call_id'])), None)
        if call is None or (_mutating_change_call(call)
                            and not _call_cleanup_confirmed(store, call)):
            return False
    return True


_PRE_EXECUTION_VALIDATION_ERROR_PREFIXES = (
    'Remote path must be absolute and must not traverse parents.',
    'cleanup_paths must be an array of nonempty path strings without NUL bytes.',
    'Lab command must be nonempty text without NUL bytes.',
    'execution_timeout_s must be ',
    'plumb_lab_run arguments must be an object.',
)


def _is_pre_execution_validation_failure(call, result):
    if call.get('status') != 'finished' or result.get('status') != 'failed':
        return False
    if call.get('observed_at') is not None:
        return False
    raw_result = call.get('raw_result') or {}
    if result.get('operation_id') or raw_result.get('operation_id'):
        return False
    err = str(result.get('error') or '')
    return any(err.startswith(prefix) for prefix in _PRE_EXECUTION_VALIDATION_ERROR_PREFIXES)


def _call_cleanup_confirmed(store, call):
    # The original host-tool reply is one settlement point, not the only one. An interruption can
    # leave ``cleanup_confirmed=false`` in that reply while the durable lab operation is later
    # reconciled to ``recovered`` with an explicit cleanup receipt. Requiring only the stale reply
    # would retain a proven-finished hold forever and deadlock the successor recovery work order.
    result = call.get('result') or {}
    if result.get('cleanup_confirmed') is True:
        return True
    if 'invoked_at' in call and call['invoked_at'] is None:
        return True
    if call.get('remote_call_started') is False or result.get('remote_call_started') is False:
        return True
    if _is_pre_execution_validation_failure(call, result):
        return True
    prerequisite = result.get('prerequisite') or {}
    operation_ids = []
    if result.get('operation_id'):
        operation_ids.append(result['operation_id'])
    raw_result = call.get('raw_result') or {}
    if raw_result.get('operation_id') and raw_result['operation_id'] not in operation_ids:
        operation_ids.append(raw_result['operation_id'])
    for identifier in prerequisite.get('operation_ids') or ():
        if identifier not in operation_ids:
            operation_ids.append(identifier)
    if prerequisite.get('shared_operation_id') and prerequisite['shared_operation_id'] not in operation_ids:
        operation_ids.append(prerequisite['shared_operation_id'])
    return any(_operation_cleanup_confirmed(store, identifier) for identifier in operation_ids)


def _operation_cleanup_confirmed(store, operation_id):
    stored = store._repo.load('lab_operations', operation_id)
    if not stored:
        return False
    operation = stored[0]
    return (operation.get('cleanup_confirmed') is True
            and operation.get('status') in ('succeeded', 'recovered', 'failed', 'cancelled'))


def should_invalidate_environment_on_control(
    store,
    task_id: str,
    *,
    include_uncleaned_ops: bool = True,
) -> bool:
    """Return True only when pause/takeover interrupts an environment-mutating or uncleaned action.

    Protects an already verified ``ready`` target environment when only a Lead planning turn or
    read-only/isolated session was stopped with confirmed cleanup.
    """
    from plumb.contracts.environment import environment_for
    from plumb.contracts.io_registry import PortType
    from plumb.kernel.effective_tags import ENVIRONMENT_CHANGING_EXPERTS
    from plumb.kernel.port_bus import list_packets

    env_state = environment_for(store, task_id)
    env_ready = bool(env_state and env_state.get('status') == 'ready') or bool(
        list_packets(store, task_id, port_type=PortType.RUNTIME_ENV_STATE)
    )
    if not env_ready:
        return True

    for stored_sess in store.list_inflight_sessions():
        sess = stored_sess.record
        if sess.task_id != task_id or sess.role != 'expert':
            continue
        wo_stored = store.load_work_order(sess.work_order_id)
        if wo_stored is None:
            continue
        work = wo_stored.record
        if is_environment_changing(work) or work.expert_id in ENVIRONMENT_CHANGING_EXPERTS:
            return True

    if any(h.get('task_id') == task_id for h in active_holds(store)):
        return True

    if include_uncleaned_ops:
        for _key, row, _rev in store._repo.list_collection('application_resources', task_id=task_id):
            if row.get('cleanup_confirmed') is not True:
                return True
        for _key, row, _rev in store._repo.list_collection(
                'lab_operations', task_id=task_id, cleanup_confirmed=False):
            if row.get('cleanup_confirmed') is not True:
                return True

    return False
