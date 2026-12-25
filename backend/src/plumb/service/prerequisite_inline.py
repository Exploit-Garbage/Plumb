"""Keep fixed preparation inside one host resource window, without a model handoff."""

from plumb.contracts.prerequisite import COLLECTION
from plumb.kernel.prerequisites import _wrapper_state, current, terminal_block_reason


def request_inline(service, task_id, work, spec, *, context, call_id, logical_delivery_id='',
                   cancelled=None, on_output=None):
    # HostTools keeps this lock through its outer observation commit. A model/helper turn
    # must not sit between source admission and the fixed operation that consumes it.
    if not context.resource_held:
        raise ValueError('Inline preparation requires the host laboratory resource window.')
    reply = service.request(task_id, work, spec, logical_delivery_id=logical_delivery_id,
                            host_call={'session_id': context.session_id, 'call_id': call_id})
    row = reply['prerequisite']
    if row.get('execution_mode') != 'host' or row['producer_work_order_id']:
        return reply  # Existing helper requests retain their original execution ownership.
    row = service._claim(task_id, work, row['request_id'], host_consumer=True)
    if row['status'] != 'running':
        return service._reply(row)
    result = service._execute_owned(row, context, cancelled, on_output)
    return service._settle(row, result)


def schedule_inline_recovery(service, store, task_id):
    """Explicit, cleanup-confirmed recovery may reconcile an interrupted fixed operation."""
    from dataclasses import replace
    from plumb.kernel import statuses
    from plumb.kernel.store import Stored
    from plumb.kernel.work_replacement import replacements

    from plumb.kernel.external_input import (
        SCOPE_CONTROLLER_CONFIG_OPTIONAL,
        pending_requests,
        work_external_input_scope,
    )

    reopen_candidates: set[str] = set()
    provisioned_ids: set[str] = set()
    pre_wait_scopes: dict[str, dict] = {}
    pending_ext = pending_requests(store, task_id)
    # Snapshot external-input scopes BEFORE refreshing task_capabilities so inferred
    # controller_config_optional waits (missing_controller_tools) remain visible for reopening.
    for wid in pending_ext:
        pre_wait_scopes[wid] = work_external_input_scope(store, task_id, wid)

    grant_row = store._repo.load('lab_authorizations', task_id)
    cap_row = store._repo.load('task_capabilities', task_id)
    node_id = (
        (grant_row[0].get('node') or {}).get('node_id')
        if grant_row and isinstance(grant_row[0], dict)
        else None
    )
    if not node_id and cap_row and isinstance(cap_row[0], dict):
        node_id = (cap_row[0].get('node') or {}).get('node_id')
    tools_now: dict = service.trusted_tools(node_id) if node_id else {}
    if node_id and cap_row and isinstance(cap_row[0], dict):
        current_tools = sorted(tools_now.keys())
        if cap_row[0].get('configured_preparation_tools') != current_tools:
            store._repo.save(
                'task_capabilities',
                task_id,
                {**cap_row[0], 'configured_preparation_tools': current_tools},
                cap_row[1],
            )

    if node_id:
        for identifier, row, revision in store._repo.list_collection(COLLECTION, task_id=task_id):
            if row.get('superseded_by'):
                continue
            if row.get('status') == 'blocked' and row.get('blocker_code') == 'capability_missing':
                if service._missing_trusted_tool(row.get('action_kind'), tools_now) is None:
                    provisioned = {
                        **row,
                        'status': 'stale',
                        'blocker_code': 'capability_provisioned',
                        'resume_condition': '受信任准备工具已在 plumb.json 补齐配置；可显式重建请求或继续原工单。',
                    }
                    store._repo.save(COLLECTION, identifier, provisioned, revision)
                    service._event(store, provisioned)
                    req_id = str(row.get('request_id') or identifier)
                    provisioned_ids.add(req_id)
                    if row.get('consumer_work_order_id'):
                        reopen_candidates.add(row['consumer_work_order_id'])

    inferred_reopen_ids: set[str] = set()
    if node_id and tools_now:
        for wid, scope_info in pre_wait_scopes.items():
            missing_tools = list(scope_info.get('missing_controller_tools') or ())
            if (
                scope_info.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL
                and scope_info.get('inferred_from_unconfigured_tools') is True
                and missing_tools
                and all(t in tools_now for t in missing_tools)
            ):
                inferred_reopen_ids.add(wid)

    if reopen_candidates or provisioned_ids or inferred_reopen_ids:
        rep_map = replacements(store, task_id)

        def _leaf_successor(work_id: str) -> str:
            cur = work_id
            seen: set[str] = set()
            while cur in rep_map and cur not in seen:
                seen.add(cur)
                cur = rep_map[cur]
            return cur

        resolved_candidates: set[str] = {_leaf_successor(cid) for cid in reopen_candidates}
        for wid in inferred_reopen_ids:
            resolved_candidates.add(_leaf_successor(wid))
        for wid, scope_info in pre_wait_scopes.items():
            if (
                scope_info.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL
                and provisioned_ids.intersection(scope_info.get('linked_prerequisite_ids') or ())
            ):
                resolved_candidates.add(_leaf_successor(wid))

        for consumer_id in sorted(resolved_candidates):
            if consumer_id in rep_map:
                continue
            stored_consumer = store.load_work_order(consumer_id)
            if stored_consumer is None:
                continue
            consumer = stored_consumer.record
            if consumer.status in (statuses.COMPLETED, statuses.CANCELLED):
                continue
            if (
                consumer.status == statuses.BLOCKED
                and consumer.waiting_for == 'prerequisite_blocked'
                and not terminal_block_reason(store, consumer)
            ):
                reopened = replace(
                    consumer,
                    status=statuses.PENDING,
                    waiting_for='',
                    wait_reason='',
                    wait_generation=None,
                )
                store.save_work_order(Stored(reopened, stored_consumer.revision))
            elif (
                consumer.status == statuses.WAITING
                and consumer.waiting_for == 'external_input'
                and consumer_id in pending_ext
                and not terminal_block_reason(store, consumer)
            ):
                scope_info = pre_wait_scopes.get(consumer_id) or {}
                linked = list(scope_info.get('linked_prerequisite_ids') or ())
                missing_tools = list(scope_info.get('missing_controller_tools') or ())
                linked_ready = bool(
                    linked
                    and all(
                        pid in provisioned_ids
                        or (
                            (loaded := store._repo.load(COLLECTION, pid)) is not None
                            and isinstance(loaded[0], dict)
                            and loaded[0].get('blocker_code') == 'capability_provisioned'
                        )
                        or (
                            (loaded := store._repo.load(COLLECTION, pid)) is not None
                            and isinstance(loaded[0], dict)
                            and loaded[0].get('status') == 'satisfied'
                        )
                        for pid in linked
                    )
                )
                inferred_ready = bool(
                    scope_info.get('inferred_from_unconfigured_tools') is True
                    and missing_tools
                    and all(t in tools_now for t in missing_tools)
                )
                if (
                    scope_info.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL
                    and (linked_ready or inferred_ready)
                ):
                    pending_row = pending_ext[consumer_id]
                    basis_items = linked or [f'preparation_tools.{t}' for t in missing_tools]
                    store.append_event(service.ids.mint('evt'), {
                        'kind': 'external_input_recheck_requested',
                        'task_id': task_id,
                        'work_order_id': consumer_id,
                        'request_id': pending_row['request_id'],
                        'basis_kind': 'controller_config_provisioned',
                        'provisioned_prerequisite_ids': linked,
                        **({'provisioned_controller_tools': missing_tools} if missing_tools else {}),
                        'input_ids': [],
                        'reason': (
                            '受信任准备工具已在 plumb.json 补齐配置，已按原准出标准重新开放原工单复核：'
                            + ', '.join(basis_items)
                        ),
                        'simulation': True,
                    })
                    reopened = replace(
                        consumer,
                        status=statuses.PENDING,
                        waiting_for='',
                        wait_reason='',
                        wait_generation=None,
                    )
                    store.save_work_order(Stored(reopened, stored_consumer.revision))

    _pending, wrappers = _wrapper_state(store, task_id)
    for identifier, row, revision in store._repo.list_collection(COLLECTION, task_id=task_id):
        if row.get('execution_mode') != 'host' or row.get('superseded_by'):
            continue
        if row.get('blocker_code') == 'operation_result_unknown':
            reconciled = service.reconcile_provable_local_dependency_failure(store, identifier)
            if reconciled is not None:
                row = reconciled
            if row.get('blocker_code') == 'operation_result_unknown':
                reconciled = service.reconcile_proven_unstarted_operation(store, identifier)
                if reconciled is not None:
                    row = reconciled
            if row.get('blocker_code') == 'operation_result_unknown':
                reconciled = service.reconcile_confirmed_cleaned_preparation_operation(store, identifier)
                if reconciled is not None:
                    row = reconciled
            if row.get('blocker_code') in ('runtime_dependency_missing', 'operation_result_missing'):
                continue
        if row.get('producer_work_order_id'):
            continue
        unfinished = (row['status'] in ('queued', 'running', 'cleanup_pending', 'awaiting_resume')
                      or row.get('blocker_code') == 'operation_result_unknown')
        missing_wrapper = row['status'] == 'satisfied' and row['shared_operation_id'] not in wrappers
        if not unfinished and not missing_wrapper:
            continue
        operation = store._repo.load('lab_operations', row['shared_operation_id'])
        if not operation:
            row = {**row, 'status': 'cancelled' if current(store, row) else 'stale',
                   'blocker_code': 'operation_not_started' if current(store, row) else 'input_changed',
                   'resume_condition': '原固定动作未启动；核对当前来源后显式替换请求，不能视作材料已取得。'}
        elif operation[0]['cleanup_confirmed']:
            # Reuse the legacy recovery worker only after interruption. Its execute path
            # sees the durable intent and reads the original result, never reruns the action.
            row = {**row, 'status': 'awaiting_resume'}
            consumer = store.load_work_order(row['consumer_work_order_id']).record
            service._create_worker(store, row, consumer)
        else:
            continue
        store._repo.save(COLLECTION, identifier, row, revision)
        service._event(store, row)
