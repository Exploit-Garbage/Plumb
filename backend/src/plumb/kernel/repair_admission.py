"""Finite report-wait coverage for delegated investigation and one original recheck."""

from plumb.contracts.environment import environment_for
from plumb.kernel.environment_repair import RECHECK_GRANTED, route_request_current, routes
from plumb.kernel.environment_responsibility import bindings, binding_current
from plumb.kernel.research_contract import enabled
from plumb.kernel.runtime_prerequisites import pending_gap_requests


def reform_wait_coverage(store, work, pending_inputs):
    if not enabled(store, work.task_id):
        return frozenset()
    covered = set()
    for route in current_routes(store, work):
        if not route['pure_source']:
            continue
        covered.add(('result', route['consumer_work_order_id'], 'active', route['request_id']))
        if work.exit_review_for:
            covered.update(_review_inputs(store, work, route))
        covered.add(('environment', environment_for(store, work.task_id)['generation']))
    grant = recheck_grant(store, work)
    if grant and all(row['pure_chain'] for row in grant['gap_results']):
        covered.add(('result', work.work_order_id, 'active', grant['request_id']))
        for result in grant['gap_results']:
            covered.add(('result', result['repair_work_order_id'], 'completed', result['repair_delivery_id']))
            if result.get('review_work_order_id') and result.get('review_delivery_id'):
                covered.add(('result', result['review_work_order_id'], 'completed', result['review_delivery_id']))
            repair = store.load_work_order(result['repair_work_order_id']).record
            covered.update(_held_interruptions(store, repair, include_released=True))
        covered.add(('environment', grant['environment_generation']))
    covered.update(_held_interruptions(store, work))
    # This is a per-work projection. The Lead's observed positions remain untouched,
    # and an unrelated result, supervision report or user instruction still blocks.
    return frozenset(covered) & frozenset(pending_inputs)


def current_routes(store, work):
    identifier = work.exit_review_for or work.work_order_id
    own = [row for row in routes(store, work.task_id) if row['resolver_work_order_id'] == identifier]
    if not own:
        return []
    pending = pending_gap_requests(store, work.task_id)
    active = {row['binding_id']: row for row in bindings(store, work.task_id)}
    return [row for row in own if route_request_current(store, row, pending=pending)
            and row['binding_id'] in active
            and binding_current(store, active[row['binding_id']], investigation=True,
                                allowed_work_ids=_route_owners(store, row))]


def _route_owners(store, route):
    return {row['resolver_work_order_id'] for row in routes(store, route['task_id'])
            if row['binding_id'] == route['binding_id'] and row['request_id'] == route['request_id']
            and row['consumer_work_order_id'] == route['consumer_work_order_id']}


def _review_inputs(store, work, route):
    from plumb.kernel.repair_results import _pure_repair

    source = next((row for row in store.list_deliveries_for_work_order(route['resolver_work_order_id'])
                   if row['delivery_id'] == work.exit_review_delivery), None)
    output = source and source.get('output') or {}
    author = store.load_work_order(route['resolver_work_order_id']).record
    if not _pure_repair(author, output, route, source.get('artifacts', ()) if source else ()):
        return ()
    return (('result', route['resolver_work_order_id'], 'active', work.exit_review_delivery),)


def recheck_grant(store, work):
    grants = [row for row in store.list_events(work.task_id, kinds=(RECHECK_GRANTED,))
              if row.get('kind') == RECHECK_GRANTED and row['work_order_id'] == work.work_order_id]
    if not grants:
        return None
    grant = grants[-1]
    expected = grant['consumer_attempt'] if work.status == 'pending' else grant['recheck_attempt']
    if work.attempts != expected or work.status not in ('pending', 'running'):
        return None
    if pending_gap_requests(store, work.task_id).get(work.work_order_id):
        return None
    state = environment_for(store, work.task_id)
    if state['material_generation'] != grant['material_generation']:
        return None
    active = {row['binding_id']: row for row in bindings(store, work.task_id)}
    if any(row['binding_id'] not in active or not binding_current(
            store, active[row['binding_id']], allowed_work_ids={item['repair_work_order_id']
                for item in grant['gap_results'] if item['binding_id'] == row['binding_id']})
            for row in grant['gap_results']):
        return None
    return grant


def delegated_repair_reason(store, work):
    owned = [row for row in routes(store, work.task_id)
             if row['resolver_work_order_id'] == work.work_order_id and not row['live_owner']
             and route_request_current(store, row)]
    if owned and not current_routes(store, work):
        return '环境返修请求、责任或实例依据已变化；等待 Lead 核对，不能重放旧调查许可。'
    return ''


def _held_interruptions(store, work, *, include_released=False):
    from plumb.kernel.impact_basis import result_inputs, work_results
    from plumb.kernel.orchestration_ports import get_orchestration_ports

    holds = ([row for row in store.list_events(work.task_id, kinds=('environment_change_held',))
              if row.get('kind') == 'environment_change_held']
             if include_released else get_orchestration_ports().active_holds(store))
    held = [row for row in holds
            if (row['task_id'], row['work_order_id']) == (work.task_id, work.work_order_id)]
    covered = set()
    current = work_results(store, work.task_id)
    for hold in held:
        if not include_released and _hold_environment_current(store, hold):
            covered.add(('environment', environment_for(store, work.task_id)['generation']))
        for consumer in hold['affected_consumers']:
            if consumer['task_id'] != work.task_id:
                continue
            deliveries = store.list_deliveries_for_work_order(consumer['work_order_id'])
            if not deliveries:
                continue
            result = deliveries[-1]
            if (result['session_id'] != consumer['session_id'] or not result.get('interrupted')
                    or result.get('output') is not None or result.get('artifacts')):
                continue
            covered.update(result_inputs({consumer['work_order_id']: current[consumer['work_order_id']]}))
    return covered


def _hold_environment_current(store, hold):
    events = store.list_events(
        hold['task_id'],
        kinds=('environment_change_held', 'environment_progress'),
    )
    position = next(index for index, row in enumerate(events)
                    if row.get('kind') == 'environment_change_held' and row['hold_id'] == hold['hold_id'])
    changes = [row for row in events[position + 1:] if row.get('kind') == 'environment_progress']
    return bool(changes and all(row.get('work_order_id') == hold['work_order_id'] for row in changes))
