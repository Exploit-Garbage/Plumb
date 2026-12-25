"""Freeze special claim authority without upgrading an ordinary in-flight owner."""

from plumb.kernel.environment_repair import RECHECK_GRANTED, ROUTED
from plumb.kernel.repair_admission import current_routes, recheck_grant
from plumb.kernel.runtime_prerequisites import RECORDED, RECHECK, RESOLVED


def claim_permit(store, work):
    owned = sorted(row['route_id'] for row in current_routes(store, work) if not row['live_owner'])
    if owned:
        return {'kind': 'delegated_repair', 'route_ids': owned}
    return _recheck_marker(store.list_events(work.task_id, kinds=(RECHECK_GRANTED,)), work)


def historical_claim_permit(store, work, claim):
    wanted_kinds = tuple(dict.fromkeys(
        k for k in (
            claim.get('kind') if isinstance(claim, dict) else None,
            ROUTED,
            RECHECK_GRANTED,
            RECORDED,
            RECHECK,
            RESOLVED,
            'external_input_recheck_requested',
        )
        if isinstance(k, str) and k
    ))
    events = store.list_events(work.task_id, kinds=wanted_kinds)
    position = events.index(claim)
    # The append-only prefix is the original authority snapshot. Current routing may
    # have transferred a special claim away; a later live route must not upgrade it.
    return _permit_from_events(events[:position], work)


def _permit_from_events(events, work):
    assigned = [row for row in events if row.get('kind') == ROUTED]
    superseded = {row['supersedes'] for row in assigned if row.get('supersedes')}
    owned = [row['route_id'] for row in assigned if row['route_id'] not in superseded
             if row['resolver_work_order_id'] == work.work_order_id and not row['live_owner']
             and _request_was_active(events, row)]
    if owned:
        return {'kind': 'delegated_repair', 'route_ids': sorted(owned)}
    return _recheck_marker(events, work)


def _recheck_marker(events, work):
    grants = [row for row in events
              if row.get('kind') == RECHECK_GRANTED and row['work_order_id'] == work.work_order_id
              and row['recheck_attempt'] == work.attempts]
    return {'kind': 'recheck', 'grant': grants[-1]} if grants else {'kind': 'ordinary'}


def _request_was_active(events, route):
    # Creating the route required this exact pending request. Only a later exact
    # resolution or replacement proves retirement; unrelated legacy events do not.
    following = events[events.index(route) + 1:]
    lifecycle = [row for row in following if row.get('work_order_id') == route['consumer_work_order_id']
                 and row.get('kind') in (RECORDED, RECHECK, RESOLVED, 'external_input_recheck_requested')]
    active = True
    for row in lifecycle:
        if row['kind'] == RECORDED:
            active = (row['request_id'], row['attempt']) == (route['request_id'], route['consumer_attempt'])
        elif row.get('request_id') == route['request_id']:
            active = False
    return active


def permit_current(store, work, permit):
    if permit['kind'] == 'ordinary':
        return True
    if permit['kind'] == 'recheck':
        return recheck_grant(store, work) == permit['grant']
    current = sorted(row['route_id'] for row in current_routes(store, work) if not row['live_owner'])
    return current == permit['route_ids'] and bool(current)


def permit_references(permit):
    if permit['kind'] != 'recheck':
        return permit
    return {'kind': 'recheck', **{key: permit['grant'][key]
            for key in ('request_id', 'consumer_attempt', 'recheck_attempt')}}
