"""A failed obligation keeps its allowance when unrelated work produces a result."""

from plumb.contracts.environment import environment_for
from plumb.workflow.conductor.plan_results import result_inputs


def result_basis(store, task_id, results, work_ids=None):
    selected = {key: row for key, row in results.items()
                if work_ids is None or key in work_ids}
    return [list(row) for row in sorted(result_inputs(selected))]


def environment_basis(store, task_id):
    state = environment_for(store, task_id) or {}
    verification = state.get('verification') or {}
    return [state.get('material_generation'), verification.get('evidence_ids', [])]


def unit_basis(store, task_id, unit, results):
    from plumb.kernel.port_bus import proposal_port_problems

    # Whole-plan units without specific related work orders must track the full results snapshot
    # (work_ids=None) so completing new work orders resets/invalidates stale plan rejections.
    work_ids = unit['work_ids'] if unit.get('work_ids') else None
    return {'results': result_basis(store, task_id, results, work_ids),
            'environment': environment_basis(store, task_id) if unit['environment'] else None,
            'port_inputs': [proposal_port_problems(store, task_id, row['expert_id'], row['bindings'])
                            for row in unit['port_inputs']]}


def unchanged_units(store, task_id, state, results):
    return all(unit_basis(store, task_id, state['units'][key], results)
               == state['units'][key]['basis'] for key in state['active_units'])


def correction_units(store, task_id, errors, results, previous, *, reset, limit):
    units = {} if reset else dict(previous.get('units', {}))
    groups = {}
    for error in errors:
        groups.setdefault(error.get('unit_key', 'plan'), []).append(error)
    for key, group in groups.items():
        old = units.get(key, {})
        ids = {identifier for row in group for identifier in row.get('related_work_order_ids', ())}
        unit = {'work_ids': sorted(ids) if ids else None,
                'port_inputs': [item for row in group for item in row.get('port_inputs', ())],
                'environment': key.startswith('gaps:') or any(
                    'environment' in row['path'] or 'purpose' in row['path']
                    or 'repair_resolutions' in row['path'] or 'runtime_gap_resolutions' in row['path']
                    for row in group)}
        basis = unit_basis(store, task_id, unit, results)
        attempts = old.get('attempts', 0) if old.get('basis') == basis else 0
        if not reset and not previous.get('units') and previous.get('results') == result_basis(store, task_id, results):
            attempts = previous.get('attempts', 0)
        units[key] = {**unit, 'basis': basis, 'attempts': attempts}
    active = list(groups)
    exhausted = bool(active) and all(units[key]['attempts'] >= limit for key in active)
    return {'units': units, 'active_units': active,
            'attempts': max((units[key]['attempts'] for key in active), default=previous.get('attempts', 0)),
            'state': 'exhausted' if exhausted else 'pending' if active else 'resolved'}


def claim_units(state, limit):
    units = {key: dict(row) for key, row in state['units'].items()}
    claimed = []
    for key in state['active_units']:
        if units[key]['attempts'] < limit:
            units[key]['attempts'] += 1
            claimed.append(key)
    return {**state, 'units': units, 'claimed_units': claimed,
            'attempts': max(units[key]['attempts'] for key in state['active_units'])}


def release_units(state):
    units = {key: dict(row) for key, row in state['units'].items()}
    for key in state['claimed_units']:
        units[key]['attempts'] -= 1
    return {**state, 'units': units, 'claimed_units': [],
            'attempts': max(units[key]['attempts'] for key in state['active_units'])}
