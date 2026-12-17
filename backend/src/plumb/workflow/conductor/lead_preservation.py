"""Lead repairs may spell out empty fields already defined by their frozen contract."""

import json

from plumb.executor.structured_output import unique_object
from plumb.kernel.format_recovery import format_state, repair_content_problem


def lead_repair_content_problem(evidence, session, result, *, store=None):
    problem = repair_content_problem(evidence, session, result, store=store)
    if problem is None:
        return None
    state = format_state(store, session) if store is not None else None
    reference = (state or {}).get('correction_source_ref', session.repair_of_session_id + '-final')
    raw = evidence.read_bytes(session.task_id, reference).decode('utf-8')
    try:
        original = json.loads(raw, object_pairs_hook=unique_object)
        if _same_with_empty_fields(original, result.output, session.delivery_contract_version):
            return None
    except ValueError:
        # Ambiguous or malformed originals retain the existing strict repair verdict.
        pass
    return problem


def _same_with_empty_fields(original, candidate, version):
    if not isinstance(original, dict) or not isinstance(candidate, dict):
        return False
    if not original.keys() <= candidate.keys():
        return False
    defaults = _empty_fields(version)
    # Do not use plan_defaults here: expanding compact proposals would hide nested edits.
    before, after = {**defaults, **original}, {**defaults, **candidate}
    before, after = _normalize_empty_material_defaults(before, after)
    return (json.dumps(before, sort_keys=True, allow_nan=False)
            == json.dumps(after, sort_keys=True, allow_nan=False))


def _normalize_empty_material_defaults(before, after):
    """Allow strict-wire repairs to spell out omitted empty replaces_dependency as ""."""
    orig_orders = before.get('next_work_orders')
    cand_orders = after.get('next_work_orders')
    if (not isinstance(orig_orders, list) or not isinstance(cand_orders, list)
            or len(orig_orders) != len(cand_orders)):
        return before, after
    updated_orders = []
    changed = False
    for orig_order, cand_order in zip(orig_orders, cand_orders):
        if not isinstance(orig_order, dict) or not isinstance(cand_order, dict):
            updated_orders.append(orig_order)
            continue
        orig_reqs = orig_order.get('material_requirements')
        cand_reqs = cand_order.get('material_requirements')
        if (not isinstance(orig_reqs, list) or not isinstance(cand_reqs, list)
                or len(orig_reqs) != len(cand_reqs)):
            updated_orders.append(orig_order)
            continue
        updated_reqs = []
        order_changed = False
        for orig_req, cand_req in zip(orig_reqs, cand_reqs):
            if (isinstance(orig_req, dict) and isinstance(cand_req, dict)
                    and 'replaces_dependency' not in orig_req
                    and cand_req.get('replaces_dependency') == ''):
                updated_reqs.append({**orig_req, 'replaces_dependency': ''})
                order_changed = True
            else:
                updated_reqs.append(orig_req)
        if order_changed:
            updated_orders.append({**orig_order, 'material_requirements': updated_reqs})
            changed = True
        else:
            updated_orders.append(orig_order)
    if not changed:
        return before, after
    return {**before, 'next_work_orders': updated_orders}, after


def _empty_fields(version):
    # Unknown future contracts must opt in explicitly; input assessments are never defaults.
    if version not in (2, 3, 4, 5, 6):
        return {}
    fields = {'input_resolutions': [], 'repair_resolutions': [], 'gap_assignments': []}
    if version >= 3:
        fields['materials_index'] = None
    if version >= 4:
        fields.update(environment_responsibilities=[], runtime_gap_resolutions=[])
    return fields
